// Copyright 2026-Present Datadog, Inc.
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

use std::sync::Arc;

use futures::{Stream, pin_mut};
use rc_x509_proto::{
    magic_tunnel::v1::{MagicTunnelResponse, magic_tunnel_response},
    protocol::v1::{self, DispatchResponsePayload, dispatch_response_payload},
};
use tokio::time::Instant;
use tokio_stream::StreamExt;
use tokio_util::sync::CancellationToken;
use tracing::{debug, error, trace, warn};

use crate::{
    codec::{DecodingError, ServerToClient},
    connection::handler::ServerMessageDelegate,
    dispatch::{DispatchError, DispatchResult, MAX_MAGIC_TUNNEL_RESPONSE_BYTES},
    host_metadata::HostMetadata,
    host_runtime::Connection,
    instance_state::InstanceState,
};

/// The control loop for a single connection to the RC backend.
#[derive(Debug)]
pub(crate) struct ConnectionActor<IO, T, D> {
    /// The interface through which I/O events can be communicated via the host
    /// application.
    ///
    /// All I/O events are asynchronously delivered / received, but maintain
    /// their order.
    io: IO,

    /// Cancelled when the connection should be gracefully shutdown due to the
    /// client stopping.
    stop: CancellationToken,

    /// A stream of [`DispatchResult`] from the host application.
    ///
    /// Some when initialised, None after calling [`Self::run()`] (impossible to
    /// call twice).
    dispatch_stream: Option<D>,

    /// A [`ServerToClient`] message processing delegate.
    delegate: T,

    /// Client state shared across connections.
    instance_state: Arc<InstanceState>,
}

impl<IO, T, D> ConnectionActor<IO, T, D>
where
    IO: Connection,
{
    /// Construct a new handler to own `io` and the associated `dispatcher` for
    /// that connection.
    ///
    /// [`Self::run()`] must be called to completion in order to drive the
    /// connection control loop.
    pub(crate) fn new(
        io: IO,
        stop: CancellationToken,
        delegate: T,
        dispatch_stream: D,
        instance_state: Arc<InstanceState>,
    ) -> Self {
        Self {
            io,
            stop: stop.clone(),
            dispatch_stream: Some(dispatch_stream),
            delegate,
            instance_state,
        }
    }
}

#[allow(private_bounds)]
impl<IO, T, D> ConnectionActor<IO, T, D>
where
    IO: Connection,
    T: ServerMessageDelegate<IO>,
    D: Stream<Item = DispatchResult> + 'static,
{
    /// Run the connection control loop to completion.
    ///
    /// Use `stop` to request a graceful shutdown of this task.
    pub(crate) async fn run(self) {
        // Grab the timestamp for connection lifetime reporting later.
        let start = Instant::now();
        let instance_state = Arc::clone(&self.instance_state);

        // Run the main actor loop.
        self.run_loop().await;

        // Record the duration this connection was active.
        instance_state.set_last_conn_duration(start.elapsed());
    }

    async fn run_loop(mut self) {
        let dispatch_ack = self.dispatch_stream.take().expect("first call");
        let server_messages = self.io.take_recv_stream().expect("first call");

        // The ClientHello carries a snapshot of the host metadata taken when it
        // is built. Later changes are reported separately, as they happen.
        // Subscribe before building it so that no change is missed.
        let host_metadata_changes = self.instance_state.host_metadata().subscribe();

        // The first action is to send the connection-opening ClientHello
        // handshake message to begin the protocol. The ClientHelloAck will be
        // handled via the delegate path below.
        self.delegate = self.delegate.send_hello(&mut self.io).await;

        pin_mut!(dispatch_ack);
        pin_mut!(server_messages);
        pin_mut!(host_metadata_changes);

        loop {
            tokio::select! {
                biased; // Priority select in the order below:

                // In-flight messages from the server and dispatch responses are
                // dropped when the connection is shut down; the host
                // application isn't going to forward any messages for this
                // client after calling for connection shutdown.
                _ = self.stop.cancelled() => {
                    return;
                }

                // Prefer draining the dispatch queue and completing existing
                // in-flight dispatches prior to accepting new work.
                v = dispatch_ack.next() => {
                    match v {
                        Some(v) => self.dispatch_response(v).await,
                        None => { debug!("dispatch processor stopped"); return }
                    }
                }

                v = server_messages.next() => {
                    match v {
                        Some(v) => self = self.server_message(v).await,
                        None => { debug!("io broker stopped"); return }
                    }
                }

                v = host_metadata_changes.next() => {
                    match v {
                        Some(v) => self.report_host_metadata(&v),
                        // InstanceState holds the publisher for as long as
                        // any connection runs.
                        None => { error!("unexpected host metadata publisher shutdown"); return }
                    }
                }
            };
        }
    }

    /// Report a change to `metadata` to the backend.
    ///
    /// TODO: send a `MetadataUpdate`, so this only logs for now.
    fn report_host_metadata(&mut self, metadata: &HostMetadata) {
        debug!(
            tag_count = metadata.tags().len(),
            "reporting host metadata (not yet sent to the backend)"
        );
    }

    async fn server_message(mut self, msg: Result<ServerToClient, DecodingError>) -> Self {
        trace!(?msg, "received message from server");

        // Delegate processing of messages to the dedicated handler:
        self.delegate = self.delegate.process(msg, &mut self.io).await;
        self
    }

    async fn dispatch_response(&mut self, v: DispatchResult) {
        trace!(?v, "received dispatch result from application");

        // Reject oversized responses from the host application, reporting the
        // failure to the server in place of the payload.
        let result = v.result.and_then(limit_payload_size);

        let result = match result {
            Ok(payload) => v1::dispatch_response::Result::Payload(payload),
            Err(err) => v1::dispatch_response::Result::Error(
                v1::dispatch_response::DispatchError::from(err) as i32,
            ),
        };

        // Forward this response to the server.
        super::delegate::retry_send(
            &mut self.io,
            crate::codec::ClientToServer::DispatchResponse {
                correlation_id: v.correlation_id,
                result,
            },
            &self.stop,
        )
        .await;
    }
}

/// Return an error if `payload` contains a [`MagicTunnelResponse`] with
/// `response` bytes longer than [`MAX_MAGIC_TUNNEL_RESPONSE_BYTES`].
fn limit_payload_size(
    payload: DispatchResponsePayload,
) -> Result<DispatchResponsePayload, DispatchError> {
    // Extract the size of the response bytes.
    let Some(dispatch_response_payload::Payload::MagicTunnel(MagicTunnelResponse {
        result: Some(magic_tunnel_response::Result::Response(response)),
    })) = &payload.payload
    else {
        return Ok(payload);
    };

    let len = response.len();

    if len > MAX_MAGIC_TUNNEL_RESPONSE_BYTES {
        warn!(
            max_allowed_bytes=%MAX_MAGIC_TUNNEL_RESPONSE_BYTES,
            dropped_response_bytes=%len,
            "dropping oversized dispatch response"
        );

        return Err(DispatchError::ResponseTooLarge(len));
    }

    Ok(payload)
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use assert_matches::assert_matches;
    use proptest::prelude::*;
    use rc_x509_proto::Serialisable;

    use crate::{
        app_info::AppInfo,
        codec::ClientToServer,
        connection::{handler::delegate::MessageDelegate, mock_verifier::MockVerifier},
        dispatch::{DispatchResponder, new_dispatcher_interconnect},
        entrypoint::DEFAULT_MAX_DEFERRED_PAYLOAD_BYTES,
        host_metadata::HostMetadataPublisher,
        host_runtime::CorrelationId,
        mocks::{
            io::{MockIOServer, new_io_pair},
            mock_endpoint_hostname,
        },
    };

    use super::*;

    /// The actor stops when asked.
    #[tokio::test]
    async fn test_graceful_stop_signal() {
        let (client, _server) = new_io_pair();
        let (mut dispatch_publish, _dispatch_stream, _dispatch_responder) =
            new_dispatcher_interconnect();

        let stop = CancellationToken::default();
        let instance_state = Arc::new(InstanceState::default());
        let dispatch_stream = dispatch_publish.take_recv_stream().expect("first call");
        let actor = ConnectionActor::new(
            client,
            stop.clone(),
            MessageDelegate::new(
                stop.clone(),
                Arc::clone(&instance_state),
                dispatch_publish,
                AppInfo::new("test", "0.0.0"),
                mock_endpoint_hostname(),
                MockVerifier::default(),
                DEFAULT_MAX_DEFERRED_PAYLOAD_BYTES,
            ),
            dispatch_stream,
            instance_state,
        );

        let task = tokio::spawn(actor.run());

        // Signal shutdown.
        stop.cancel();

        // Wait for the actor to stop:
        tokio::time::timeout(Duration::from_secs(5), task)
            .await
            .expect("timeout waiting for shutdown")
            .expect("connection control panic");
    }

    /// The ClientHello carries the host tags set before the connection started.
    #[tokio::test]
    async fn test_hello_reports_latest_host_metadata() {
        let (client, mut server) = new_io_pair();
        let (mut dispatch_publish, _dispatch_stream, _dispatch_responder) =
            new_dispatcher_interconnect();

        let stop = CancellationToken::default();
        let host_metadata = HostMetadataPublisher::new();
        host_metadata.set_tags(["env:prod", "app:web"]);
        let instance_state = Arc::new(InstanceState::new(host_metadata));
        let dispatch_stream = dispatch_publish.take_recv_stream().expect("first call");
        let actor = ConnectionActor::new(
            client,
            stop.clone(),
            MessageDelegate::new(
                stop.clone(),
                Arc::clone(&instance_state),
                dispatch_publish,
                AppInfo::new("test", "0.0.0"),
                mock_endpoint_hostname(),
                MockVerifier::default(),
                DEFAULT_MAX_DEFERRED_PAYLOAD_BYTES,
            ),
            dispatch_stream,
            instance_state,
        );

        let task = tokio::spawn(actor.run());

        let metadata = assert_matches!(
            server.recv().await,
            Some(ClientToServer::ClientHello { metadata, .. }) => metadata
        );
        assert_eq!(Vec::from_iter(metadata.tags()), ["app:web", "env:prod"]);

        stop.cancel();
        tokio::time::timeout(Duration::from_secs(5), task)
            .await
            .expect("timeout waiting for shutdown")
            .expect("connection control panic");
    }

    /// The actor stops when the IO broker drops the IO handle, signalling it
    /// will no longer be processing I/O requests.
    #[tokio::test]
    async fn test_graceful_stop_io() {
        let (client, server) = new_io_pair();
        let (mut dispatch_publish, _dispatch_stream, _dispatch_responder) =
            new_dispatcher_interconnect();

        let stop = CancellationToken::default();
        let instance_state = Arc::new(InstanceState::default());
        let dispatch_stream = dispatch_publish.take_recv_stream().expect("first call");
        let actor = ConnectionActor::new(
            client,
            stop.clone(),
            MessageDelegate::new(
                stop.clone(),
                Arc::clone(&instance_state),
                dispatch_publish,
                AppInfo::new("test", "0.0.0"),
                mock_endpoint_hostname(),
                MockVerifier::default(),
                DEFAULT_MAX_DEFERRED_PAYLOAD_BYTES,
            ),
            dispatch_stream,
            instance_state,
        );

        let task = tokio::spawn(actor.run());

        // Drop the IO transport:
        drop(server);

        // Wait for the actor to stop:
        tokio::time::timeout(Duration::from_secs(5), task)
            .await
            .expect("timeout waiting for shutdown")
            .expect("connection control panic");
    }

    /// The actor stops when the dispatch processor signals it will no longer
    /// process dispatch requests.
    #[tokio::test]
    async fn test_graceful_stop_dispatch_response_stream() {
        let (client, _server) = new_io_pair();
        let (mut dispatch_publish, _dispatch_stream, dispatch_responder) =
            new_dispatcher_interconnect();

        let stop = CancellationToken::default();
        let instance_state = Arc::new(InstanceState::default());
        let dispatch_stream = dispatch_publish.take_recv_stream().expect("first call");
        let actor = ConnectionActor::new(
            client,
            stop.clone(),
            MessageDelegate::new(
                stop.clone(),
                Arc::clone(&instance_state),
                dispatch_publish,
                AppInfo::new("test", "0.0.0"),
                mock_endpoint_hostname(),
                MockVerifier::default(),
                DEFAULT_MAX_DEFERRED_PAYLOAD_BYTES,
            ),
            dispatch_stream,
            instance_state,
        );

        let task = tokio::spawn(actor.run());

        // Drop the dispatch responder, which closes the dispatch result stream:
        drop(dispatch_responder);

        // Wait for the actor to stop:
        tokio::time::timeout(Duration::from_secs(5), task)
            .await
            .expect("timeout waiting for shutdown")
            .expect("connection control panic");
    }

    // Race a graceful shutdown signal with a server message, to ensure the
    // shutdown takes priority.
    #[tokio::test]
    async fn test_race_shutdown_with_server_message() {
        let (client, mut server) = new_io_pair();
        let (mut dispatch_publish, _dispatch_stream, _dispatch_responder) =
            new_dispatcher_interconnect();

        let stop = CancellationToken::default();
        let instance_state = Arc::new(InstanceState::default());
        let dispatch_stream = dispatch_publish.take_recv_stream().expect("first call");
        let actor = ConnectionActor::new(
            client,
            stop.clone(),
            MessageDelegate::new(
                stop.clone(),
                Arc::clone(&instance_state),
                dispatch_publish,
                AppInfo::new("test", "0.0.0"),
                mock_endpoint_hostname(),
                MockVerifier::default(),
                DEFAULT_MAX_DEFERRED_PAYLOAD_BYTES,
            ),
            dispatch_stream,
            instance_state,
        );

        // Before the actor runs for the first time, stage the two inputs to
        // race:
        stop.cancel();
        server
            .send(Ok(ServerToClient::Ping))
            .await
            .expect("buffered");

        // Run the task:
        let task = tokio::spawn(actor.run());

        // Wait for the actor to stop:
        tokio::time::timeout(Duration::from_secs(5), task)
            .await
            .expect("timeout waiting for shutdown")
            .expect("connection control panic");

        // The client should not have generated any PONG response, as it shut
        // down immediately (it may send a HELLO first, respecting the
        // protocol).
        assert_matches!(
            server.recv().await,
            None | Some(ClientToServer::ClientHello { .. })
        );
        assert_matches!(server.recv().await, None);
    }

    proptest! {
        /// Explore the full space of [`DispatchResult`] values, including
        /// every [`crate::dispatch::DispatchError`] variant, and assert each
        /// one is forwarded to the server as the correctly-mapped
        /// [`ClientToServer::DispatchResponse`].
        #[test]
        fn prop_dispatch_response_forwards_any_result(v in any::<DispatchResult>()) {
            tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .unwrap()
                .block_on(prop_dispatch_response_forwards_any_result_body(v));
        }
    }

    /// Spawn a [`ConnectionActor`] and drain the initial ClientHello, returning
    /// the server side of the I/O pair and the dispatch response handle.
    async fn spawn_actor_after_hello() -> (MockIOServer, DispatchResponder) {
        let (client, mut server) = new_io_pair();
        let (mut dispatch_publish, _dispatch_stream, dispatch_responder) =
            new_dispatcher_interconnect();

        let stop = CancellationToken::default();
        let instance_state = Arc::new(InstanceState::default());
        let dispatch_stream = dispatch_publish.take_recv_stream().expect("first call");
        let actor = ConnectionActor::new(
            client,
            stop.clone(),
            MessageDelegate::new(
                stop.clone(),
                Arc::clone(&instance_state),
                dispatch_publish,
                AppInfo::new("test", "0.0.0"),
                mock_endpoint_hostname(),
                MockVerifier::default(),
                DEFAULT_MAX_DEFERRED_PAYLOAD_BYTES,
            ),
            dispatch_stream,
            instance_state,
        );

        tokio::spawn(actor.run());

        // Drain the ClientHello sent at the start of the connection.
        assert_matches!(
            server.recv().await,
            Some(ClientToServer::ClientHello { .. })
        );

        (server, dispatch_responder)
    }

    async fn prop_dispatch_response_forwards_any_result_body(v: DispatchResult) {
        let (mut server, dispatch_responder) = spawn_actor_after_hello().await;

        let correlation_id = v.correlation_id;
        let expect_result = match &v.result {
            Ok(payload) => v1::dispatch_response::Result::Payload(payload.clone()),
            Err(err) => v1::dispatch_response::Result::Error(
                v1::dispatch_response::DispatchError::from(err.clone()) as i32,
            ),
        };

        dispatch_responder
            .send_response(v)
            .await
            .expect("dispatch stream still open");

        assert_matches!(
            server.recv().await,
            Some(ClientToServer::DispatchResponse { correlation_id: got_id, result })
                if got_id == correlation_id && result == expect_result
        );
    }

    /// Build a [`v1::DispatchResponsePayload`] wrapping a magic tunnel
    /// `result`.
    fn magic_tunnel_payload(result: magic_tunnel_response::Result) -> DispatchResponsePayload {
        DispatchResponsePayload {
            payload: Some(dispatch_response_payload::Payload::MagicTunnel(
                MagicTunnelResponse {
                    result: Some(result),
                },
            )),
        }
    }

    /// A magic tunnel response of exactly [`MAX_MAGIC_TUNNEL_RESPONSE_BYTES`]
    /// is forwarded to the server, even though the serialised payload
    /// (including protobuf framing) is larger than the limit.
    #[tokio::test]
    async fn test_magic_tunnel_response_at_size_limit_is_forwarded() {
        let payload = magic_tunnel_payload(magic_tunnel_response::Result::Response(
            vec![42; MAX_MAGIC_TUNNEL_RESPONSE_BYTES].into(),
        ));
        assert!(payload.encoded_len() > MAX_MAGIC_TUNNEL_RESPONSE_BYTES);

        let (mut server, dispatch_responder) = spawn_actor_after_hello().await;
        let correlation_id = CorrelationId::new(42);

        dispatch_responder
            .send_response(DispatchResult {
                correlation_id,
                result: Ok(payload.clone()),
            })
            .await
            .expect("dispatch stream still open");

        assert_matches!(
            server.recv().await,
            Some(ClientToServer::DispatchResponse {
                correlation_id: got_id,
                result: v1::dispatch_response::Result::Payload(got),
            }) if got_id == correlation_id && got == payload
        );
    }

    /// A magic tunnel response longer than [`MAX_MAGIC_TUNNEL_RESPONSE_BYTES`]
    /// is discarded, and a [`DispatchError::ResponseTooLarge`] is reported to
    /// the server instead.
    #[tokio::test]
    async fn test_magic_tunnel_response_over_size_limit_reports_error() {
        let payload = magic_tunnel_payload(magic_tunnel_response::Result::Response(
            vec![42; MAX_MAGIC_TUNNEL_RESPONSE_BYTES + 1].into(),
        ));

        let (mut server, dispatch_responder) = spawn_actor_after_hello().await;
        let correlation_id = CorrelationId::new(42);

        dispatch_responder
            .send_response(DispatchResult {
                correlation_id,
                result: Ok(payload),
            })
            .await
            .expect("dispatch stream still open");

        assert_matches!(
            server.recv().await,
            Some(ClientToServer::DispatchResponse {
                correlation_id: got_id,
                result: v1::dispatch_response::Result::Error(code),
            }) if got_id == correlation_id
                && code == v1::dispatch_response::DispatchError::ResponseTooLarge as i32
        );
    }

    /// The size limit applies only to magic tunnel `response` bytes - a
    /// `handler_error` longer than [`MAX_MAGIC_TUNNEL_RESPONSE_BYTES`] is
    /// forwarded to the server.
    #[tokio::test]
    async fn test_magic_tunnel_handler_error_is_not_size_limited() {
        let payload = magic_tunnel_payload(magic_tunnel_response::Result::HandlerError(
            "x".repeat(MAX_MAGIC_TUNNEL_RESPONSE_BYTES + 1),
        ));

        let (mut server, dispatch_responder) = spawn_actor_after_hello().await;
        let correlation_id = CorrelationId::new(42);

        dispatch_responder
            .send_response(DispatchResult {
                correlation_id,
                result: Ok(payload.clone()),
            })
            .await
            .expect("dispatch stream still open");

        assert_matches!(
            server.recv().await,
            Some(ClientToServer::DispatchResponse {
                correlation_id: got_id,
                result: v1::dispatch_response::Result::Payload(got),
            }) if got_id == correlation_id && got == payload
        );
    }
}
