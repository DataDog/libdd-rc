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
use rc_x509_proto::protocol::v1;
use tokio::time::Instant;
use tokio_stream::StreamExt;
use tokio_util::sync::CancellationToken;
use tracing::{debug, error, trace};

use crate::{
    codec::{DecodingError, ServerToClient},
    connection::handler::ServerMessageDelegate,
    dispatch::DispatchResult,
    host_metadata::{HostMetadata, HostMetadataSubscriber},
    host_runtime::Connection,
    metrics::InstanceMetrics,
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

    /// The latest metadata set by the host application.
    ///
    /// Some when initialised, None after calling [`Self::run()`] (impossible to
    /// call twice).
    host_metadata: Option<HostMetadataSubscriber>,

    /// Client metrics shared across connections.
    metrics: Arc<InstanceMetrics>,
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
        host_metadata: HostMetadataSubscriber,
        metrics: Arc<InstanceMetrics>,
    ) -> Self {
        Self {
            io,
            stop: stop.clone(),
            dispatch_stream: Some(dispatch_stream),
            delegate,
            host_metadata: Some(host_metadata),
            metrics,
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
        let metrics = Arc::clone(&self.metrics);

        // Run the main actor loop.
        self.run_loop().await;

        // Record the duration this connection was active.
        metrics.set_last_conn_duration(start.elapsed());
    }

    async fn run_loop(mut self) {
        let dispatch_ack = self.dispatch_stream.take().expect("first call");
        let server_messages = self.io.take_recv_stream().expect("first call");

        // The first action is to send the connection-opening ClientHello
        // handshake message to begin the protocol. The ClientHelloAck will be
        // handled via the delegate path below.
        //
        // Every connection sends the latest host metadata in the ClientHello,
        // then reports it again whenever it changes.
        let mut host_metadata = self.host_metadata.take().expect("first call");
        self.delegate = self
            .delegate
            .send_hello(&mut self.io, host_metadata.latest())
            .await;
        let host_metadata_changes = host_metadata.into_stream();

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
                        // The entrypoint holds the publisher for longer than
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

        let result = match v.result {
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

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use assert_matches::assert_matches;
    use proptest::prelude::*;

    use crate::{
        app_info::AppInfo,
        codec::ClientToServer,
        connection::{handler::delegate::MessageDelegate, mock_verifier::MockVerifier},
        dispatch::new_dispatcher_interconnect,
        host_metadata::HostMetadataPublisher,
        mocks::{io::new_io_pair, mock_endpoint_hostname},
    };

    use super::*;

    /// The actor stops when asked.
    #[tokio::test]
    async fn test_graceful_stop_signal() {
        let (client, _server) = new_io_pair();
        let (mut dispatch_publish, _dispatch_stream, _dispatch_responder) =
            new_dispatcher_interconnect();

        let stop = CancellationToken::default();
        let metrics = Arc::new(InstanceMetrics::default());
        let dispatch_stream = dispatch_publish.take_recv_stream().expect("first call");
        let host_metadata = HostMetadataPublisher::new();
        let actor = ConnectionActor::new(
            client,
            stop.clone(),
            MessageDelegate::new(
                stop.clone(),
                Arc::clone(&metrics),
                dispatch_publish,
                AppInfo::new("test", "0.0.0"),
                mock_endpoint_hostname(),
                MockVerifier::default(),
            ),
            dispatch_stream,
            host_metadata.subscribe(),
            metrics,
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
        let metrics = Arc::new(InstanceMetrics::default());
        let dispatch_stream = dispatch_publish.take_recv_stream().expect("first call");
        let host_metadata = HostMetadataPublisher::new();
        host_metadata.set_tags(["env:prod", "app:web"]);
        let actor = ConnectionActor::new(
            client,
            stop.clone(),
            MessageDelegate::new(
                stop.clone(),
                Arc::clone(&metrics),
                dispatch_publish,
                AppInfo::new("test", "0.0.0"),
                mock_endpoint_hostname(),
                MockVerifier::default(),
            ),
            dispatch_stream,
            host_metadata.subscribe(),
            metrics,
        );

        let task = tokio::spawn(actor.run());

        let metadata = assert_matches!(
            server.recv().await,
            Some(ClientToServer::ClientHello { metadata, .. }) => metadata
        );
        assert_eq!(metadata.tags(), ["app:web", "env:prod"]);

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
        let metrics = Arc::new(InstanceMetrics::default());
        let dispatch_stream = dispatch_publish.take_recv_stream().expect("first call");
        let host_metadata = HostMetadataPublisher::new();
        let actor = ConnectionActor::new(
            client,
            stop.clone(),
            MessageDelegate::new(
                stop.clone(),
                Arc::clone(&metrics),
                dispatch_publish,
                AppInfo::new("test", "0.0.0"),
                mock_endpoint_hostname(),
                MockVerifier::default(),
            ),
            dispatch_stream,
            host_metadata.subscribe(),
            metrics,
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
        let metrics = Arc::new(InstanceMetrics::default());
        let dispatch_stream = dispatch_publish.take_recv_stream().expect("first call");
        let host_metadata = HostMetadataPublisher::new();
        let actor = ConnectionActor::new(
            client,
            stop.clone(),
            MessageDelegate::new(
                stop.clone(),
                Arc::clone(&metrics),
                dispatch_publish,
                AppInfo::new("test", "0.0.0"),
                mock_endpoint_hostname(),
                MockVerifier::default(),
            ),
            dispatch_stream,
            host_metadata.subscribe(),
            metrics,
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
        let metrics = Arc::new(InstanceMetrics::default());
        let dispatch_stream = dispatch_publish.take_recv_stream().expect("first call");
        let host_metadata = HostMetadataPublisher::new();
        let actor = ConnectionActor::new(
            client,
            stop.clone(),
            MessageDelegate::new(
                stop.clone(),
                Arc::clone(&metrics),
                dispatch_publish,
                AppInfo::new("test", "0.0.0"),
                mock_endpoint_hostname(),
                MockVerifier::default(),
            ),
            dispatch_stream,
            host_metadata.subscribe(),
            metrics,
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

    async fn prop_dispatch_response_forwards_any_result_body(v: DispatchResult) {
        let (client, mut server) = new_io_pair();
        let (mut dispatch_publish, _dispatch_stream, dispatch_responder) =
            new_dispatcher_interconnect();

        let stop = CancellationToken::default();
        let metrics = Arc::new(InstanceMetrics::default());
        let dispatch_stream = dispatch_publish.take_recv_stream().expect("first call");
        let host_metadata = HostMetadataPublisher::new();
        let actor = ConnectionActor::new(
            client,
            stop.clone(),
            MessageDelegate::new(
                stop.clone(),
                Arc::clone(&metrics),
                dispatch_publish,
                AppInfo::new("test", "0.0.0"),
                mock_endpoint_hostname(),
                MockVerifier::default(),
            ),
            dispatch_stream,
            host_metadata.subscribe(),
            metrics,
        );

        let _task = tokio::spawn(actor.run());

        // Drain the ClientHello sent at the start of the connection.
        assert_matches!(
            server.recv().await,
            Some(ClientToServer::ClientHello { .. })
        );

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
}
