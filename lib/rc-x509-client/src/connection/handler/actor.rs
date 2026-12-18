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

use std::{sync::Arc, time::Duration};

use futures::{Stream, pin_mut};
use rc_x509_proto::protocol::v1;
use tokio::time::Instant;
use tokio_stream::StreamExt;
use tokio_util::sync::CancellationToken;
use tracing::{debug, error, trace, warn};

use crate::{
    codec::{ClientToServer, DecodingError, ServerToClient},
    connection::handler::ServerMessageDelegate,
    dispatch::DispatchResult,
    host_metadata::HostMetadata,
    host_runtime::Connection,
    instance_state::InstanceState,
};

/// The minimum interval between two `MetadataUpdate` messages.
const MIN_METADATA_UPDATE_INTERVAL: Duration = Duration::from_secs(60);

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
        // is built. Later changes are reported in MetadataUpdates once the
        // handshake completes, at most once per MIN_METADATA_UPDATE_INTERVAL.
        // Subscribe before building it so that no change is missed. The stream
        // is a watch, so changes made while the arm below is disabled collapse
        // into one, yielding only the latest when it is re-enabled.
        let host_metadata_changes = self.instance_state.host_metadata().subscribe();
        let mut last_reported = self.instance_state.host_metadata().latest();

        // The first action is to send the connection-opening ClientHello
        // handshake message to begin the protocol. The ClientHelloAck will be
        // handled via the delegate path below.
        self.delegate = self.delegate.send_hello(&mut self.io).await;

        let metadata_cooldown = tokio::time::sleep(Duration::ZERO);
        let mut in_metadata_cooldown = false;

        pin_mut!(dispatch_ack);
        pin_mut!(server_messages);
        pin_mut!(host_metadata_changes);
        pin_mut!(metadata_cooldown);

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

                v = host_metadata_changes.next(), if self.delegate.is_active() && !in_metadata_cooldown => {
                    match v {
                        Some(latest) => {
                            if self.report_host_metadata(&mut last_reported, latest).await {
                                metadata_cooldown
                                    .as_mut()
                                    .reset(Instant::now() + MIN_METADATA_UPDATE_INTERVAL);
                                in_metadata_cooldown = true;
                            }
                        }
                        // InstanceState holds the publisher for as long as
                        // any connection runs.
                        None => { error!("unexpected host metadata publisher shutdown"); return }
                    }
                }

                _ = &mut metadata_cooldown, if in_metadata_cooldown => {
                    in_metadata_cooldown = false;
                }
            };
        }
    }

    /// Send `latest` to the backend in a `MetadataUpdate` if it differs from
    /// `last_reported`, returning true if an update was sent.
    async fn report_host_metadata(
        &mut self,
        last_reported: &mut HostMetadata,
        latest: HostMetadata,
    ) -> bool {
        if latest == *last_reported {
            return false;
        }

        // An empty list of host tags in a MetadataUpdate means they are
        // unchanged, so the protocol can't express removing every tag.
        //
        // TODO: report clearing the host tags once the protocol supports it.
        if latest.tags().is_empty() {
            warn!("host tags cleared, which can't be reported to the backend");
            return false;
        }

        *last_reported = latest.clone();
        debug!(tag_count = latest.tags().len(), "reporting host metadata");
        super::delegate::retry_send(
            &mut self.io,
            ClientToServer::MetadataUpdate { metadata: latest },
            &self.stop,
        )
        .await;
        true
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
    use assert_matches::assert_matches;
    use proptest::prelude::*;
    use rc_crypto::connection_id::{ConnectionId, IdNonce, UntrustedConnectionId};
    use tokio::task::JoinHandle;
    use tokio_util::bytes::Bytes;

    use crate::{
        app_info::AppInfo,
        codec::ClientToServer,
        connection::{handler::delegate::MessageDelegate, mock_verifier::MockVerifier},
        dispatch::{DispatchResponder, DispatchStream, new_dispatcher_interconnect},
        entrypoint::DEFAULT_MAX_DEFERRED_PAYLOAD_BYTES,
        host_metadata::HostMetadataPublisher,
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

    /// A running [`ConnectionActor`] and the handles that keep it running.
    struct RunningActor {
        server: MockIOServer,
        stop: CancellationToken,
        task: JoinHandle<()>,
        _dispatch: (DispatchStream, DispatchResponder),
    }

    impl RunningActor {
        /// Start an actor reporting the metadata from `host_metadata`, and
        /// receive its ClientHello.
        async fn start(host_metadata: HostMetadataPublisher) -> (Self, Bytes) {
            let (client, mut server) = new_io_pair();
            let (mut dispatch_publish, dispatch_stream, dispatch_responder) =
                new_dispatcher_interconnect();

            let stop = CancellationToken::default();
            let instance_state = Arc::new(InstanceState::new(host_metadata));
            let actor_dispatch_stream = dispatch_publish.take_recv_stream().expect("first call");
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
                actor_dispatch_stream,
                instance_state,
            );
            let task = tokio::spawn(actor.run());

            let client_nonce = assert_matches!(
                server.recv().await,
                Some(ClientToServer::ClientHello { client_nonce, .. }) => client_nonce
            );
            (
                Self {
                    server,
                    stop,
                    task,
                    _dispatch: (dispatch_stream, dispatch_responder),
                },
                client_nonce,
            )
        }

        /// Complete the handshake for the ClientHello carrying `client_nonce`.
        async fn ack_hello(&mut self, client_nonce: &[u8]) {
            let server_nonce = IdNonce::default();
            let connection_id = ConnectionId::new(client_nonce, server_nonce.as_bytes());
            self.server
                .send(Ok(ServerToClient::ClientHelloAck {
                    connection_id: UntrustedConnectionId::new(
                        Bytes::copy_from_slice(server_nonce.as_bytes()),
                        Bytes::copy_from_slice(connection_id.as_bytes()),
                    ),
                }))
                .await
                .expect("connection open");
        }

        /// Assert the client sends nothing over `duration`.
        ///
        /// Tests using this run with the clock paused, which only advances
        /// once every task is idle, so the sleep returns after the actor has
        /// handled everything it was given.
        async fn assert_nothing_sent_for(&mut self, duration: Duration) {
            tokio::time::sleep(duration).await;
            assert_matches!(self.server.try_recv(), None);
        }

        /// Receive the next message, which must be a MetadataUpdate, and
        /// return its host tags.
        async fn recv_metadata_update(&mut self) -> Vec<String> {
            let metadata = assert_matches!(
                self.server.recv().await,
                Some(ClientToServer::MetadataUpdate { metadata }) => metadata
            );
            metadata.tags().iter().cloned().collect()
        }

        async fn stop(self) {
            self.stop.cancel();
            tokio::time::timeout(Duration::from_secs(5), self.task)
                .await
                .expect("timeout waiting for shutdown")
                .expect("connection control panic");
        }
    }

    /// A change to the host tags after the handshake is sent to the backend as
    /// a MetadataUpdate carrying the full set.
    #[tokio::test(start_paused = true)]
    async fn test_host_metadata_change_reported_after_handshake() {
        let host_metadata = HostMetadataPublisher::new();
        host_metadata.set_tags(["env:prod"]);
        let (mut actor, client_nonce) = RunningActor::start(host_metadata.clone()).await;
        actor.ack_hello(&client_nonce).await;
        actor.assert_nothing_sent_for(Duration::from_secs(1)).await;

        host_metadata.set_tags(["env:prod", "app:web"]);
        assert_eq!(actor.recv_metadata_update().await, ["app:web", "env:prod"]);

        actor.stop().await;
    }

    /// A change to the host tags made during the handshake is held until the
    /// handshake completes, and then reported.
    #[tokio::test(start_paused = true)]
    async fn test_host_metadata_change_during_handshake_reported_after_ack() {
        let host_metadata = HostMetadataPublisher::new();
        host_metadata.set_tags(["env:prod"]);
        let (mut actor, client_nonce) = RunningActor::start(host_metadata.clone()).await;

        host_metadata.set_tags(["env:staging"]);
        actor.assert_nothing_sent_for(Duration::from_secs(1)).await;

        actor.ack_hello(&client_nonce).await;
        assert_eq!(actor.recv_metadata_update().await, ["env:staging"]);
        actor.assert_nothing_sent_for(Duration::from_secs(1)).await;

        actor.stop().await;
    }

    /// Host tags changed during the handshake and changed back before it
    /// completes are not reported, as the backend already has them.
    #[tokio::test(start_paused = true)]
    async fn test_host_metadata_reverted_during_handshake_not_reported() {
        let host_metadata = HostMetadataPublisher::new();
        host_metadata.set_tags(["env:prod"]);
        let (mut actor, client_nonce) = RunningActor::start(host_metadata.clone()).await;

        host_metadata.set_tags(["env:staging"]);
        actor.assert_nothing_sent_for(Duration::from_secs(1)).await;
        host_metadata.set_tags(["env:prod"]);
        actor.ack_hello(&client_nonce).await;
        actor.assert_nothing_sent_for(Duration::from_secs(1)).await;

        actor.stop().await;
    }

    /// Clearing the host tags is not reported, as an empty list in a
    /// MetadataUpdate means the tags are unchanged.
    #[tokio::test(start_paused = true)]
    async fn test_cleared_host_tags_not_reported() {
        let host_metadata = HostMetadataPublisher::new();
        host_metadata.set_tags(["env:prod"]);
        let (mut actor, client_nonce) = RunningActor::start(host_metadata.clone()).await;
        actor.ack_hello(&client_nonce).await;
        actor.assert_nothing_sent_for(Duration::from_secs(1)).await;

        host_metadata.set_tags(&[] as &[&str]);
        actor.assert_nothing_sent_for(Duration::from_secs(1)).await;

        // The backend still has the original tags, so setting them again is
        // no change to report either.
        host_metadata.set_tags(["env:prod"]);
        actor.assert_nothing_sent_for(Duration::from_secs(1)).await;

        actor.stop().await;
    }

    /// After a MetadataUpdate, later changes wait for the update interval to
    /// end, and then only the latest is reported.
    #[tokio::test(start_paused = true)]
    async fn test_host_metadata_updates_throttled() {
        let host_metadata = HostMetadataPublisher::new();
        host_metadata.set_tags(["env:prod"]);
        let (mut actor, client_nonce) = RunningActor::start(host_metadata.clone()).await;
        actor.ack_hello(&client_nonce).await;
        actor.assert_nothing_sent_for(Duration::from_secs(1)).await;

        host_metadata.set_tags(["env:staging"]);
        assert_eq!(actor.recv_metadata_update().await, ["env:staging"]);
        let sent_at = Instant::now();

        host_metadata.set_tags(["env:dev"]);
        actor.assert_nothing_sent_for(Duration::from_secs(1)).await;
        host_metadata.set_tags(["env:qa"]);
        actor.assert_nothing_sent_for(Duration::from_secs(1)).await;

        // Just before the interval ends, nothing has been sent yet.
        actor
            .assert_nothing_sent_for(
                MIN_METADATA_UPDATE_INTERVAL - sent_at.elapsed() - Duration::from_millis(1),
            )
            .await;

        tokio::time::advance(Duration::from_millis(1)).await;
        assert_eq!(actor.recv_metadata_update().await, ["env:qa"]);
        actor.assert_nothing_sent_for(Duration::from_secs(1)).await;

        actor.stop().await;
    }

    /// A change held by the update interval and reverted before it ends is not
    /// reported.
    #[tokio::test(start_paused = true)]
    async fn test_throttled_host_metadata_reverted_not_reported() {
        let host_metadata = HostMetadataPublisher::new();
        host_metadata.set_tags(["env:prod"]);
        let (mut actor, client_nonce) = RunningActor::start(host_metadata.clone()).await;
        actor.ack_hello(&client_nonce).await;
        actor.assert_nothing_sent_for(Duration::from_secs(1)).await;

        host_metadata.set_tags(["env:staging"]);
        assert_eq!(actor.recv_metadata_update().await, ["env:staging"]);

        host_metadata.set_tags(["env:dev"]);
        host_metadata.set_tags(["env:staging"]);
        actor
            .assert_nothing_sent_for(MIN_METADATA_UPDATE_INTERVAL + Duration::from_secs(1))
            .await;

        actor.stop().await;
    }

    /// Once the update interval has passed, a change is reported straight
    /// away.
    #[tokio::test(start_paused = true)]
    async fn test_host_metadata_reported_immediately_after_interval() {
        let host_metadata = HostMetadataPublisher::new();
        host_metadata.set_tags(["env:prod"]);
        let (mut actor, client_nonce) = RunningActor::start(host_metadata.clone()).await;
        actor.ack_hello(&client_nonce).await;
        actor.assert_nothing_sent_for(Duration::from_secs(1)).await;

        host_metadata.set_tags(["env:staging"]);
        assert_eq!(actor.recv_metadata_update().await, ["env:staging"]);

        tokio::time::advance(MIN_METADATA_UPDATE_INTERVAL).await;
        host_metadata.set_tags(["env:dev"]);
        assert_eq!(actor.recv_metadata_update().await, ["env:dev"]);

        actor.stop().await;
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

    async fn prop_dispatch_response_forwards_any_result_body(v: DispatchResult) {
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
