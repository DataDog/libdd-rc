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

//! The "main" of the client library.

use std::{sync::Arc, time::Duration};

use futures::{Stream, StreamExt};
use libdd_capabilities::{
    ClockCapability, ExecutorCapability, MaybeSend, MaybeSync, SleepCapability, TaskHandle,
};
use rc_crypto::connection_id::ConnectionId;
use rc_x509_roots::{R1, R2};
use rc_x509_trust::trust_store::{DefaultCertCache as CertCache, TrustStore};
use tokio_util::sync::CancellationToken;
use tracing::{debug, error, info};

use tokio::pin;
use tokio::sync::watch;

use crate::{
    ShutdownSignal,
    app_info::AppInfo,
    connection::{
        AttestationVerifier, ConnectionActor, ConnectionEvent, ConnectionUpdate, MessageDelegate,
    },
    host_runtime::Connection,
    instance_state::InstanceState,
};

/// Time allotted to the [`LibraryEntrypoint`] for a graceful shutdown.
pub const GRACEFUL_SHUTDOWN_TIMEOUT: Duration = Duration::from_secs(3);

/// 1 MiB in bytes.
const MIB: usize = 1024 * 1024;

/// The approximate upper bound on the certificate cache memory usage.
///
/// This value should account for the absolute number of live signer certs in
/// use at any one time, plus any intermediates, else risks unnecessary extra
/// round trips to obtain evicted, in-use certificates.
pub const DEFAULT_APPROX_MAX_CERT_CACHE_BYTES: usize = 2 * MIB;

/// The default approximate maximum total [`Payload`] size (in bytes) of
/// dispatch requests per connection that may be held pending deferred
/// verification (awaiting a missing certificate) at any one time (upper bound
/// with no preallocation / memory reservation).
///
/// Dispatch requests that would exceed this limit are not delivered, and
/// [`DispatchError::DeferredLimitReached`] is returned to the server.
pub(crate) const DEFAULT_MAX_DEFERRED_PAYLOAD_BYTES: usize = 50 * MIB;

/// Defines the library entrypoint that is invoked by the FFI host.
pub trait LibraryEntrypoint<IO>: std::fmt::Debug + MaybeSend + MaybeSync + 'static {
    /// The "main" function for an instance of the `rc-x509-client` library.
    ///
    /// # Graceful Shutdown
    ///
    /// When `shutdown` is signalled, work should cease and this function should
    /// complete within [`GRACEFUL_SHUTDOWN_TIMEOUT`] else they are killed at an
    /// arbitrary execution point.
    ///
    /// Additionally the `conn_events` channel will be closed, but the order w.r.t
    /// the shutdown signal is undefined.
    fn entrypoint(
        self,
        shutdown: ShutdownSignal,
        conn_events: impl Stream<Item = ConnectionUpdate<IO>> + MaybeSend + MaybeSync + 'static,
    ) -> impl Future<Output = ()> + MaybeSend;
}

/// The entrypoint for the non-FFI layer of the client library.
///
/// This struct exists to provide an indirection point / impl of
/// [`LibraryEntrypoint`] callable from the FFI layer.
#[derive(Debug)]
pub struct Main<V, C> {
    /// Reference counted metadata describing the host application, reported to
    /// the backend in the [`ClientToServer::ClientHello`].
    ///
    /// [`ClientToServer::ClientHello`]:
    ///     crate::codec::ClientToServer::ClientHello
    app_info: AppInfo,

    /// The verifier of payload signatures used by all connections driven by
    /// this entrypoint.
    verifier: V,

    /// The maximum total payload size (in bytes) of dispatch requests per
    /// connection that may be pending deferred verification at any one time.
    max_deferred_payload_bytes: usize,
    /// The platform capabilities used by this entrypoint and the connections
    /// it drives: sleeping, clocks and task spawning. On native hosts this is
    /// tokio-backed; a single-threaded wasm host supplies event-loop-backed
    /// implementations instead.
    capabilities: C,

    /// Optional watcher notified with the active connection ID when a
    /// connection completes its handshake, and reset to `None` on
    /// disconnect or shutdown (mirrors upstream PR #401).
    connection_id_tx: Option<watch::Sender<Option<ConnectionId>>>,
}

impl<C> Main<TrustStore<2, CertCache>, C> {
    /// Construct a new [`Main`] entrypoint, reporting `app_info` to the backend
    /// as part of the connection handshake, using `capabilities` for timers,
    /// clocks and task spawning.
    pub fn new(app_info: AppInfo, capabilities: C) -> Self {
        // Build the trust store with the specified roots.
        let verifier = TrustStore::new(
            [R1.clone(), R2.clone()],
            CertCache::new(DEFAULT_APPROX_MAX_CERT_CACHE_BYTES as _),
        );

        Self {
            app_info,
            verifier,
            max_deferred_payload_bytes: DEFAULT_MAX_DEFERRED_PAYLOAD_BYTES,
            capabilities,
            connection_id_tx: None,
        }
    }
}

impl<V, C> Main<V, C> {
    /// Attach a watch channel that publishes the active [`ConnectionId`]
    /// once the handshake completes, and resets it to `None` on disconnect
    /// or shutdown (mirrors upstream PR #401).
    pub fn with_connection_id_watcher(mut self) -> (Self, watch::Receiver<Option<ConnectionId>>) {
        let (tx, rx) = watch::channel(None);
        self.connection_id_tx = Some(tx);
        (self, rx)
    }

    /// Replace the signature verifier with `v`, reducing the security of this
    /// client to whatever `v` enforces.
    ///
    /// This is available in debug builds only, for use by test harnesses.
    #[cfg(debug_assertions)]
    pub fn with_testing_verifier<U>(self, v: U) -> Main<U, C> {
        error!("TESTING MODE: overriding signature verifier - security is reduced");

        Main {
            app_info: self.app_info,
            verifier: v,
            max_deferred_payload_bytes: self.max_deferred_payload_bytes,
            capabilities: self.capabilities,
            connection_id_tx: self.connection_id_tx,
        }
    }

    /// Set the maximum total payload size (in bytes) of dispatch requests per
    /// connection that may be held pending deferred verification (awaiting a
    /// missing certificate) at any one time.
    ///
    /// Dispatch requests that would exceed this limit are not delivered, and an
    /// error is returned to the server.
    pub fn with_max_deferred_payload_bytes(mut self, max: usize) -> Self {
        self.max_deferred_payload_bytes = max;
        self
    }
}

impl<IO, V, C> LibraryEntrypoint<IO> for Main<V, C>
where
    IO: Connection,
    V: AttestationVerifier + 'static,
    C: SleepCapability + ClockCapability + ExecutorCapability + MaybeSend + MaybeSync + 'static,
{
    async fn entrypoint(
        self,
        shutdown: ShutdownSignal,
        conn_events: impl Stream<Item = ConnectionUpdate<IO>> + MaybeSend + MaybeSync + 'static,
    ) {
        let instance_state = Arc::new(InstanceState::default());

        info!(
            version = %env!("CARGO_PKG_VERSION"),
            commit = %instance_state.version().commit().unwrap_or("unknown"),
            app_name = %self.app_info.name(),
            app_version = %self.app_info.version(),
            "starting rc-x509-client instance"
        );

        let Self {
            app_info,
            verifier,
            max_deferred_payload_bytes,
            capabilities,
            connection_id_tx,
        } = self;
        let verifier = Arc::new(verifier);

        // Begin processing the connection events. The spawned task is
        // aborted if the returned handle is dropped (i.e. if the entrypoint
        // unwinds before shutdown completes), and joined once shutdown is
        // signalled.
        let conn_events = capabilities.clone().spawn(handle_connection_events(
            shutdown.clone(),
            conn_events,
            instance_state,
            app_info,
            verifier,
            max_deferred_payload_bytes,
            capabilities.clone(),
            connection_id_tx,
        ));

        // Wait forever for the shutdown signal.
        shutdown.wait_for_shutdown().await;

        //
        // Graceful shutdown has begun.
        //

        info!("stopping rc-x509-client");

        // Wait for the connection event loop to complete, which internally
        // shuts down and waits for for the active connection to complete.
        // Joining consumes the handle, so the task is not aborted here.
        if let Err(e) = conn_events.join().await {
            error!(error=%e, "connection event loop panic");
        }

        info!("stopped rc-x509-client instance");
    }
}

/// Process the stream of connection state changes from the host application.
///
/// # Graceful Shutdown
///
/// `incoming` is closed to signal this function should close any existing
/// connections and exit.
async fn handle_connection_events<IO, V, C>(
    shutdown: ShutdownSignal,
    incoming: impl Stream<Item = ConnectionUpdate<IO>> + MaybeSend + MaybeSync + 'static,
    instance_state: Arc<InstanceState>,
    app_info: AppInfo,
    verifier: Arc<V>,
    max_deferred_payload_bytes: usize,
    capabilities: C,
    connection_id_tx: Option<watch::Sender<Option<ConnectionId>>>,
) where
    IO: Connection,
    V: AttestationVerifier + 'static,
    C: SleepCapability + ClockCapability + ExecutorCapability + MaybeSend + MaybeSync + 'static,
{
    debug!("starting connection event handler");

    // A single connection can be active at any one time.
    //
    // TODO: this assumes the host opens a single connection - this needs to be
    // enforced at the FFI API.
    let mut active_conn: Option<ActiveConn<C::Handle>> = None;

    pin!(incoming);
    loop {
        let event = tokio::select! {
            v = incoming.next() => v,
            _ = shutdown.wait_for_shutdown() => {
                debug!("gracefully stopping connection event handler");
                if let Some(tx) = &connection_id_tx {
                    tx.send_replace(None);
                }
                if let Some(v) = active_conn.take() {
                    v.stop().await;
                }
                return;
            }
        };

        let event = match event {
            Some(v) => v,
            None => {
                debug!("connection event stream closed");
                if let Some(tx) = &connection_id_tx {
                    tx.send_replace(None);
                }
                if let Some(v) = active_conn.take() {
                    v.stop().await;
                }
                return;
            }
        };

        debug!(?event, "received connection lifecycle event");

        match event.into_event() {
            ConnectionEvent::Init => debug!("new connection registered"),
            ConnectionEvent::Connected(io, mut dispatch, endpoint_hostname) => {
                debug!(
                    %endpoint_hostname,
                    "connection established"
                );

                let stop = shutdown.child_token();
                let dispatch_stream = dispatch.take_recv_stream().expect("first call");
                let delegate = MessageDelegate::new_with_connection_id_tx(
                    stop.clone(),
                    Arc::clone(&instance_state),
                    dispatch,
                    app_info.clone(), // Refclone
                    endpoint_hostname,
                    Arc::clone(&verifier),
                    max_deferred_payload_bytes,
                    capabilities.clone(),
                    connection_id_tx.clone(),
                );
                let conn = ConnectionActor::new(
                    io,
                    stop.clone(),
                    delegate,
                    dispatch_stream,
                    Arc::clone(&instance_state),
                    capabilities.clone(),
                );
                let task = capabilities.spawn(conn.run());

                let old = active_conn.replace(ActiveConn { task, stop });
                if let Some(v) = old {
                    v.stop().await;
                }
            }
            ConnectionEvent::Disconnected => {
                if let Some(tx) = &connection_id_tx {
                    tx.send_replace(None);
                }
                if let Some(v) = active_conn.take() {
                    v.stop().await;
                }
            }
            ConnectionEvent::Release => debug!("connection released"),
        }
    }
}

/// A container that holds the active connection.
struct ActiveConn<H: TaskHandle> {
    task: H,
    stop: CancellationToken,
}

impl<H: TaskHandle> ActiveConn<H> {
    /// Shutdown and wait for the connection control loop to exit.
    async fn stop(self) {
        debug!("stopping connection");
        self.stop.cancel();

        debug!("waiting for connection stop");
        if let Err(e) = self.task.join().await {
            error!(error=%e, "connection shutdown failure");
            return;
        }

        debug!("connection shutdown complete");
    }
}
