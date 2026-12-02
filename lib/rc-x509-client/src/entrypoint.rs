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
#[cfg(debug_assertions)]
use rc_crypto::certificate::{Certificate, InvalidPem};
#[cfg(debug_assertions)]
use rc_x509_roots::RootCertificate;
use rc_x509_roots::{R1, R2};
use rc_x509_trust::trust_store::{MemoryCertCache, TrustStore};
use tokio_util::sync::CancellationToken;
use tracing::{debug, error, info};

use tokio::pin;

use crate::{
    AbortOnDrop, ShutdownSignal,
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
pub trait LibraryEntrypoint<IO>: std::fmt::Debug + Send + Sync + 'static {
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
        conn_events: impl Stream<Item = ConnectionUpdate<IO>> + Send + Sync + 'static,
    ) -> impl Future<Output = ()> + Send;
}

/// The entrypoint for the non-FFI layer of the client library.
///
/// This struct exists to provide an indirection point / impl of
/// [`LibraryEntrypoint`] callable from the FFI layer.
#[derive(Debug)]
pub struct Main<V> {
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
}

impl Main<TrustStore<2, MemoryCertCache>> {
    /// Construct a new [`Main`] entrypoint, reporting `app_info` to the backend
    /// as part of the connection handshake.
    pub fn new(app_info: AppInfo) -> Self {
        // Build the trust store with the specified roots.
        let verifier = TrustStore::new(
            [R1.clone(), R2.clone()],
            MemoryCertCache::new(DEFAULT_APPROX_MAX_CERT_CACHE_BYTES as _),
        );

        Self {
            app_info,
            verifier,
            max_deferred_payload_bytes: DEFAULT_MAX_DEFERRED_PAYLOAD_BYTES,
        }
    }
}

#[cfg(debug_assertions)]
impl Main<TrustStore<2, MemoryCertCache>> {
    /// Trust only `root` when verifying payload signatures, instead of the
    /// production roots.
    ///
    /// This is available in debug builds only, for test harnesses and dev
    /// environments that sign with a throwaway root.
    pub fn with_testing_root(self, root: RootCertificate) -> Self {
        // A TrustStore holds exactly two roots; using the same one twice
        // trusts only it.
        self.with_testing_verifier(TrustStore::new(
            [root.clone(), root],
            MemoryCertCache::new(DEFAULT_APPROX_MAX_CERT_CACHE_BYTES as _),
        ))
    }

    /// Like [`Main::with_testing_root`], with the root given as a PEM-encoded
    /// certificate.
    ///
    /// This is available in debug builds only.
    pub fn with_testing_root_pem(self, pem: &[u8]) -> Result<Self, InvalidPem> {
        let root = RootCertificate::from_trusted_cert(Certificate::from_pem(pem)?);
        Ok(self.with_testing_root(root))
    }
}

impl<V> Main<V> {
    /// Replace the signature verifier with `v`, reducing the security of this
    /// client to whatever `v` enforces.
    ///
    /// This is available in debug builds only, for use by test harnesses.
    #[cfg(debug_assertions)]
    pub fn with_testing_verifier<U>(self, v: U) -> Main<U> {
        error!("TESTING MODE: overriding signature verifier - security is reduced");

        Main {
            app_info: self.app_info,
            verifier: v,
            max_deferred_payload_bytes: self.max_deferred_payload_bytes,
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

impl<IO, V> LibraryEntrypoint<IO> for Main<V>
where
    IO: Connection,
    V: AttestationVerifier + 'static,
{
    async fn entrypoint(
        self,
        shutdown: ShutdownSignal,
        conn_events: impl Stream<Item = ConnectionUpdate<IO>> + Send + Sync + 'static,
    ) {
        let instance_state = Arc::new(InstanceState::default());

        info!(
            version = %env!("CARGO_PKG_VERSION"),
            commit = %instance_state.version().commit().unwrap_or("unknown"),
            app_name = %self.app_info.name(),
            app_version = %self.app_info.version(),
            "starting rc-x509-client instance"
        );

        // Begin processing the connection events.
        let conn_events = AbortOnDrop::from(tokio::spawn(handle_connection_events(
            shutdown.clone(),
            conn_events,
            instance_state,
            self.app_info,
            Arc::new(self.verifier),
            self.max_deferred_payload_bytes,
        )));

        // Wait forever for the shutdown signal.
        shutdown.wait_for_shutdown().await;

        //
        // Graceful shutdown has begun.
        //

        info!("stopping rc-x509-client");

        // Wait for the connection event loop to complete, which internally
        // shuts down and waits for for the active connection to complete.
        if let Err(e) = conn_events.into_inner().await {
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
async fn handle_connection_events<IO, V>(
    shutdown: ShutdownSignal,
    incoming: impl Stream<Item = ConnectionUpdate<IO>> + Send + Sync + 'static,
    instance_state: Arc<InstanceState>,
    app_info: AppInfo,
    verifier: Arc<V>,
    max_deferred_payload_bytes: usize,
) where
    IO: Connection,
    V: AttestationVerifier + 'static,
{
    debug!("starting connection event handler");

    // A single connection can be active at any one time.
    //
    // TODO: this assumes the host opens a single connection - this needs to be
    // enforced at the FFI API.
    let mut active_conn: Option<ActiveConn> = None;

    pin!(incoming);
    loop {
        let event = tokio::select! {
            v = incoming.next() => v,
            _ = shutdown.wait_for_shutdown() => {
                debug!("gracefully stopping connection event handler");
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
                let delegate = MessageDelegate::new(
                    stop.clone(),
                    Arc::clone(&instance_state),
                    dispatch,
                    app_info.clone(), // Refclone
                    endpoint_hostname,
                    Arc::clone(&verifier),
                    max_deferred_payload_bytes,
                );
                let conn = ConnectionActor::new(
                    io,
                    stop.clone(),
                    delegate,
                    dispatch_stream,
                    Arc::clone(&instance_state),
                );
                let task = tokio::spawn(conn.run());

                let old = active_conn.replace(ActiveConn { task, stop });
                if let Some(v) = old {
                    v.stop().await;
                }
            }
            ConnectionEvent::Disconnected => {
                if let Some(v) = active_conn.take() {
                    v.stop().await;
                }
            }
            ConnectionEvent::Release => debug!("connection released"),
        }
    }
}

/// A container that holds the active connection.
struct ActiveConn {
    task: tokio::task::JoinHandle<()>,
    stop: CancellationToken,
}

impl ActiveConn {
    /// Shutdown and wait for the connection control loop to exit.
    async fn stop(self) {
        debug!("stopping connection");
        self.stop.cancel();

        debug!("waiting for connection stop");
        if let Err(e) = self.task.await {
            error!(error=%e, "connection shutdown failure");
            return;
        }

        debug!("connection shutdown complete");
    }
}

#[cfg(all(test, debug_assertions))]
mod tests {
    use assert_matches::assert_matches;
    use rc_x509_roots::R1_PEM;

    use super::*;

    #[test]
    fn test_testing_root_pem_accepts_a_certificate() {
        let main = Main::new(AppInfo::new("test", "0.0.0"));
        assert!(main.with_testing_root_pem(R1_PEM.as_bytes()).is_ok());
    }

    #[test]
    fn test_testing_root_pem_rejects_invalid_pem() {
        let main = Main::new(AppInfo::new("test", "0.0.0"));
        assert_matches!(
            main.with_testing_root_pem(b"bananas"),
            Err(InvalidPem::NoPEM)
        );
    }
}
