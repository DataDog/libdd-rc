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

#![no_main]

//! This fuzzer drives a series of arbitrary [`ServerToClient`] messages
//! directly into the connection actor.
//!
//! Run this fuzz with:
//!
//! ```shell
//! RUSTFLAGS="--cfg tracing_unstable" N=$(($(nproc)-1)) \
//!     cargo +nightly fuzz \
//!     run message_delivery -- \
//!     -print_final_stats=1 \
//!     -malloc_limit_mb=256 \
//!     -jobs=$N \
//!     -workers=$N
//! ```
//!
//! Generate a coverage report for the resulting corpus with:
//!
//! ```shell
//! ./scripts/fuzz-coverage.sh lib/rc-x509-client message_delivery
//! ```
//!
//! ## Fuzzing Coverage Optimisations
//!
//! * Generating the [`ServerToClient`] directly bypasses the protobuf
//!   deserialisation, allowing the fuzzer to explore client logic instead of
//!   the deserialisation code (which is covered in the `ffi_io` fuzz target).
//!
//! * Connection ID verification is disabled by enabling the "fuzzing" feature
//!   on [`rc_x509_client`]. The fuzzer will ~never generate the correct
//!   connection ID handshake response, so this is required for effective
//!   fuzzing.
//!
//! * Payload signature verification is relaxed by swapping in the
//!   [`FuzzVerifier`]. The fuzzer will ~never generate a valid signature, so
//!   this is required to explore the message handling logic beyond the
//!   verification step. Pushed certificates are still added to a real
//!   [`TrustStore`] and a missing signing certificate is still reported, so the
//!   trust store and deferred verification logic is explored.
//!
//! * Certificates pushed by the server are either arbitrary bytes, or a
//!   structure-aware mutation of a known-good template certificate (see
//!   [`der`]). Random bytes ~never form a valid X509 certificate, and
//!   byte-level mutations of a valid certificate ~never preserve the nested DER
//!   lengths, so without this the fuzzer cannot explore beyond certificate
//!   parsing.

#[path = "../helpers/der.rs"]
mod der;

use std::{
    pin::Pin,
    sync::{LazyLock, OnceLock},
    task::{Context, Poll},
    vec,
};

use arbitrary::Arbitrary;
use futures::Stream;
use libfuzzer_sys::fuzz_target;
use rc_crypto::{
    Signature,
    certificate::{Certificate, id::CertId},
};
use rc_x509_client::{
    AppInfo, EndpointHostname, Payload, ShutdownSignal,
    codec::{ClientToServer, DecodingError, ServerToClient},
    connection::{AttestationVerifier, ConnectionEvent, ConnectionUpdate},
    dispatch::new_dispatcher_interconnect,
    entrypoint::{LibraryEntrypoint, Main},
    host_runtime::{Connection, ConnectionErr},
};
use rc_x509_roots::{R1, R2};
use rc_x509_trust::{
    cert::{UntrustedCert, UntrustedCertBytes},
    trust_store::{MemoryCertCache, TrustStore, VerificationError},
};
use tokio::sync::{mpsc, oneshot};
use tokio_stream::wrappers::ReceiverStream;

fuzz_target!(|msgs: Vec<FuzzMessage>| {
    runtime().block_on(run(msgs.into_iter().map(ServerToClient::from).collect()));
});

/// A message delivered to the client.
#[derive(Debug, Arbitrary)]
enum FuzzMessage {
    /// An arbitrary message.
    Message(ServerToClient),

    /// A certificate push, containing certificates that are likely to parse.
    CertificatePush(Vec<FuzzCert>),
}

impl From<FuzzMessage> for ServerToClient {
    fn from(v: FuzzMessage) -> Self {
        match v {
            FuzzMessage::Message(v) => v,
            FuzzMessage::CertificatePush(certs) => {
                Self::CertificatePush(certs.into_iter().map(UntrustedCertBytes::from).collect())
            }
        }
    }
}

/// A certificate included in a [`FuzzMessage::CertificatePush`].
#[derive(Debug, Arbitrary)]
enum FuzzCert {
    /// Arbitrary bytes.
    Raw(UntrustedCertBytes),

    /// A template certificate (selected modulo the number of templates) with
    /// the DER-aware `mutations` applied.
    Template {
        template: u8,
        mutations: Vec<der::Mutation>,
    },
}

impl From<FuzzCert> for UntrustedCertBytes {
    fn from(v: FuzzCert) -> Self {
        match v {
            FuzzCert::Raw(v) => v,
            FuzzCert::Template {
                template,
                mutations,
            } => {
                let t = &TEMPLATES[usize::from(template) % TEMPLATES.len()];
                Self::new(der::mutate_and_encode(t, mutations))
            }
        }
    }
}

/// Known-good certificates used as the basis of DER-aware mutations.
static TEMPLATES: LazyLock<Vec<der::Node>> = LazyLock::new(|| {
    let leaf = Certificate::from_pem(include_bytes!("../templates/leaf.pem")).expect("valid PEM");

    [R1.as_der_slice(), R2.as_der_slice(), leaf.as_der_slice()]
        .into_iter()
        .map(|v| der::parse(v).expect("valid DER template"))
        .collect()
});

/// A async runtime used for repeated fuzz cases.
fn runtime() -> &'static tokio::runtime::Runtime {
    static RUNTIME: OnceLock<tokio::runtime::Runtime> = OnceLock::new();
    RUNTIME.get_or_init(|| {
        tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .expect("runtime construction")
    })
}

#[cfg(not(debug_assertions))]
async fn run(msgs: Vec<ServerToClient>) {
    panic!("this fuzz harness requires debug_assertions to be enabled (dev build)")
}

/// Initialise a connection actor via the [`Main::entrypoint()`], deliver `msgs`
/// to it, and then trigger a graceful shutdown once all messages have been
/// processed.
#[cfg(debug_assertions)]
async fn run(msgs: Vec<ServerToClient>) {
    // This channel is closed by FuzzIO when the last message is read by the
    // actor.
    let (done_tx, done_rx) = oneshot::channel();

    // Initialise the FuzzIO which acts as a stream of incoming messages from
    // the server, closing the above channel once all messages have been read.
    let io = FuzzIO {
        from_server: Some(MessageStream {
            msgs: msgs.into_iter(),
            done: Some(done_tx),
        }),
    };

    let (shutdown, shutdown_ctl) = ShutdownSignal::new();
    let (events_tx, events_rx) = mpsc::channel(1);

    let client = Main::new(AppInfo::new("rc-x509-client-fuzz", "0.0.0"))
        .with_testing_verifier(FuzzVerifier::default()); // Skip signature checks.

    let driver = tokio::spawn(client.entrypoint(shutdown, ReceiverStream::new(events_rx)));

    // Init a dispatch interconnect, and keep it alive by holding onto all
    // handles.
    let (publisher, _dispatch_stream, _dispatch_responder) = new_dispatcher_interconnect();

    // Drive the initialisation of a connection actor.
    events_tx
        .send(ConnectionUpdate::new(ConnectionEvent::Connected(
            io,
            publisher,
            EndpointHostname::try_from("config.datadoghq.com".to_string()).unwrap(),
        )))
        .await
        .expect("channel alive");

    // Wait until the actor has consumed and every message in `msgs`.
    done_rx
        .await
        .expect("connection actor must run to completion");

    // Trigger a graceful stop and block for it to complete.
    shutdown_ctl.shutdown_now();
    driver.await.expect("entrypoint task must not panic");
}

/// A [`Connection`] whose incoming stream is a fixed series of fuzzed
/// messages.
#[derive(Debug)]
struct FuzzIO {
    from_server: Option<MessageStream>,
}

impl Connection for FuzzIO {
    type Incoming = MessageStream;

    async fn send(&mut self, _payload: ClientToServer) -> Result<(), ConnectionErr> {
        Ok(())
    }

    fn take_recv_stream(&mut self) -> Option<Self::Incoming> {
        self.from_server.take()
    }
}

/// A [`Stream`] impl that yields each message, and then signals `done` the
/// first time it is polled again after exhausting `msgs`.
#[derive(Debug)]
struct MessageStream {
    msgs: vec::IntoIter<ServerToClient>,
    done: Option<oneshot::Sender<()>>,
}

impl Stream for MessageStream {
    type Item = Result<ServerToClient, DecodingError>;

    fn poll_next(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<Option<Self::Item>> {
        let this = self.get_mut();
        if let Some(v) = this.msgs.next() {
            return Poll::Ready(Some(Ok(v)));
        }
        if let Some(done) = this.done.take() {
            let _ = done.send(());
        }
        Poll::Ready(None)
    }
}

/// An [`AttestationVerifier`] backed by a real [`TrustStore`], that accepts
/// all payloads signed by a known certificate without validating their
/// signatures or certificate chains.
#[derive(Debug)]
#[cfg(debug_assertions)]
struct FuzzVerifier(TrustStore<2, MemoryCertCache>);

#[cfg(debug_assertions)]
impl Default for FuzzVerifier {
    fn default() -> Self {
        Self(TrustStore::new(
            [R1.clone(), R2.clone()],
            MemoryCertCache::new(1024 * 1024),
        ))
    }
}

#[cfg(debug_assertions)]
impl rc_x509_client::ProdSealed for FuzzVerifier {}

#[cfg(debug_assertions)]
impl AttestationVerifier for FuzzVerifier {
    fn verify(
        &self,
        signing_cert_id: &CertId,
        signature: &Signature,
        payload: &Payload,
        endpoint: &EndpointHostname,
    ) -> Result<(), VerificationError> {
        match self
            .0
            .verify(signing_cert_id, signature, payload.as_bytes(), endpoint)
        {
            // A missing signer cert causes the verification to be deferred
            // until it is pushed, which is logic worth exploring.
            Err(e @ VerificationError::MissingLeafCert(_)) => Err(e),

            // Otherwise the fuzzer will ~never produce a valid chain and
            // signature, so accept it.
            Ok(()) | Err(_) => Ok(()),
        }
    }

    fn add<U>(&self, certs: U)
    where
        U: Iterator<Item = UntrustedCert>,
    {
        self.0.add(certs);
    }

    fn cert_cache_filter(&self) -> Option<std::sync::Arc<rc_x509_proto_helpers::CertFuseFilter>> {
        // There is no certificate cache.
        None
    }
}
