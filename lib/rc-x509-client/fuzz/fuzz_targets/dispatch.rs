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

//! This fuzzer drives dispatch requests, and the certificate pushes needed to
//! verify them, into a connection actor in the active state.
//!
//! Run this fuzz with:
//!
//! ```shell
//! RUSTFLAGS="--cfg tracing_unstable" N=$(($(nproc)-1)) \
//!     cargo +nightly fuzz \
//!     run --fuzz-dir lib/rc-x509-client/fuzz dispatch -- \
//!     -print_final_stats=1 \
//!     -malloc_limit_mb=256 \
//!     -jobs=$N \
//!     -workers=$N
//! ```
//!
//! Generate a coverage report for the resulting corpus with:
//!
//! ```shell
//! ./scripts/fuzz-coverage.sh lib/rc-x509-client dispatch
//! ```
//!
//! ## Fuzzing Coverage Optimisations
//!
//! Unlike the `message_delivery` fuzz target, payload signatures are verified
//! by a real [`TrustStore`] so the happy path and every verification failure
//! can be explored. To make this possible:
//!
//! * The store trusts the root of a set of pre-generated [`TestChain`]s (see
//!   [`CHAINS`]), and dispatch requests can be signed by any certificate in
//!   these chains (see [`FuzzSignature::Chain`]). The fuzzer will ~never forge
//!   a valid signature. Both valid and invalid (expired, forged, too long, etc)
//!   chains are included.
//!
//! * The chains can be pushed to the client, optionally omitting a certificate
//!   (see [`FuzzMessage::ChainPush`]) to explore the deferred verification
//!   logic.
//!
//! * Connection ID verification is disabled by enabling the "fuzzing" feature
//!   on [`rc_x509_client`], the handshake can be completed before the fuzzed
//!   messages are delivered (see [`FuzzInput::handshake`]), and dispatch
//!   requests can target the agreed connection ID (see
//!   [`FuzzConnectionId::Current`]). The fuzzer will ~never produce a matching
//!   connection ID otherwise.

#[path = "../helpers/harness.rs"]
mod harness;

use std::sync::LazyLock;

use arbitrary::Arbitrary;
use bytes::Bytes;
use libfuzzer_sys::fuzz_target;
use rc_crypto::connection_id::UntrustedConnectionId;
use rc_x509_client::{
    Payload,
    codec::{DetachedSignature, ServerToClient},
    host_runtime::CorrelationId,
};
// Dependency of the `message_delivery` fuzz target, unused here.
use rc_x509_proto_helpers as _;
use rc_x509_roots::R1;
use rc_x509_test_helpers::test_issuer::{
    CaSignerLeaf, ChainMutator, CriticalExtensionIntermediate, CriticalExtensionLeaf,
    ExpiredIntermediate, ExpiredLeaf, ForgedIntermediate, ForgedLeaf, FutureValidLeaf, Identity,
    MismatchedLeafSan, MissingIntermediate, NonCaIntermediate, OrphanLeaf, PathLenViolation,
    PreEpochLeaf, SelfReferentialCertIds, TestCA, TestChain, ValidChain,
};
use rc_x509_trust::{
    cert::UntrustedCertBytes,
    chain::MAX_INTERMEDIATES,
    trust_store::{MemoryCertCache, TrustStore},
};

fuzz_target!(|input: FuzzInput| {
    // Verify payloads against the test CA that issued CHAINS, and a production
    // root (that the fuzzer cannot produce a chain for).
    let verifier = TrustStore::new(
        [CA.root_cert(), R1.clone()],
        MemoryCertCache::new(1024 * 1024),
    );

    harness::runtime().block_on(harness::run(input.into_messages(), verifier, ENDPOINT));
});

/// The endpoint the client is connected to, which must match the SAN of the
/// [`CHAINS`] leaf certificates for signatures to verify.
const ENDPOINT: &str = "leaf.itsallbroken.com";

/// The connection ID agreed when [`FuzzInput::handshake`] is true.
const HANDSHAKE_ID: [u8; 16] = [42; 16];

/// The CA that issues all [`CHAINS`].
static CA: TestCA = TestCA::new();

/// Certificate chains issued by [`CA`], used to sign dispatch payloads.
///
/// The keys are randomly generated once per process, so the exact bytes vary
/// between runs, but the structure of each chain is stable.
static CHAINS: LazyLock<Vec<TestChain>> = LazyLock::new(|| {
    vec![
        build(0, ValidChain::default()),
        build(1, ValidChain::default()),
        build(2, ValidChain::default()),
        build(MAX_INTERMEDIATES as u8 + 1, ValidChain::default()),
        build(2, ExpiredLeaf::default()),
        build(2, FutureValidLeaf::default()),
        build(2, PreEpochLeaf::default()),
        build(2, ForgedLeaf::default()),
        build(2, OrphanLeaf::default()),
        build(2, MismatchedLeafSan::default()),
        build(2, CriticalExtensionLeaf::default()),
        build(2, CaSignerLeaf::default()),
        build(2, PathLenViolation::default()),
        build(2, SelfReferentialCertIds::default()),
        build(2, MissingIntermediate::new(0)),
        build(2, ExpiredIntermediate::new(0)),
        build(2, ForgedIntermediate::new(0)),
        build(2, NonCaIntermediate::new(0)),
        build(2, CriticalExtensionIntermediate::new(0)),
    ]
});

fn build(n_intermediates: u8, mutator: impl ChainMutator) -> TestChain {
    TestChain::build(&CA, n_intermediates, &mutator)
}

/// Return the chain at `idx` (modulo the number of chains).
fn chain(idx: u8) -> &'static TestChain {
    &CHAINS[usize::from(idx) % CHAINS.len()]
}

/// Return the non-root certificates in `chain`, ordered from leaf to root.
fn chain_certs(chain: &TestChain) -> impl Iterator<Item = &Identity> {
    std::iter::once(&chain.leaf).chain(chain.intermediates.iter().rev())
}

/// Return the certificate at `idx` (modulo the number of certificates) in
/// `chain`, ordered from leaf to root.
fn chain_cert(chain: &TestChain, idx: u8) -> &Identity {
    let n = chain.intermediates.len() + 1;
    chain_certs(chain)
        .nth(usize::from(idx) % n)
        .expect("index within chain")
}

/// The top-level fuzz input.
#[derive(Debug, Arbitrary)]
struct FuzzInput {
    /// When true, a handshake ACK agreeing [`HANDSHAKE_ID`] is delivered
    /// before `msgs`, so `msgs` are processed in the active state.
    handshake: bool,

    /// The messages to deliver.
    msgs: Vec<FuzzMessage>,
}

impl FuzzInput {
    fn into_messages(self) -> Vec<ServerToClient> {
        let mut state = ConvertState::default();
        let mut out = Vec::with_capacity(self.msgs.len() + 1);

        if self.handshake {
            out.push(
                state.convert(FuzzMessage::Message(ServerToClient::ClientHelloAck {
                    connection_id: UntrustedConnectionId::new(
                        Bytes::new(),
                        Bytes::from_static(&HANDSHAKE_ID),
                    ),
                })),
            );
        }

        out.extend(self.msgs.into_iter().map(|v| state.convert(v)));
        out
    }
}

/// A message delivered to the client.
#[derive(Debug, Arbitrary)]
enum FuzzMessage {
    /// An arbitrary message.
    Message(ServerToClient),

    /// Push all non-root certificates in a chain from [`CHAINS`], optionally
    /// skipping one of them (by index, ordered from leaf to root, modulo the
    /// chain length).
    ChainPush { chain: u8, skip: Option<u8> },

    /// A dispatch request that is likely to pass validation.
    Dispatch(FuzzDispatch),
}

/// A dispatch request delivered to the client.
#[derive(Debug, Arbitrary)]
struct FuzzDispatch {
    connection_id: FuzzConnectionId,
    correlation_id: CorrelationId,
    payload: Vec<u8>,
    signature: FuzzSignature,
}

/// The connection ID a [`FuzzDispatch`] targets.
#[derive(Debug, Arbitrary)]
enum FuzzConnectionId {
    /// The connection ID agreed during the handshake (or empty if the
    /// handshake has not completed).
    Current,

    /// Arbitrary bytes.
    Raw(Vec<u8>),
}

/// The detached signature included in a [`FuzzDispatch`].
#[derive(Debug, Arbitrary)]
enum FuzzSignature {
    /// No signature.
    None,

    /// Arbitrary signature and signer cert ID bytes.
    Raw {
        cert_id: Vec<u8>,
        signature: Vec<u8>,
    },

    /// A signature generated by the certificate at index `signer` (ordered
    /// from leaf to root, modulo the chain length) in the chain at index
    /// `chain` in [`CHAINS`].
    Chain {
        chain: u8,
        signer: u8,
        kind: SignatureKind,
    },
}

/// The content signed in a [`FuzzSignature::Chain`].
#[derive(Debug, Arbitrary)]
enum SignatureKind {
    /// The dispatch payload.
    Valid,

    /// Some other payload, resulting in a signature mismatch.
    OtherPayload(Vec<u8>),
}

/// State tracked while converting [`FuzzMessage`] into [`ServerToClient`].
/// Return the connection ID the client accepts for `id`.
///
/// The client skips connection ID verification when built with `cfg(fuzzing)`.
#[cfg(fuzzing)]
fn accepted_connection_id(id: &UntrustedConnectionId) -> [u8; 16] {
    *id.clone().skip_verification().as_bytes()
}

#[cfg(not(fuzzing))]
fn accepted_connection_id(_id: &UntrustedConnectionId) -> [u8; 16] {
    unreachable!("fuzz targets must be built with cfg(fuzzing)")
}

#[derive(Debug, Default)]
struct ConvertState {
    /// The connection ID agreed by the first handshake ACK, if any.
    ///
    /// Only the first ACK can complete the handshake, as the client rejects
    /// any subsequent ACK.
    connection_id: Option<[u8; 16]>,
}

impl ConvertState {
    fn convert(&mut self, msg: FuzzMessage) -> ServerToClient {
        match msg {
            FuzzMessage::Message(v) => {
                if let ServerToClient::ClientHelloAck { connection_id } = &v {
                    self.connection_id
                        .get_or_insert(accepted_connection_id(connection_id));
                }
                v
            }
            FuzzMessage::ChainPush { chain: idx, skip } => {
                let chain = chain(idx);
                let n = chain.intermediates.len() + 1;
                let skip = skip.map(|v| usize::from(v) % n);

                ServerToClient::CertificatePush(
                    chain_certs(chain)
                        .enumerate()
                        .filter(|(i, _)| Some(*i) != skip)
                        .map(|(_, v)| UntrustedCertBytes::new(v.cert().as_der()))
                        .collect(),
                )
            }
            FuzzMessage::Dispatch(v) => self.dispatch(v),
        }
    }

    fn dispatch(&self, v: FuzzDispatch) -> ServerToClient {
        let FuzzDispatch {
            connection_id,
            correlation_id,
            payload,
            signature,
        } = v;

        let connection_id = match connection_id {
            FuzzConnectionId::Current => self
                .connection_id
                .map(|v| Bytes::copy_from_slice(&v))
                .unwrap_or_default(),
            FuzzConnectionId::Raw(v) => Bytes::from(v),
        };

        let payload = Payload::from(Bytes::from(payload));
        let detached_signature = match signature {
            FuzzSignature::None => None,
            FuzzSignature::Raw { cert_id, signature } => Some(DetachedSignature {
                cert_id: Bytes::from(cert_id),
                signature: Bytes::from(signature),
            }),
            FuzzSignature::Chain {
                chain: chain_idx,
                signer,
                kind,
            } => {
                let signer = chain_cert(chain(chain_idx), signer);
                let signature = match kind {
                    SignatureKind::Valid => signer.sign(payload.as_bytes()),
                    SignatureKind::OtherPayload(v) => signer.sign(&v),
                };

                Some(DetachedSignature {
                    cert_id: Bytes::copy_from_slice(
                        signer.cert().cert_id().as_dangerous_comparable().as_bytes(),
                    ),
                    signature: Bytes::copy_from_slice(signature.as_ref()),
                })
            }
        };

        ServerToClient::Dispatch {
            connection_id,
            correlation_id,
            payload,
            detached_signature,
        }
    }
}
