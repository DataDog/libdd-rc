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
// The fuzz harness is only functional in debug builds (see `harness::run()`).
#![cfg_attr(not(debug_assertions), allow(unused))]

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
//!   trust store and deferred verification logic is explored. See the
//!   `dispatch` fuzz target for coverage of the verification itself.
//!
//! * Certificates pushed by the server are either arbitrary bytes, or a
//!   structure-aware mutation of a known-good template certificate (see
//!   [`der`]). Random bytes ~never form a valid X509 certificate, and
//!   byte-level mutations of a valid certificate ~never preserve the nested DER
//!   lengths, so without this the fuzzer cannot explore beyond certificate
//!   parsing.

#[path = "../helpers/der.rs"]
mod der;
#[path = "../helpers/harness.rs"]
mod harness;

use std::sync::LazyLock;

use arbitrary::Arbitrary;
// Dependencies of the `dispatch` fuzz target, unused here.
use bytes as _;
use libfuzzer_sys::fuzz_target;
use rc_crypto::{
    Signature,
    certificate::{Certificate, id::CertId},
};
use rc_x509_client::{
    EndpointHostname, Payload, codec::ServerToClient, connection::AttestationVerifier,
};
use rc_x509_roots::{R1, R2};
use rc_x509_test_helpers as _;
use rc_x509_trust::{
    cert::{UntrustedCert, UntrustedCertBytes},
    trust_store::{MemoryCertCache, TrustStore, VerificationError},
};

fuzz_target!(|msgs: Vec<FuzzMessage>| {
    harness::runtime().block_on(harness::run(
        msgs.into_iter().map(ServerToClient::from).collect(),
        FuzzVerifier::default(), // Skip signature checks.
        "config.datadoghq.com",
    ));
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

/// An [`AttestationVerifier`] backed by a real [`TrustStore`], that accepts
/// all payloads signed by a known certificate without validating their
/// signatures or certificate chains.
#[derive(Debug)]
struct FuzzVerifier(TrustStore<2, MemoryCertCache>);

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

    fn crl_state(&self) -> Vec<rc_x509_trust::crl::CrlState> {
        // There are no CRLs.
        Vec::new()
    }

    fn add_crls<U>(&self, _crls: U) -> Result<(), rc_x509_trust::crl::CrlAcceptError>
    where
        U: Iterator<Item = rc_x509_trust::crl::UntrustedCrl>,
    {
        // All CRLs are accepted (and discarded).
        Ok(())
    }
}
