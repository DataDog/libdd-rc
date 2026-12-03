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

//! Differential oracle for `ddrc-webpki` (lib/rc-x509-thin/webpki).
//!
//! [`libdd`] is the libdd-rc decision: the `DetachedSignature` checks of
//! `rc-x509-client` (a standalone prost decode, then `Signature` and
//! `CertId`), then `rc_x509_trust::TrustStore::verify`. [`webpki`] and
//! [`capi`] give the same bytes to `ddrc_webpki::verify` and to the C entry
//! point `ddrc_webpki_verify`. The crypto is aws-lc-rs in each case.

// The C entry point needs unsafe code: raw pointers and an extern callback.
#![allow(unsafe_code)]

use std::ffi::c_void;
use std::time::{SystemTime, UNIX_EPOCH};

use aws_lc_rs::signature::{ECDSA_P256_SHA256_ASN1, UnparsedPublicKey};
use bytes::Bytes;
use ddrc_thin::{Kind, Slices};
use rc_crypto::{Signature, certificate::Certificate, certificate::id::CertId};
use rc_x509_proto::signature::v1::DetachedSignature;
use rc_x509_roots::RootCertificate;
use rc_x509_test_helpers::test_issuer::TestChain;
use rc_x509_trust::{
    EndpointHostname,
    cert::UntrustedCert,
    trust_store::{MemoryCertCache, TrustStore, VerificationError},
};
use rustls_pki_types::SignatureVerificationAlgorithm;

// Dev-dependencies of the integration tests only.
#[cfg(test)]
use proptest as _;
#[cfg(test)]
use rcgen as _;

// Used through `ddrc_webpki_capi::ddrc_webpki_verify` and by the tests.

/// The libdd-rc stage that rejected the input, or `None` for accepted.
pub type Stage = Option<&'static str>;

/// One input, as the bytes that both implementations see.
#[derive(Debug, Clone)]
pub struct Case {
    /// The trusted root (DER).
    pub root: Vec<u8>,
    /// The intermediates (root to leaf), then the leaf (DER).
    pub certs: Vec<Vec<u8>>,
    /// The endpoint hostname.
    pub host: Vec<u8>,
    /// The signed payload.
    pub payload: Vec<u8>,
    /// A serialized `DetachedSignature`.
    pub envelope: Vec<u8>,
}

impl Case {
    /// The leaf of `chain` signs `payload`.
    pub fn signed(chain: &TestChain, host: &str, payload: &[u8]) -> Self {
        let s = chain.leaf.sign(payload);
        let id = chain.leaf.cert().cert_id().as_dangerous_comparable();
        Self {
            root: chain.root.cert().as_der_slice().to_vec(),
            certs: chain
                .intermediates
                .iter()
                .chain([&chain.leaf])
                .map(|i| i.cert().as_der_slice().to_vec())
                .collect(),
            host: host.as_bytes().to_vec(),
            payload: payload.to_vec(),
            envelope: envelope(id.as_bytes(), s.as_ref()),
        }
    }

    /// `certs` as a certificate list: each DER after a 4-byte LE length.
    pub fn cert_list(certs: &[Vec<u8>]) -> Vec<u8> {
        let mut out = vec![];
        for d in certs {
            out.extend((d.len() as u32).to_le_bytes());
            out.extend(d);
        }
        out
    }
}

/// A serialized `DetachedSignature`.
pub fn envelope(cert_id: &[u8], signature: &[u8]) -> Vec<u8> {
    rc_x509_proto::encode(&DetachedSignature {
        cert_id: Bytes::copy_from_slice(cert_id),
        signature: Bytes::copy_from_slice(signature),
    })
    .to_vec()
}

/// The wall clock in Unix seconds. libdd-rc uses `UnixTime::now()`.
pub fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("clock after 1970")
        .as_secs()
}

/// The libdd-rc decision for `c`.
pub fn libdd(c: &Case) -> Stage {
    let Ok(root) = Certificate::from_der(c.root.clone()) else {
        return Some("Setup");
    };
    let Some(host) = String::from_utf8(c.host.clone())
        .ok()
        .and_then(|h| EndpointHostname::try_from(h).ok())
    else {
        return Some("Setup");
    };
    let Ok(env) = rc_x509_proto::decode::<DetachedSignature>(c.envelope.as_slice()) else {
        return Some("Envelope");
    };
    if env.signature.is_empty() {
        return Some("Envelope");
    }
    let Ok(s) = Signature::try_from(env.signature.as_ref()) else {
        return Some("Envelope");
    };
    let Ok(id) = CertId::try_from(env.cert_id.to_vec()) else {
        return Some("Envelope");
    };
    let store = TrustStore::new(
        [RootCertificate::from_trusted_cert(root)],
        MemoryCertCache::new(1 << 20),
    );
    store.add(
        c.certs
            .iter()
            .filter_map(|d| UntrustedCert::from_der(d.clone()).ok()),
    );
    match store.verify(&id, &s, &c.payload, &host) {
        Ok(()) => None,
        Err(VerificationError::MissingLeafCert(_)) => Some("MissingLeafCert"),
        Err(VerificationError::ChainBuild(_)) => Some("ChainBuild"),
        Err(VerificationError::ChainVerify { .. }) => Some("ChainVerify"),
        Err(VerificationError::Signature(_)) => Some("Signature"),
    }
}

fn p256(key: &[u8], msg: &[u8], sig: &[u8]) -> bool {
    UnparsedPublicKey::new(&ECDSA_P256_SHA256_ASN1, key)
        .verify(msg, sig)
        .is_ok()
}

/// `ddrc_webpki::verify` on the bytes of `c`, with the P-256 SHA-256 set of
/// the mobile builds (the test chains use only P-256).
pub fn webpki(c: &Case, now: u64) -> Kind {
    let roots = [c.root.as_slice()];
    let certs: Vec<&[u8]> = c.certs.iter().map(Vec::as_slice).collect();
    let algs: &[&dyn SignatureVerificationAlgorithm] = &[webpki_aws_lc::ECDSA_P256_SHA256];
    ddrc_webpki::verify(
        &Slices(&roots),
        &Slices(&certs),
        &c.host,
        now,
        &c.payload,
        &c.envelope,
        algs,
        &mut p256,
    )
}

/// The webpki aws-lc-rs P-256 algorithm, as libdd-rc selects it.
mod webpki_aws_lc {
    pub(crate) use webpki::aws_lc_rs::ECDSA_P256_SHA256;
}

/// The C callback of [`capi`]: aws-lc-rs P-256 with SHA-256.
unsafe extern "C" fn c_verify(
    ctx: *mut c_void,
    alg: i32,
    key: *const u8,
    key_len: usize,
    msg: *const u8,
    msg_len: usize,
    sig: *const u8,
    sig_len: usize,
) -> bool {
    // SAFETY: ddrc_webpki_verify gives valid slices for the call, and ctx is
    // the counter of `capi`.
    unsafe {
        *(ctx as *mut u32) += 1;
        let s = |p: *const u8, n: usize| {
            if n == 0 {
                &[][..]
            } else {
                std::slice::from_raw_parts(p, n)
            }
        };
        alg == 0 && p256(s(key, key_len), s(msg, msg_len), s(sig, sig_len))
    }
}

/// The C entry point on the bytes of `c`: the result and the number of
/// callback calls.
pub fn capi(c: &Case, now: u64) -> (i32, u32) {
    let roots = Case::cert_list(std::slice::from_ref(&c.root));
    let certs = Case::cert_list(&c.certs);
    let mut calls = 0u32;
    // SAFETY: every pointer is valid for its length during the call.
    let k = unsafe {
        ddrc_webpki_ffi::ddrc_webpki_verify(
            roots.as_ptr(),
            roots.len(),
            certs.as_ptr(),
            certs.len(),
            c.host.as_ptr(),
            c.host.len(),
            now as i64,
            c.payload.as_ptr(),
            c.payload.len(),
            c.envelope.as_ptr(),
            c.envelope.len(),
            Some(c_verify),
            &mut calls as *mut u32 as *mut c_void,
        )
    };
    (k, calls)
}

/// The libdd-rc stage of a `Kind`: `ChainVerify:PathLen` is `ChainVerify`.
pub fn stage(k: Kind) -> Stage {
    k.libdd_rc_error().map(|e| e.split(':').next().unwrap_or(e))
}

/// Asserts that `ddrc-webpki` (Rust API and C entry point) has the libdd-rc
/// verdict for `c`, and, with `stages`, the same stage.
pub fn assert_same(c: &Case, stages: bool) {
    let want = libdd(c);
    let t = now();
    let got = webpki(c, t);
    assert_eq!(
        want.is_none(),
        got == Kind::Accepted,
        "verdict: libdd-rc={want:?} ddrc-webpki={got:?}\n{c:?}"
    );
    if stages {
        assert_eq!(
            want,
            stage(got),
            "stage: libdd-rc={want:?} ddrc-webpki={got:?}\n{c:?}"
        );
    }
    let (k, calls) = capi(c, t);
    assert_eq!(k, got as i32, "C entry point: {k} vs {got:?}\n{c:?}");
    assert!(calls <= 8, "{calls} callback calls");
}
