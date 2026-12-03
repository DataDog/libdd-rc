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

//! diff-run adapter for the option A prototype. Algorithms: libdd-rc
//! `ALLOWED_SIGNATURE_ALGORITHMS` (webpki aws-lc-rs), or P-256 SHA-256 only with `--p256-only`.
use aws_lc_rs::signature::{ECDSA_P256_SHA256_ASN1, UnparsedPublicKey};
use base64::{Engine, engine::general_purpose::STANDARD as B64};
use ddrc_thin::{Kind, Slices};
use pki_types::SignatureVerificationAlgorithm;
use serde::Deserialize;
use std::io::{BufRead, Write};
use webpki::aws_lc_rs as a;

#[derive(Deserialize)]
struct Input {
    #[serde(default)]
    id: String,
    trusted_roots: Vec<String>,
    certs: Vec<String>,
    endpoint_hostname: String,
    verification_time_unix: u64,
    payload: String,
    detached_signature: String,
}

static ALL: &[&dyn SignatureVerificationAlgorithm] = &[
    a::ECDSA_P256_SHA256,
    a::ECDSA_P256_SHA384,
    a::ECDSA_P256_SHA512,
    a::ECDSA_P384_SHA256,
    a::ECDSA_P384_SHA384,
    a::ECDSA_P384_SHA512,
    a::ECDSA_P521_SHA256,
    a::ECDSA_P521_SHA384,
    a::ECDSA_P521_SHA512,
    a::ED25519,
    a::RSA_PKCS1_2048_8192_SHA256,
    a::RSA_PKCS1_2048_8192_SHA384,
    a::RSA_PKCS1_2048_8192_SHA512,
    a::RSA_PKCS1_2048_8192_SHA256_ABSENT_PARAMS,
    a::RSA_PKCS1_2048_8192_SHA384_ABSENT_PARAMS,
    a::RSA_PKCS1_2048_8192_SHA512_ABSENT_PARAMS,
    a::RSA_PKCS1_3072_8192_SHA384,
];
static P256: &[&dyn SignatureVerificationAlgorithm] = &[a::ECDSA_P256_SHA256];

fn main() {
    let algs = if std::env::args().any(|a| a == "--p256-only") {
        P256
    } else {
        ALL
    };
    let mut out = std::io::stdout().lock();
    for line in std::io::stdin().lock().lines() {
        let line = line.unwrap();
        if line.trim().is_empty() {
            continue;
        }
        let i: Input = serde_json::from_str(&line).unwrap();
        let d = |s: &String| B64.decode(s).unwrap();
        let roots: Vec<Vec<u8>> = i.trusted_roots.iter().map(d).collect();
        let certs: Vec<Vec<u8>> = i.certs.iter().map(d).collect();
        let roots: Vec<&[u8]> = roots.iter().map(Vec::as_slice).collect();
        let certs: Vec<&[u8]> = certs.iter().map(Vec::as_slice).collect();
        let k = ddrc_webpki::verify(
            &Slices(&roots),
            &Slices(&certs),
            i.endpoint_hostname.as_bytes(),
            i.verification_time_unix,
            &d(&i.payload),
            &d(&i.detached_signature),
            algs,
            &mut |key, msg, sig| {
                UnparsedPublicKey::new(&ECDSA_P256_SHA256_ASN1, key)
                    .verify(msg, sig)
                    .is_ok()
            },
        );
        let o = serde_json::json!({
            "id": i.id,
            "verdict": if k == Kind::Accepted { "accept" } else { "reject" },
            "error": k.libdd_rc_error(),
            "detail": format!("{k:?}"),
        });
        writeln!(out, "{o}").unwrap();
        out.flush().unwrap();
    }
}
