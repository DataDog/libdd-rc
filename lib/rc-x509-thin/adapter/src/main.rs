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

//! The thin Rust adapter for `diff-run` (ffe-system-test-data
//! `ci/rc-detached-vectors`): one JSON object for each line on stdin and
//! stdout. The crypto is aws-lc-rs, the crypto of libdd-rc. `--p256-only`
//! turns on the mobile policy (`Crypto::p256_only`, the `mobile-p256` corpus
//! profile). The crypto still verifies every libdd-rc algorithm, so the chain
//! checks run exactly as in libdd-rc before the policy check.

use aws_lc_rs::signature::{self, UnparsedPublicKey, VerificationAlgorithm};
use base64::Engine;
use base64::engine::general_purpose::STANDARD as B64;
use ddrc_thin::{Algorithm, Crypto, Kind, Slices};
use serde::Deserialize;
use std::io::{BufRead, Write};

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

struct AwsLc {
    p256_only: bool,
}

impl Crypto for AwsLc {
    fn verify(&mut self, alg: Algorithm, key: &[u8], msg: &[u8], sig: &[u8]) -> bool {
        // The webpki aws_lc_rs algorithms that libdd-rc allows.
        let a: &'static dyn VerificationAlgorithm = match alg {
            Algorithm::EcdsaP256Sha256 => &signature::ECDSA_P256_SHA256_ASN1,
            Algorithm::EcdsaP256Sha384 => &signature::ECDSA_P256_SHA384_ASN1,
            Algorithm::EcdsaP256Sha512 => &signature::ECDSA_P256_SHA512_ASN1,
            Algorithm::EcdsaP384Sha256 => &signature::ECDSA_P384_SHA256_ASN1,
            Algorithm::EcdsaP384Sha384 => &signature::ECDSA_P384_SHA384_ASN1,
            Algorithm::EcdsaP384Sha512 => &signature::ECDSA_P384_SHA512_ASN1,
            Algorithm::EcdsaP521Sha256 => &signature::ECDSA_P521_SHA256_ASN1,
            Algorithm::EcdsaP521Sha384 => &signature::ECDSA_P521_SHA384_ASN1,
            Algorithm::EcdsaP521Sha512 => &signature::ECDSA_P521_SHA512_ASN1,
            Algorithm::Ed25519 => &signature::ED25519,
            Algorithm::RsaPkcs1Sha256 => &signature::RSA_PKCS1_2048_8192_SHA256,
            Algorithm::RsaPkcs1Sha384 => &signature::RSA_PKCS1_2048_8192_SHA384,
            Algorithm::RsaPkcs1Sha512 => &signature::RSA_PKCS1_2048_8192_SHA512,
        };
        UnparsedPublicKey::new(a, key).verify(msg, sig).is_ok()
    }

    fn p256_only(&self) -> bool {
        self.p256_only
    }
}

fn main() {
    let p256_only = std::env::args().any(|a| a == "--p256-only");
    let mut crypto = AwsLc { p256_only };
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
        let k = ddrc_thin::verify(
            &Slices(&roots),
            &Slices(&certs),
            i.endpoint_hostname.as_bytes(),
            i.verification_time_unix,
            &d(&i.payload),
            &d(&i.detached_signature),
            &mut crypto,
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
