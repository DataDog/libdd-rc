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

//! Runs every case of `fixtures/vectors.json`. The crypto is the RustCrypto
//! `p256` crate here. On the devices it is the platform crypto.

use base64::Engine;
use base64::engine::general_purpose::STANDARD as B64;
use ddrc_thin::{Algorithm, CertList, Crypto, Kind, verify};
use p256::ecdsa::signature::Verifier;
use p256::ecdsa::{Signature, VerifyingKey};
use std::path::{Path, PathBuf};

struct RustCrypto;

impl Crypto for RustCrypto {
    fn verify(&mut self, alg: Algorithm, key: &[u8], msg: &[u8], sig: &[u8]) -> bool {
        if alg != Algorithm::EcdsaP256Sha256 {
            return false;
        }
        let Ok(key) = VerifyingKey::from_sec1_bytes(key) else {
            return false;
        };
        let Ok(sig) = Signature::from_der(sig) else {
            return false;
        };
        key.verify(msg, &sig).is_ok()
    }
}

/// The core group of the rc-detached corpus (ffe-system-test-data
/// `response-signing/rc-detached`). Set `THIN_FIXTURES_DIR` to that directory.
fn fixtures() -> PathBuf {
    match std::env::var_os("THIN_FIXTURES_DIR") {
        Some(d) => PathBuf::from(d),
        None => PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../fixtures"),
    }
}

fn concat(dir: &Path, files: &serde_json::Value) -> Vec<u8> {
    let mut out = vec![];
    for f in files.as_array().unwrap() {
        let d = std::fs::read(dir.join(f.as_str().unwrap())).unwrap();
        out.extend((d.len() as u32).to_le_bytes());
        out.extend(d);
    }
    out
}

#[test]
fn vectors() {
    let dir = fixtures();
    let v: serde_json::Value =
        serde_json::from_slice(&std::fs::read(dir.join("vectors.json")).unwrap()).unwrap();
    let roots = concat(&dir, &v["trusted_roots"]);
    let now = v["verification_time_unix"].as_u64().unwrap();
    let cases = v["cases"].as_array().unwrap();
    let mut failed = 0;
    for c in cases {
        let certs = concat(&dir, &c["certs"]);
        let payload = std::fs::read(dir.join(c["payload_file"].as_str().unwrap())).unwrap();
        let env = B64
            .decode(
                c["envelope"]["detached_signature_proto_b64"]
                    .as_str()
                    .unwrap(),
            )
            .unwrap();
        let host = c["endpoint_hostname"].as_str().unwrap();
        let got = verify(
            &CertList(&roots),
            &CertList(&certs),
            host.as_bytes(),
            now,
            &payload,
            &env,
            &mut RustCrypto,
        );
        let want = c["libdd_rc_error"].as_str();
        let ok =
            got.libdd_rc_error() == want && (got == Kind::Accepted) == (c["expected"] == "accept");
        println!(
            "{} {}: want={want:?} got={:?}",
            if ok { "PASS" } else { "FAIL" },
            c["name"],
            got.libdd_rc_error()
        );
        failed += !ok as usize;
    }
    println!(
        "vectors: {} passed, {failed} failed, {} total",
        cases.len() - failed,
        cases.len()
    );
    assert_eq!(failed, 0);
    assert_eq!(cases.len(), 20);
}
