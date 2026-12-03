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

//! Writes test cases for the JNI test (`webpki-ffi/jni/tests/run-jvm.sh`), one
//! per line: `roots|certs|host|now|payload|envelope|expected`. Byte fields are
//! hex; `roots` and `certs` are certificate lists. `expected` is the result
//! of the C entry point `ddrc_webpki_verify` for the same bytes.

#![allow(missing_docs, unused_crate_dependencies)]

use rc_x509_test_helpers::test_issuer::*;
use rc_x509_thin_diff::{Case, capi, envelope, now};

static CA: TestCA = TestCA::new();
const HOST: &str = "leaf.itsallbroken.com";

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

fn main() {
    let t = now();
    let mut cases = vec![];
    for n in 0..=3 {
        cases.push(Case::signed(
            &TestChain::build(&CA, n, &ValidChain::default()),
            HOST,
            b"payload",
        ));
    }
    cases.push(Case::signed(
        &TestChain::build(&CA, 2, &ExpiredLeaf::default()),
        HOST,
        b"p",
    ));
    cases.push(Case::signed(
        &TestChain::build(&CA, 2, &ForgedLeaf::default()),
        HOST,
        b"p",
    ));
    cases.push(Case::signed(
        &TestChain::build(&CA, 2, &MismatchedLeafSan::default()),
        HOST,
        b"p",
    ));
    cases.push(Case::signed(
        &TestChain::build(&CA, 2, &NonCaIntermediate::new(1)),
        HOST,
        b"p",
    ));
    let mut wrong = Case::signed(
        &TestChain::build(&CA, 1, &ValidChain::default()),
        HOST,
        b"signed",
    );
    wrong.payload = b"other".to_vec();
    cases.push(wrong);
    let mut bad = Case::signed(
        &TestChain::build(&CA, 1, &ValidChain::default()),
        HOST,
        b"p",
    );
    bad.envelope = envelope(&[0x42; 20], &[0x30; 70]);
    cases.push(bad);
    for c in &cases {
        let (k, _) = capi(c, t);
        println!(
            "{}|{}|{}|{t}|{}|{}|{k}",
            hex(&Case::cert_list(std::slice::from_ref(&c.root))),
            hex(&Case::cert_list(&c.certs)),
            hex(&c.host),
            hex(&c.payload),
            hex(&c.envelope),
        );
    }
}
