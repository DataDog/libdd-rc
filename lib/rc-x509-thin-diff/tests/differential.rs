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

//! `ddrc-webpki` against `TrustStore::verify` on chains from
//! `rc-x509-test-helpers`, and the edges of the envelope decode.

#![allow(missing_docs, unused_crate_dependencies)]

use proptest::prelude::*;
use rc_x509_test_helpers::test_issuer::*;
use rc_x509_thin_diff::{Case, assert_same, envelope};

static CA: TestCA = TestCA::new();
/// The leaf SAN of `TestChain::build`.
const HOST: &str = "leaf.itsallbroken.com";

fn run(n: u8, m: &impl ChainMutator, host: &str) {
    assert_same(
        &Case::signed(&TestChain::build(&CA, n, m), host, b"payload"),
        true,
    );
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(24))]

    #[test]
    fn valid(n in 0..=6_u8, p in prop::collection::vec(any::<u8>(), 0..1025)) {
        assert_same(&Case::signed(&TestChain::build(&CA, n, &ValidChain::default()), HOST, &p), true);
    }

    // MAX_INTERMEDIATES is 6 in libdd-rc and in ddrc-webpki.
    #[test]
    fn too_many_intermediates(n in 7..=8_u8) {
        run(n, &ValidChain::default(), HOST)
    }

    #[test]
    fn missing_intermediate(n in 1..=5_u8, s in any::<u8>()) {
        run(n, &MissingIntermediate::new(s), HOST)
    }

    // The leaf signs one payload; the case carries another.
    #[test]
    fn wrong_payload(n in 0..=3_u8, p in prop::collection::vec(any::<u8>(), 1..64)) {
        let mut c = Case::signed(&TestChain::build(&CA, n, &ValidChain::default()), HOST, b"signed");
        c.payload = p;
        assert_same(&c, true);
    }

    #[test]
    fn missing_leaf(n in 0..=3_u8) {
        let mut c = Case::signed(&TestChain::build(&CA, n, &ValidChain::default()), HOST, b"p");
        c.certs.pop();
        assert_same(&c, true);
    }

    // SelfReferentialCertIds and PathLenViolation need at least 2 intermediates.
    #[test]
    fn leaf_mutators(n in 2..=5_u8, w in 0..10_u8) {
        match w {
            0 => run(n, &ExpiredLeaf::default(), HOST),
            1 => run(n, &FutureValidLeaf::default(), HOST),
            2 => run(n, &PreEpochLeaf::default(), HOST),
            3 => run(n, &CaSignerLeaf::default(), HOST),
            4 => run(n, &ForgedLeaf::default(), HOST),
            5 => run(n, &OrphanLeaf::default(), HOST),
            6 => run(n, &CriticalExtensionLeaf::default(), HOST),
            7 => run(n, &MismatchedLeafSan::default(), HOST),
            8 => run(n, &SelfReferentialCertIds::default(), HOST),
            _ => run(n, &PathLenViolation::default(), HOST),
        }
    }

    #[test]
    fn intermediate_mutators(n in 1..=5_u8, s in any::<u8>(), w in 0..6_u8) {
        match w {
            0 => run(n, &ExpiredIntermediate::new(s), HOST),
            1 => run(n, &FutureValidIntermediate::new(s), HOST),
            2 => run(n, &PreEpochIntermediate::new(s), HOST),
            3 => run(n, &NonCaIntermediate::new(s), HOST),
            4 => run(n, &ForgedIntermediate::new(s), HOST),
            _ => run(n, &CriticalExtensionIntermediate::new(s), HOST),
        }
    }

    #[test]
    fn ekus(n in 1..=4_u8, cfg in arbitrary_eku_apply_to()) {
        run(n, &SetEKUs::new(cfg), HOST)
    }

    #[test]
    fn name_constraints(
        n in 1..=4_u8,
        nc in arbitrary_name_constraint_scenario(),
        san in arbitrary_leaf_san_scenario(),
    ) {
        run(n, &SetNameConstraints::new(nc).with_leaf_sans(san), LEAF_ENDPOINT_HOSTNAME)
    }

    // The limits: cert_id 16 to 64 bytes, signature 1 to 120 bytes.
    #[test]
    fn envelope_lengths(id in 0..=70_usize, sl in 0..=130_usize) {
        let mut c = Case::signed(&TestChain::build(&CA, 1, &ValidChain::default()), HOST, b"p");
        c.envelope = envelope(&vec![0x42; id], &vec![0x30; sl]);
        assert_same(&c, true);
    }

    #[test]
    fn envelope_bytes(e in prop::collection::vec(any::<u8>(), 0..96)) {
        let mut c = Case::signed(&TestChain::build(&CA, 1, &ValidChain::default()), HOST, b"p");
        c.envelope = e;
        assert_same(&c, true);
    }

    // Verdict only: an IP address passes setup in ddrc-webpki and fails later.
    #[test]
    fn hostnames(h in "[a-zA-Z0-9.*_:-]{0,24}") {
        let mut c = Case::signed(&TestChain::build(&CA, 1, &ValidChain::default()), HOST, b"p");
        c.host = h.into_bytes();
        assert_same(&c, false);
    }
}

/// prost rules that random bytes seldom reach.
#[test]
fn envelope_prost_edges() {
    let base = Case::signed(
        &TestChain::build(&CA, 1, &ValidChain::default()),
        HOST,
        b"p",
    );
    let good = base.envelope.clone();
    let mut cases: Vec<Vec<u8>> = vec![
        [&b"\x0a\x10AAAAAAAAAAAAAAAA"[..], &good].concat(), // repeated cert_id: the last wins
        [&good[..], b"\x18\x01"].concat(),                  // unknown varint field 3
        [&good[..], b"\x1b\x1c"].concat(),                  // empty group, field 3
        [&good[..], b"\x1b\x24"].concat(),                  // group end with another field number
        [&good[..], b"\x08\x01"].concat(),                  // field 1 with wire type 0
        [&good[..], b"\x00"].concat(),                      // field number 0
        [&good[..], b"\x1e"].concat(),                      // wire type 6
        [&good[..], b"\x18\xff\xff\xff\xff\xff\xff\xff\xff\xff\x02"].concat(), // 10th varint byte > 1
    ];
    // The prost recursion limit (100) for a standalone DetachedSignature decode.
    for depth in 98..=101 {
        for inner in [&b""[..], b"\x18\x00"] {
            let mut e = good.clone();
            e.extend(std::iter::repeat_n(0x1b_u8, depth));
            e.extend(inner);
            e.extend(std::iter::repeat_n(0x1c_u8, depth));
            cases.push(e);
        }
    }
    for e in cases {
        let mut c = base.clone();
        c.envelope = e;
        assert_same(&c, true);
    }
}
