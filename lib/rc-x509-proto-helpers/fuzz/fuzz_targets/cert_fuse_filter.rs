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

//! This fuzzer exercises the [`CertFuseFilter`] and its conversion to / from
//! the [`v1::CertFuseFilter`] wire type to verify:
//!
//!   * A filter constructed from an arbitrary set of untrusted [`CertId`]
//!     contains all probes, both before and after a wire type round trip, and
//!     never panics.
//!   * Serialising a valid filter never panics.
//!   * Deserialising an arbitrary wire type never panics.
//!   * Any deserialised wire type is canonical (serialising the filter back
//!     yields an identical message).
//!   * Lookups against any deserialised filter never panic (i.e. the descriptor
//!     validation prevents out of bounds fingerprint indexing).
//!
//! ## Input Layout
//!
//! The [`Arbitrary`] impls in this fuzzer consume input bytes in a fixed
//! layout, allowing `build.rs` to generate a seed corpus of valid filters for
//! the fuzzer to mutate:
//!
//! ```text
//! N_PROBES * [len: int_in_range(16..=64)][len bytes]   // Probe
//!
//! [seed: u64][segment_length: u32][segment_count_length: u32]
//! [len: u32][min(len, remaining) bytes]                   // Wire filter
//! ```
//!
//! Integers are little-endian, `int_in_range` values consume a single byte, and
//! probe bytes are zero padded if the input is exhausted to match `arbitrary`
//! behaviour.
//!
//! To run this fuzzer:
//!
//!   cargo +nightly fuzz run cert_fuse_filter -- \
//!     -timeout=2 \
//!     -malloc_limit_mb=256

use std::collections::HashSet;

use libfuzzer_sys::{
    arbitrary::{self, Arbitrary, Unstructured},
    fuzz_target,
};
use rc_crypto::certificate::id::CertId;
use rc_x509_proto::protocol::v1;
use rc_x509_proto_helpers::CertFuseFilter;

/// The number of fuzzer provided probe [`CertId`] placed into the filter.
const N_PROBES: usize = 64;

/// An arbitrary, valid [`CertId`].
#[derive(Debug)]
struct Probe(CertId);

impl<'a> Arbitrary<'a> for Probe {
    fn arbitrary(u: &mut Unstructured<'a>) -> arbitrary::Result<Self> {
        let len = u.int_in_range(CertId::MIN_LENGTH..=CertId::MAX_LENGTH)?;

        // Zero pad the cert ID if the input is exhausted.
        let mut buf = vec![0; len];
        u.fill_buffer(&mut buf)?;

        Ok(Self(CertId::try_from(buf).expect("valid cert ID length")))
    }
}

/// An arbitrary [`v1::CertFuseFilter`] wire type.
#[derive(Debug)]
struct WireFilter(v1::CertFuseFilter);

impl<'a> Arbitrary<'a> for WireFilter {
    fn arbitrary(u: &mut Unstructured<'a>) -> arbitrary::Result<Self> {
        let seed = u.arbitrary()?;
        let segment_length = u.arbitrary()?;
        let segment_count_length = u.arbitrary()?;

        // A length-prefixed fingerprint array (see the "Input Layout" docs).
        let len = u32::arbitrary(u)? as usize;
        let fingerprints = u.bytes(len.min(u.len()))?.to_vec().into();

        Ok(Self(v1::CertFuseFilter {
            seed,
            segment_length,
            segment_count_length,
            fingerprints,
        }))
    }
}

#[derive(Debug)]
struct Input {
    probes: [Probe; N_PROBES],
    filter: WireFilter,
}

impl<'a> Arbitrary<'a> for Input {
    fn arbitrary(u: &mut Unstructured<'a>) -> arbitrary::Result<Self> {
        Ok(Self {
            probes: u.arbitrary()?,
            filter: u.arbitrary()?,
        })
    }
}

fuzz_target!(|input: Input| {
    let Input { probes, filter } = input;

    probe_round_trip(probes);
    arbitrary_filter(filter.0);
});

/// Construct a filter from the distinct `probes`, and assert all probes
/// return the same result after a round trip through the wire type.
fn probe_round_trip(probes: [Probe; N_PROBES]) {
    // Build a set of distinct probes (filter construction requires distinct
    // keys).
    let mut seen = HashSet::new();
    let probes = probes
        .into_iter()
        .map(|v| v.0)
        .filter(|v| seen.insert(v.as_dangerous_comparable().as_bytes().to_vec()))
        .collect::<Vec<_>>();

    // Place the probes into an empty filter.
    let Some(filter) = CertFuseFilter::new(&probes) else {
        return;
    };
    for id in &probes {
        assert!(filter.contains(id));
    }

    // Serialise it to the wire type.
    let buf = v1::CertFuseFilter::from(filter.clone());

    // And deserialise it, which must yield an identical filter.
    let got = CertFuseFilter::try_from(buf.clone()).expect("valid filter");
    assert_eq!(v1::CertFuseFilter::from(got.clone()), buf);
    for id in &probes {
        assert_eq!(got.contains(id), filter.contains(id));
    }
}

/// Deserialise the arbitrary `wire` filter, which must not panic.
fn arbitrary_filter(wire: v1::CertFuseFilter) {
    let Ok(got) = CertFuseFilter::try_from(wire.clone()) else {
        return;
    };

    // Accepted inputs are canonical.
    assert_eq!(v1::CertFuseFilter::from(got.clone()), wire);

    // And lookups must not panic.
    for v in 0..N_PROBES as u128 {
        let id = CertId::try_from(v.to_be_bytes().as_slice()).unwrap();
        let _ = got.contains(&id);
    }
}
