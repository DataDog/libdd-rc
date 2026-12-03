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

//! Automated fuzz corpus generation.
//!
//! Generates inputs for the `cert_fuse_filter` fuzz target containing valid
//! filters for the fuzzer to mutate, following the "Input Layout" documented
//! in the fuzz target.

use std::path::Path;

use twox_hash::{XxHash3_64, XxHash64};
use xorf::BinaryFuse8;

const CERT_FUSE_FILTER: &str = "corpus/cert_fuse_filter";

/// The number of probes placed into the filter by the fuzz target.
const N_PROBES: u128 = 64;

/// The maximum segment length (as a power of two) of synthetic filters.
const MAX_SYNTHETIC_SEGMENT_LENGTH_POW: u32 = 10;

fn main() {
    println!("cargo::rerun-if-changed=build.rs");

    std::fs::create_dir_all(CERT_FUSE_FILTER).expect("failed to create corpus dir");

    // Real filters for two distinct sets of probes.
    //
    // Uses the underlying filter type to generate correct values for a set of
    // inputs.
    for start in [42, 42_000_000] {
        // Generate the set of probes from "start" as a seed.
        let probe_ids = (start..start + N_PROBES).collect::<Vec<_>>();

        // Construct the filter.
        let filter = {
            let keys = probe_ids
                .iter()
                .map(|v| XxHash3_64::oneshot(&cert_id(*v)))
                .collect::<Vec<_>>();
            BinaryFuse8::try_from(&keys).expect("filter construction")
        };

        let mut buf = probes(&probe_ids);
        wire_filter(
            &mut buf,
            filter.descriptor.seed,
            filter.descriptor.segment_length,
            filter.descriptor.segment_count_length,
            &filter.fingerprints,
        );
        write(&buf);
    }

    // Synthetic (but valid) filters, covering a range of segment lengths
    // (including a segment length of 1, with a zero segment length mask) and
    // segment counts.
    //
    // These do not contain the probes.
    for pow in 0..=MAX_SYNTHETIC_SEGMENT_LENGTH_POW {
        for segment_count in [1, 3] {
            let segment_length = 1_u32 << pow;
            let segment_count_length = segment_count * segment_length;
            let fingerprints = (0..segment_count_length + 2 * segment_length)
                .map(|v| v as u8)
                .collect::<Vec<_>>();

            let mut buf = probes(&(0..N_PROBES).collect::<Vec<_>>());
            wire_filter(
                &mut buf,
                42,
                segment_length,
                segment_count_length,
                &fingerprints,
            );
            write(&buf);
        }
    }
}

/// The 16 byte cert ID derived from `v`.
fn cert_id(v: u128) -> [u8; 16] {
    v.to_be_bytes()
}

/// Encode the `probe_ids`, each as a 16 byte cert ID.
fn probes(probe_ids: &[u128]) -> Vec<u8> {
    assert_eq!(probe_ids.len() as u128, N_PROBES);

    let mut buf = vec![];
    for v in probe_ids {
        // A length byte of 0 selects the minimum cert ID length (16 bytes).
        buf.push(0);
        buf.extend(cert_id(*v));
    }
    buf
}

/// Encode a wire filter, matching the input the Arbitrary impl on the Input
/// struct is going to consume.
fn wire_filter(
    buf: &mut Vec<u8>,
    seed: u64,
    segment_length: u32,
    segment_count_length: u32,
    fingerprints: &[u8],
) {
    buf.extend(seed.to_le_bytes());
    buf.extend(segment_length.to_le_bytes());
    buf.extend(segment_count_length.to_le_bytes());

    let len = u32::try_from(fingerprints.len()).expect("fingerprints too long");
    buf.extend(len.to_le_bytes());
    buf.extend(fingerprints);
}

/// Write `buf` to a deterministically named file in the corpus dir.
fn write(buf: &[u8]) {
    const HASH_SEED: u64 = 42;

    let hash = XxHash64::oneshot(HASH_SEED, buf);
    let path = Path::new(CERT_FUSE_FILTER).join(format!("_autogen_{hash}"));
    std::fs::write(path, buf).expect("failed to write corpus file")
}
