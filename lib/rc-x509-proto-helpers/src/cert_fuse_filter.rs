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

//! A compact, probabilistic summary of a set of [`CertId`].

use rc_crypto::certificate::id::CertId;
use rc_x509_proto::protocol::v1;
use thiserror::Error;
use twox_hash::XxHash3_64;
use xorf::{BinaryFuse8, Descriptor, Filter};

/// The number of segments each key maps to in a [`BinaryFuse8`].
const ARITY: u32 = 3;

/// An error converting a [`v1::CertFuseFilter`] into a [`CertFuseFilter`].
#[derive(Debug, Error, PartialEq, Eq)]
pub enum InvalidCertFuseFilter {
    /// The descriptor contains an invalid value.
    #[error("serialised filter has an invalid segment configuration")]
    InvalidSegments,

    /// The fingerprint array length does not match the descriptor.
    #[error("serialised filter fingerprint length does not match the descriptor")]
    LengthMismatch,
}

/// A probabilistic set holding some number of [`CertId`].
///
/// The [`CertId`] is an untrusted value, and in addition the set of [`CertId`]
/// is also easily manipulated into returning false positives.
///
/// Querying this set has a false-positive rate of ~0.4%.
///
/// # Filter Size
///
/// The filter uses approximately 9 bits per certificate for large sets, rising
/// to 12 bits per certificate for sets of a few thousand or less (see tests).
#[derive(Debug, Clone)]
pub struct CertFuseFilter {
    filter: BinaryFuse8,
}

impl CertFuseFilter {
    /// Construct a [`CertFuseFilter`] containing all `cert_ids`.
    ///
    /// # Distinct Keys
    ///
    /// All `cert_ids` MUST be distinct - providing duplicate [`CertId`] values
    /// panics in debug builds.
    pub fn new<'a>(cert_ids: impl IntoIterator<Item = &'a CertId>) -> Option<Self> {
        let keys = cert_ids.into_iter().map(make_key).collect::<Vec<_>>();

        // Construction of a filter from distinct keys only fails with near
        // impossible probability, but it is a technical possibility.
        let filter = BinaryFuse8::try_from(keys).ok()?;

        Some(Self { filter })
    }

    /// Returns true if a certificate identified by `cert_id` was (probably)
    /// present in the set of `cert_ids` this filter was constructed from.
    ///
    /// Never returns a false negative, but may return a false positive.
    pub fn contains(&self, cert_id: &CertId) -> bool {
        self.filter.contains(&make_key(cert_id))
    }
}

/// Convert a [`CertFuseFilter`] into its protobuf wire representation.
impl From<CertFuseFilter> for v1::CertFuseFilter {
    fn from(v: CertFuseFilter) -> Self {
        let descriptor = &v.filter.descriptor;

        // Invariant: the segment length mask is always derived from the
        // segment length, so is omitted from the wire representation.
        assert_eq!(
            descriptor.segment_length_mask,
            descriptor.segment_length.wrapping_sub(1)
        );

        Self {
            seed: descriptor.seed,
            segment_length: descriptor.segment_length,
            segment_count_length: descriptor.segment_count_length,
            fingerprints: v.filter.fingerprints.into_vec().into(),
        }
    }
}

/// Convert the protobuf wire representation of a filter into a
/// [`CertFuseFilter`].
///
/// The input is validated such that the descriptor is consistent with the
/// fingerprint array, ensuring lookups against the resulting filter never index
/// out of bounds.
///
/// The fingerprint buffer is reused (without copying) if it is uniquely owned
/// and exactly sized, else it is copied.
impl TryFrom<v1::CertFuseFilter> for CertFuseFilter {
    type Error = InvalidCertFuseFilter;

    fn try_from(value: v1::CertFuseFilter) -> Result<Self, Self::Error> {
        let v1::CertFuseFilter {
            seed,
            segment_length,
            segment_count_length,
            fingerprints,
        } = value;

        // Segments must be a non-zero power of two in length, and the total
        // length must be a whole, non-zero number of segments.
        //
        // Together this ensures all key indexes are within segment boundaries
        // - a key maps to one of the counted segments, and the ARITY-1
        // segments that follow it.
        if !segment_length.is_power_of_two()
            || !segment_count_length.is_multiple_of(segment_length)
            || segment_count_length == 0
        {
            return Err(InvalidCertFuseFilter::InvalidSegments);
        }

        // A key maps to an index in up to ARITY-1 segments beyond the segment
        // count length, which must be backed by the fingerprint array.
        //
        // Computing in u32 also ensures the index calculation of
        // `hash_of_hash()` never overflows.
        let want_len = (ARITY - 1)
            .checked_mul(segment_length)
            .and_then(|v| v.checked_add(segment_count_length))
            .ok_or(InvalidCertFuseFilter::InvalidSegments)?;
        if usize::try_from(want_len).ok() != Some(fingerprints.len()) {
            return Err(InvalidCertFuseFilter::LengthMismatch);
        }

        Ok(Self {
            filter: BinaryFuse8 {
                descriptor: Descriptor {
                    seed,
                    segment_length,
                    segment_length_mask: segment_length - 1,
                    segment_count_length,
                },
                fingerprints: Vec::from(fingerprints).into_boxed_slice(),
            },
        })
    }
}

/// Derive the filter key for `cert_id`.
///
/// This maps the full variable length `cert_id` into a fixed size u64. This
/// mixing uses a static xxHash seed key so it is portable between machines,
/// however this means collisions are relatively easy to construct for a
/// malicious attacker.
fn make_key(cert_id: &CertId) -> u64 {
    XxHash3_64::oneshot(cert_id.as_dangerous_comparable().as_bytes())
}

#[cfg(test)]
mod tests {
    use proptest::prelude::*;
    use rc_x509_proto::encode;

    use super::*;

    /// Return the serialised byte size of `filter` (the encoded protobuf wire
    /// representation).
    fn byte_size(filter: &CertFuseFilter) -> usize {
        encode(&v1::CertFuseFilter::from(filter.clone())).len()
    }

    /// Generate `n` distinct [`CertId`] values.
    fn cert_ids(n: usize) -> Vec<CertId> {
        (0..n as u128)
            .map(|i| CertId::try_from(i.to_be_bytes().as_slice()).unwrap())
            .collect()
    }

    /// Assert the serialised filter byte size for `n` certificates.
    fn assert_byte_size(n: usize, want: usize) -> f64 {
        let filter = CertFuseFilter::new(&cert_ids(n)).expect("filter construction");
        assert_eq!(byte_size(&filter), want);

        // Sanity check the upper bound bits per entry (excluding the fixed
        // descriptor).
        let bits_per_entry = (filter.filter.len() * 8) as f64 / n as f64;
        assert!(bits_per_entry < 13.0, "bits per entry: {bits_per_entry}");
        bits_per_entry
    }

    /// For a SAMPLE of 500 values, how big is the filter (approximately)?
    #[test]
    fn test_byte_size_500() {
        let bits_per_entry = assert_byte_size(500, 788);
        assert_eq!(bits_per_entry.round(), 12.0);
    }

    #[test]
    fn test_byte_size_1000() {
        let bits_per_entry = assert_byte_size(1_000, 1_428);
        assert_eq!(bits_per_entry.round(), 11.0);
    }

    #[test]
    fn test_byte_size_3000() {
        let bits_per_entry = assert_byte_size(3_000, 4_116);
        assert_eq!(bits_per_entry.round(), 11.0);
    }

    #[test]
    fn test_empty() {
        let filter = CertFuseFilter::new([]).expect("filter construction");
        assert_eq!(byte_size(&filter), 29);
    }

    #[test]
    fn test_single() {
        let ids = cert_ids(1);
        let filter = CertFuseFilter::new(&ids).expect("filter construction");
        assert!(filter.contains(&ids[0]));
        assert_eq!(byte_size(&filter), 29);
    }

    /// The wire representation of a filter containing `n` cert IDs.
    fn make_wire_with_ids(n: usize) -> v1::CertFuseFilter {
        let filter = CertFuseFilter::new(&cert_ids(n)).expect("filter construction");
        v1::CertFuseFilter::from(filter)
    }

    /// Generate a [`CertId`] from `v`.
    fn cert_id(v: u128) -> CertId {
        CertId::try_from(v.to_be_bytes().as_slice()).unwrap()
    }

    /// Assert the wire representation of a filter matches a fixture, and the
    /// fixture converts to a filter containing the same cert IDs.
    #[test]
    fn test_serialisation_fixture() {
        // The wire representation of a filter containing `cert_ids(4)`.
        //
        // Any change to this value is a change to the serialisation format
        // (or the filter / key construction) and breaks compatibility with
        // existing (deployed) clients.
        let fixture = v1::CertFuseFilter {
            seed: 0x910a_2dec_8902_5cc1,
            segment_length: 8,
            segment_count_length: 8,
            fingerprints: vec![
                0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x39, 0x00, //
                0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, //
                0x00, 0x00, 0x00, 0x2a, 0xb2, 0x88, 0x00, 0x00, //
            ]
            .into(),
        };

        let ids = cert_ids(4);
        let filter = CertFuseFilter::new(&ids).expect("filter construction");

        // Convert to the wire representation.
        assert_eq!(v1::CertFuseFilter::from(filter), fixture);

        // And convert the fixture back.
        let got = CertFuseFilter::try_from(fixture.clone()).expect("valid filter");
        for id in &ids {
            assert!(got.contains(id));
        }
        assert_eq!(v1::CertFuseFilter::from(got), fixture);
    }

    #[test]
    fn test_deserialise_length_mismatch() {
        let valid = make_wire_with_ids(10);

        // Truncated fingerprints.
        let mut v = valid.clone();
        v.fingerprints.truncate(v.fingerprints.len() - 1);
        assert_eq!(
            CertFuseFilter::try_from(v).unwrap_err(),
            InvalidCertFuseFilter::LengthMismatch
        );

        // Trailing bytes.
        let mut v = valid.clone();
        v.fingerprints = [v.fingerprints.as_ref(), &[42]].concat().into();
        assert_eq!(
            CertFuseFilter::try_from(v).unwrap_err(),
            InvalidCertFuseFilter::LengthMismatch
        );
    }

    #[test]
    fn test_deserialise_invalid_segments() {
        let valid = make_wire_with_ids(10);

        let with = |f: fn(&mut v1::CertFuseFilter)| {
            let mut v = valid.clone();
            f(&mut v);
            CertFuseFilter::try_from(v).unwrap_err()
        };

        // Segment length: zero, and not a power of two.
        assert_eq!(
            with(|v| v.segment_length = 0),
            InvalidCertFuseFilter::InvalidSegments
        );
        assert_eq!(
            with(|v| v.segment_length = 3),
            InvalidCertFuseFilter::InvalidSegments
        );

        // Segment count length is not a whole, non-zero number of segments.
        assert_eq!(
            with(|v| v.segment_count_length = 1),
            InvalidCertFuseFilter::InvalidSegments
        );
        assert_eq!(
            with(|v| v.segment_count_length = 0),
            InvalidCertFuseFilter::InvalidSegments
        );

        // Overflowing segment count length.
        assert_eq!(
            with(|v| v.segment_count_length = u32::MAX - 3),
            InvalidCertFuseFilter::InvalidSegments
        );

        // The default (empty) message.
        assert_eq!(
            CertFuseFilter::try_from(v1::CertFuseFilter::default()).unwrap_err(),
            InvalidCertFuseFilter::InvalidSegments
        );
    }

    proptest! {
        /// A filter round trips through its wire representation to a filter
        /// with identical behaviour and wire representation.
        #[test]
        fn prop_round_trip(
            ids in prop::collection::hash_set(any::<u128>(), 0..2_000),
            probes in prop::collection::vec(any::<u128>(), 0..100),
        ) {
            let ids = ids.into_iter().map(cert_id).collect::<Vec<_>>();

            let filter = CertFuseFilter::new(&ids).expect("filter construction");
            let wire = v1::CertFuseFilter::from(filter.clone());

            let got = CertFuseFilter::try_from(wire.clone()).expect("valid filter");

            // Identical wire representation.
            assert_eq!(v1::CertFuseFilter::from(got.clone()), wire);
            assert_eq!(got.filter.descriptor, filter.filter.descriptor);

            // No false negatives.
            for id in &ids {
                assert!(got.contains(id));
            }

            // Identical results (including false positives) for other IDs.
            for v in probes {
                let id = cert_id(v);
                assert_eq!(got.contains(&id), filter.contains(&id));
            }
        }

        /// Converting an arbitrary wire representation never panics, and lookups
        /// against any successfully converted filter never panic.
        #[test]
        fn prop_deserialise_arbitrary(
            wire in any::<v1::CertFuseFilter>(),
            probes in prop::collection::vec(any::<u128>(), 0..100),
        ) {
            if let Ok(filter) = CertFuseFilter::try_from(wire.clone()) {
                assert_eq!(v1::CertFuseFilter::from(filter.clone()), wire);

                for v in probes {
                    let _ = filter.contains(&cert_id(v));
                }
            }
        }

        /// Converting a well-formed descriptor with arbitrary (small) segment
        /// values never panics on lookup.
        #[test]
        fn prop_deserialise_arbitrary_segments(
            seed in any::<u64>(),
            segment_length_pow in 0u32..8,
            segment_count in 1u32..8,
            probes in prop::collection::vec(any::<u128>(), 0..100),
        ) {
            let segment_length = 1 << segment_length_pow;
            let segment_count_length = segment_count * segment_length;

            let wire = v1::CertFuseFilter {
                seed,
                segment_length,
                segment_count_length,
                fingerprints: vec![0; (segment_count_length + 2 * segment_length) as usize]
                    .into(),
            };

            let filter = CertFuseFilter::try_from(wire).expect("valid descriptor");
            for v in probes {
                let _ = filter.contains(&cert_id(v));
            }
        }

        /// No false negatives for any set of distinct cert IDs.
        #[test]
        fn prop_no_false_negatives(
            ids in prop::collection::hash_set(any::<u128>(), 0..500),
        ) {
            let ids = ids
                .into_iter()
                .map(|v| CertId::try_from(v.to_be_bytes().as_slice()).unwrap())
                .collect::<Vec<_>>();

            let filter = CertFuseFilter::new(&ids).expect("filter construction");
            for id in &ids {
                assert!(filter.contains(id));
            }
        }
    }
}
