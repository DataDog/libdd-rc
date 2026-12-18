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

//! [`CrlMutator`] implementations that introduce a defect into an otherwise
//! valid CRL.

mod expired;
mod forged_signature;
mod future_valid;
mod indirect;
mod mismatched_issuer_name;
mod mismatched_signature_algorithm;
mod modified_signature;
mod padded_signature;
mod trailing_data;
mod truncated;
mod unsupported_signature_algorithm;
mod valid;

pub use expired::*;
pub use forged_signature::*;
pub use future_valid::*;
pub use indirect::*;
pub use mismatched_issuer_name::*;
pub use mismatched_signature_algorithm::*;
pub use modified_signature::*;
pub use padded_signature::*;
pub use trailing_data::*;
pub use truncated::*;
pub use unsupported_signature_algorithm::*;
pub use valid::*;

use crate::test_issuer::{CrlBuilder, TestCrl};

/// Modify a CRL as it is constructed by [`CrlBuilder::build_with()`].
pub trait CrlMutator: std::fmt::Debug {
    /// Modify the [`CrlBuilder`] before the CRL is signed.
    fn builder<'a>(&self, builder: CrlBuilder<'a>) -> CrlBuilder<'a> {
        builder
    }

    /// Modify the signed [`TestCrl`].
    fn complete(&self, crl: TestCrl) -> TestCrl {
        crl
    }
}

/// The DER encoded OID content bytes of `ecdsa-with-SHA256`.
const OID_ECDSA_WITH_SHA256: &[u8] = &[0x2a, 0x86, 0x48, 0xce, 0x3d, 0x04, 0x03, 0x02];

/// Return the offsets of every `ecdsa-with-SHA256` OID in `der`.
///
/// The CRL contains two signature algorithm identifiers - the first is within
/// the signed TBS, and the last is the (unsigned) outer signature algorithm.
fn ecdsa_sha256_oid_offsets(der: &[u8]) -> Vec<usize> {
    let offsets = der
        .windows(OID_ECDSA_WITH_SHA256.len())
        .enumerate()
        .filter(|(_, v)| *v == OID_ECDSA_WITH_SHA256)
        .map(|(i, _)| i)
        .collect::<Vec<_>>();
    assert_eq!(offsets.len(), 2, "expected two signature algorithm OIDs");
    offsets
}

/// Replace the `ecdsa-with-SHA256` OID at `offset` with `ecdsa-with-SHA384`.
fn set_ecdsa_sha384(der: &mut [u8], offset: usize) {
    der[offset + OID_ECDSA_WITH_SHA256.len() - 1] = 0x03;
}
