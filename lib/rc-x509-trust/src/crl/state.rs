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

use rc_crypto::{certificate::id::CertId, hash::Sha256Hash};
use rustls_pki_types::UnixTime;

/// A summary of a single CRL held by the client, used to report the client
/// revocation state to the server.
#[derive(Debug, Clone)]
pub struct CrlState {
    issuer_cert_id: CertId,
    der_sha256: Sha256Hash,
    this_update: UnixTime,
}

impl CrlState {
    /// Construct a [`CrlState`] for a CRL issued by `issuer_cert_id`.
    pub fn new(issuer_cert_id: CertId, der_sha256: Sha256Hash, this_update: UnixTime) -> Self {
        Self {
            issuer_cert_id,
            der_sha256,
            this_update,
        }
    }

    /// The cert ID of the CRL issuer.
    pub fn issuer_cert_id(&self) -> &CertId {
        &self.issuer_cert_id
    }

    /// The SHA256 hash of the CRL DER bytes.
    pub fn der_sha256(&self) -> &Sha256Hash {
        &self.der_sha256
    }

    /// The CRL `thisUpdate` value.
    pub fn this_update(&self) -> UnixTime {
        self.this_update
    }
}

/// [`CertId`] intentionally does not implement [`PartialEq`] - the issuer cert
/// IDs are compared via their [`DangerousComparableId`] representation.
///
/// [`DangerousComparableId`]: rc_crypto::certificate::id::DangerousComparableId
impl PartialEq for CrlState {
    fn eq(&self, other: &Self) -> bool {
        self.issuer_cert_id.as_dangerous_comparable()
            == other.issuer_cert_id.as_dangerous_comparable()
            && self.der_sha256 == other.der_sha256
            && self.this_update == other.this_update
    }
}

impl Eq for CrlState {}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use proptest::prelude::*;
    use rc_crypto::hash::{HashAlgo, Sha256};

    use super::*;

    /// Generate a [`CrlState`] with bounded cardinality.
    ///
    /// Returns the [`CrlState`] and the seed values used to construct it. If
    /// the seed values are equal, the [`CrlState`] MUST be equal.
    fn arbitrary_crl_state() -> impl Strategy<Value = (CrlState, (u8, u8, u64))> {
        (0..2_u8, 0..2_u8, 0..2_u64).prop_map(|(id, der, this_update)| {
            let state = CrlState::new(
                CertId::try_from(vec![id; CertId::MIN_LENGTH]).expect("valid length cert ID"),
                Sha256::hash(&[der]),
                UnixTime::since_unix_epoch(Duration::from_secs(this_update)),
            );
            (state, (id, der, this_update))
        })
    }

    proptest! {
        /// Two [`CrlState`] are equal iff all fields are equal.
        #[test]
        fn prop_partial_eq(
            (a, a_fields) in arbitrary_crl_state(),
            (b, b_fields) in arbitrary_crl_state(),
        ) {
            // Reflexive.
            prop_assert_eq!(&a, &a.clone());

            // Equal iff all fields are equal, and symmetric.
            prop_assert_eq!(a == b, a_fields == b_fields);
            prop_assert_eq!(a == b, b == a);
        }
    }
}
