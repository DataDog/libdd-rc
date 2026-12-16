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

use jiff::{SignedDuration, Timestamp};
use rc_crypto::{certificate::Certificate, keys::PrivateKey};
use rcgen::{
    CertificateParams, CertificateRevocationListParams, DistinguishedName, Issuer, KeyIdMethod,
    RevokedCertParams, SerialNumber,
};
use time::OffsetDateTime;

use crate::test_issuer::{CrlMutator, Identity, TestCrl};

/// Construct a [`TestCrl`] signed by an [`Identity`].
///
/// By default, the CRL:
///
///   * Has a `thisUpdate` of one hour ago, and a `nextUpdate` one day after
///     the `thisUpdate`.
///   * Has an Authority Key Identifier (AKI) of the issuer cert ID.
///   * Revokes no certificates.
///
#[derive(Debug)]
pub struct CrlBuilder<'a> {
    issuer: &'a Identity,
    this_update: Timestamp,
    next_update: Option<Timestamp>,
    authority_key_id: Vec<u8>,
    revoked: Vec<SerialNumber>,

    /// The issuer DN in the CRL.
    issuer_name: DistinguishedName,

    /// Override the key used to sign the CRL (default: the issuer key).
    signing_key: Option<PrivateKey>,
}

impl<'a> CrlBuilder<'a> {
    /// Initialise a new CRL issued by `issuer`.
    pub fn new(issuer: &'a Identity) -> Self {
        Self {
            issuer,
            this_update: Timestamp::now() - SignedDuration::from_hours(1),
            next_update: None,
            authority_key_id: issuer.cert().cert_id().clone().into(),
            revoked: vec![],
            issuer_name: issuer.subject().clone(),
            signing_key: None,
        }
    }

    /// Set the `thisUpdate` value.
    ///
    /// Unless set, the `nextUpdate` is one day after this value.
    pub fn this_update(mut self, t: Timestamp) -> Self {
        self.this_update = t;
        self
    }

    /// Set the `nextUpdate` value.
    pub fn next_update(mut self, t: Timestamp) -> Self {
        self.next_update = Some(t);
        self
    }

    /// Override the Authority Key Identifier (AKI) value.
    pub fn authority_key_id(mut self, id: impl Into<Vec<u8>>) -> Self {
        self.authority_key_id = id.into();
        self
    }

    /// Override the issuer DN in the CRL (default: the subject DN of the
    /// issuer certificate).
    pub fn issuer_name(mut self, name: DistinguishedName) -> Self {
        self.issuer_name = name;
        self
    }

    /// Sign the CRL with `key` instead of the issuer key.
    pub fn signing_key(mut self, key: PrivateKey) -> Self {
        self.signing_key = Some(key);
        self
    }

    /// Revoke `cert`, as of the `thisUpdate` of this CRL.
    pub fn revoke(mut self, cert: &Certificate) -> Self {
        self.revoked
            .push(SerialNumber::from_slice(cert.serial_number().as_bytes()));
        self
    }

    /// Apply `mutator` to this builder, and to the resulting [`TestCrl`].
    pub fn build_with(self, mutator: &impl CrlMutator) -> TestCrl {
        mutator.complete(mutator.builder(self).build())
    }

    /// Sign the CRL with the key of the issuer.
    pub fn build(self) -> TestCrl {
        // No key usages are set for the issuer, as rcgen otherwise refuses to
        // sign a CRL for an issuer without the cRLSign key usage.
        let mut issuer_params = CertificateParams::default();
        issuer_params.distinguished_name = self.issuer_name;
        let key = self.signing_key.as_ref().unwrap_or(self.issuer.key());
        let issuer = Issuer::new(issuer_params, key);

        let this_update = to_offset_date_time(self.this_update);
        let next_update = to_offset_date_time(
            self.next_update
                .unwrap_or(self.this_update + SignedDuration::from_hours(24)),
        );

        let params = CertificateRevocationListParams {
            this_update,
            next_update,
            crl_number: SerialNumber::from_slice(&self.this_update.as_second().to_be_bytes()),
            issuing_distribution_point: None,
            revoked_certs: self
                .revoked
                .into_iter()
                .map(|serial_number| RevokedCertParams {
                    serial_number,
                    revocation_time: this_update,
                    reason_code: None,
                    invalidity_date: None,
                })
                .collect(),
            key_identifier_method: KeyIdMethod::PreSpecified(self.authority_key_id),
        };

        let der = params.signed_by(&issuer).expect("valid CRL").der().to_vec();

        TestCrl::new(params, der)
    }
}

/// Convert `t` to the [`OffsetDateTime`] used by [`rcgen`].
fn to_offset_date_time(t: Timestamp) -> OffsetDateTime {
    OffsetDateTime::from_unix_timestamp_nanos(t.as_nanosecond()).expect("timestamp in range")
}
