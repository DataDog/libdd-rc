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

use x509_cert::{
    der::{Encode, asn1::OctetString, oid::db::rfc5280::ID_CE_ISSUING_DISTRIBUTION_POINT},
    ext::{Extension, pkix::crl::dp::IssuingDistributionPoint},
};

use crate::test_issuer::{CrlBuilder, CrlMutator};

/// Produce an indirect CRL (RFC 5280 section 5.2.5), with the `indirectCRL`
/// bit set in a critical Issuing Distribution Point extension.
#[derive(Debug, Default, Clone)]
pub struct IndirectCrl;

impl CrlMutator for IndirectCrl {
    fn builder<'a>(&self, builder: CrlBuilder<'a>) -> CrlBuilder<'a> {
        let idp = IssuingDistributionPoint {
            distribution_point: None,
            only_contains_user_certs: false,
            only_contains_ca_certs: false,
            only_some_reasons: None,
            indirect_crl: true,
            only_contains_attribute_certs: false,
        };

        builder.add_extension(Extension {
            // Not IssuingDistributionPoint::OID, which is incorrectly
            // id-pe-subjectInfoAccess in x509-cert 0.3.1.
            extn_id: ID_CE_ISSUING_DISTRIBUTION_POINT,
            critical: true,
            extn_value: OctetString::new(idp.to_der().expect("valid IDP")).expect("valid IDP"),
        })
    }
}
