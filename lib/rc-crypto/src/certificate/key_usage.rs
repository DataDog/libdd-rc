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

use x509_parser::{error::X509Error, prelude::X509Certificate};

/// The Key Usage extension of a [`Certificate`], defining the purposes the
/// certified key may be used for.
///
/// Ref: [RFC 5280 § 4.2.1.3]
///
/// [`Certificate`]: crate::certificate::Certificate
/// [RFC 5280 § 4.2.1.3]: https://datatracker.ietf.org/doc/html/rfc5280#section-4.2.1.3
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct KeyUsage(u16);

impl KeyUsage {
    /// Extract the [`KeyUsage`] from `cert`, returning [`None`] if `cert` has
    /// no Key Usage extension.
    ///
    /// # Errors
    ///
    /// Returns an error if the Key Usage extension is invalid, or appears more
    /// than once.
    pub(super) fn from_cert(cert: &X509Certificate<'_>) -> Result<Option<Self>, X509Error> {
        Ok(cert.key_usage()?.map(|v| Self(v.value.flags)))
    }

    /// The `digitalSignature` bit.
    pub fn digital_signature(&self) -> bool {
        self.bit(0)
    }

    /// The `nonRepudiation` (`contentCommitment`) bit.
    pub fn non_repudiation(&self) -> bool {
        self.bit(1)
    }

    /// The `keyEncipherment` bit.
    pub fn key_encipherment(&self) -> bool {
        self.bit(2)
    }

    /// The `dataEncipherment` bit.
    pub fn data_encipherment(&self) -> bool {
        self.bit(3)
    }

    /// The `keyAgreement` bit.
    pub fn key_agreement(&self) -> bool {
        self.bit(4)
    }

    /// The `keyCertSign` bit.
    pub fn key_cert_sign(&self) -> bool {
        self.bit(5)
    }

    /// The `cRLSign` bit.
    pub fn crl_sign(&self) -> bool {
        self.bit(6)
    }

    /// The `encipherOnly` bit.
    pub fn encipher_only(&self) -> bool {
        self.bit(7)
    }

    /// The `decipherOnly` bit.
    pub fn decipher_only(&self) -> bool {
        self.bit(8)
    }

    fn bit(&self, n: u16) -> bool {
        (self.0 >> n) & 1 == 1
    }
}

#[cfg(test)]
mod tests {
    use proptest::prelude::*;
    use rc_x509_test_helpers::test_issuer::{CertBuilder, TestCA};
    use rcgen::KeyUsagePurpose;

    use crate::certificate::Certificate;

    use super::*;

    static CA: TestCA = TestCA::new();

    /// All key usage purposes.
    const ALL_PURPOSES: [KeyUsagePurpose; 9] = [
        KeyUsagePurpose::DigitalSignature,
        KeyUsagePurpose::ContentCommitment,
        KeyUsagePurpose::KeyEncipherment,
        KeyUsagePurpose::DataEncipherment,
        KeyUsagePurpose::KeyAgreement,
        KeyUsagePurpose::KeyCertSign,
        KeyUsagePurpose::CrlSign,
        KeyUsagePurpose::EncipherOnly,
        KeyUsagePurpose::DecipherOnly,
    ];

    /// Return the [`KeyUsage`] bit for `purpose`.
    fn has_purpose(ku: &KeyUsage, purpose: &KeyUsagePurpose) -> bool {
        match purpose {
            KeyUsagePurpose::DigitalSignature => ku.digital_signature(),
            KeyUsagePurpose::ContentCommitment => ku.non_repudiation(),
            KeyUsagePurpose::KeyEncipherment => ku.key_encipherment(),
            KeyUsagePurpose::DataEncipherment => ku.data_encipherment(),
            KeyUsagePurpose::KeyAgreement => ku.key_agreement(),
            KeyUsagePurpose::KeyCertSign => ku.key_cert_sign(),
            KeyUsagePurpose::CrlSign => ku.crl_sign(),
            KeyUsagePurpose::EncipherOnly => ku.encipher_only(),
            KeyUsagePurpose::DecipherOnly => ku.decipher_only(),
        }
    }

    proptest! {
        /// A certificate with a random set of key usages reports exactly the
        /// requested key usage bits, and none of the unrequested bits.
        #[test]
        fn prop_key_usage(
            want in prop::sample::subsequence(ALL_PURPOSES.to_vec(), 0..=ALL_PURPOSES.len()),
        ) {
            let mut builder = CertBuilder::new_intermediate("Intermediate", CA.root());
            builder.set_key_usages(want.clone());
            let identity = builder.build();

            // The test helper certificate is a distinct type from the
            // `Certificate` under test, so round-trip it via DER.
            let cert = Certificate::from_der(identity.cert().as_der()).expect("valid cert");

            match cert.key_usage() {
                // No key usages are encoded as no key usage extension.
                None => prop_assert!(want.is_empty()),
                Some(got) => {
                    prop_assert!(!want.is_empty());

                    for ku in &ALL_PURPOSES {
                        prop_assert_eq!(
                            has_purpose(got, ku),
                            want.contains(ku),
                            "purpose {:?}",
                            ku
                        );
                    }
                }
            }
        }
    }
}
