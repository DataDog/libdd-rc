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

use rc_crypto::{certificate::Certificate, keys::PrivateKey};
use rcgen::{
    CertificateParams, CertifiedIssuer, CustomExtension, ExtendedKeyUsagePurpose, IsCa,
    KeyUsagePurpose,
};
use time::OffsetDateTime;

use crate::test_issuer::Identity;

/// A CSR [`Template`] containing role-specific fields necessary to create a CSR
/// for the implementing type.
pub trait TestCertTemplate: std::fmt::Debug + Sized {
    fn build(self, params: Params) -> Identity;
}

#[derive(Debug)]
pub struct Params {
    pub(crate) key: PrivateKey,

    /// Fields common to all templates.
    pub(crate) cn: String,

    /// Override for the SKI field value.
    pub(crate) cert_id: Option<Vec<u8>>,

    /// Override the certificate serial number.
    pub(crate) serial_number: Option<Vec<u8>>,

    /// Override the `notBefore` validity bound.
    pub(crate) not_before: Option<OffsetDateTime>,

    /// Override the `notAfter` validity bound.
    pub(crate) not_after: Option<OffsetDateTime>,

    /// Override the Extended Key Usages.
    pub(crate) extended_key_usages: Option<Vec<ExtendedKeyUsagePurpose>>,

    /// Override the `basicConstraints` CA assertion set by the template.
    pub(crate) is_ca: Option<IsCa>,

    /// Override the Key Usages set by the template.
    pub(crate) key_usages: Option<Vec<KeyUsagePurpose>>,

    /// Additional extensions to place in the certificate.
    pub(crate) custom_extensions: Vec<CustomExtension>,
}

impl Params {
    pub(crate) fn sign(self, mut tbs: CertificateParams, parent: &Identity) -> Identity {
        //
        // NOTE: config duplicated for root template.
        //

        tbs.serial_number = Some(serial_number(self.serial_number));
        tbs.use_authority_key_identifier_extension = true;
        tbs.key_identifier_method = rcgen::KeyIdMethod::PreSpecified(
            self.cert_id.unwrap_or_else(|| generate_ski(&self.key)),
        );

        if let Some(not_before) = self.not_before {
            tbs.not_before = not_before;
        }
        if let Some(not_after) = self.not_after {
            tbs.not_after = not_after;
        }
        if let Some(ekus) = self.extended_key_usages {
            tbs.extended_key_usages = ekus;
        }

        // Applied here rather than in the templates, because every template
        // assigns `is_ca` unconditionally as part of its role.
        if let Some(is_ca) = self.is_ca {
            tbs.is_ca = is_ca;
        }
        if let Some(key_usages) = self.key_usages {
            tbs.key_usages = key_usages;
        }

        tbs.custom_extensions.extend(self.custom_extensions);

        let subject = tbs.distinguished_name.clone();
        let issuer =
            CertifiedIssuer::signed_by(tbs, self.key, parent.issuer()).expect("signed cert");

        let cert = Certificate::from_der(issuer.der().to_vec()).expect("valid DER");

        Identity::new(cert, issuer, subject)
    }
}

/// A helper to construct certificates for tests.
#[derive(Debug)]
pub struct CertBuilder<T> {
    params: Params,

    /// The template type, holding template-specific fields.
    pub(crate) template: T,
}

impl<T> CertBuilder<T>
where
    T: TestCertTemplate,
{
    pub(crate) fn new(cn: impl Into<String>, template: T) -> Self {
        Self {
            params: Params {
                cn: cn.into(),
                key: PrivateKey::new(),
                cert_id: None,
                serial_number: None,
                not_before: None,
                not_after: None,
                extended_key_usages: None,
                is_ca: None,
                key_usages: None,
                custom_extensions: vec![],
            },
            template,
        }
    }

    /// Obtain the [`Identity`] for the configured certificate template.
    pub fn build(self) -> Identity {
        self.template.build(self.params)
    }

    /// Override the cert ID / SKI value specified in the final certificate.
    pub fn set_cert_id(&mut self, id: impl Into<Vec<u8>>) {
        self.params.cert_id = Some(id.into());
    }

    /// Override the serial number of the final certificate.
    ///
    /// Certificates share a fixed serial number by default, so this must be
    /// set to distinguish certificates by serial (e.g. to revoke one of
    /// several sibling certificates in a CRL).
    pub fn set_serial_number(&mut self, serial: impl Into<Vec<u8>>) {
        self.params.serial_number = Some(serial.into());
    }

    /// Set the `notBefore` validity bound.
    pub fn set_not_before(&mut self, not_before: OffsetDateTime) {
        self.params.not_before = Some(not_before);
    }

    /// Set the `notAfter` validity bound.
    pub fn set_not_after(&mut self, not_after: OffsetDateTime) {
        self.params.not_after = Some(not_after);
    }

    /// Override the `basicConstraints` CA assertion the template would
    /// otherwise set for this certificate's role.
    pub fn set_is_ca(&mut self, is_ca: IsCa) {
        self.params.is_ca = Some(is_ca);
    }

    /// Override the Key Usages the template would otherwise set for this
    /// certificate's role.
    pub fn set_key_usages(&mut self, key_usages: Vec<KeyUsagePurpose>) {
        self.params.key_usages = Some(key_usages);
    }

    /// Place an additional extension in the certificate.
    pub fn add_custom_extension(&mut self, ext: CustomExtension) {
        self.params.custom_extensions.push(ext);
    }

    /// Set the Extended Key Usages for the certificate.
    pub fn set_extended_key_usages(&mut self, ekus: Vec<ExtendedKeyUsagePurpose>) {
        self.params.extended_key_usages = Some(ekus);
    }
}

/// Returns `serial` if specified, or otherwise always returns the same serial
/// number, proving the test under code does not distinguish certificates by
/// their serial numbers.
pub(crate) fn serial_number(serial: Option<Vec<u8>>) -> rcgen::SerialNumber {
    rcgen::SerialNumber::from(serial.unwrap_or_else(|| vec![42]))
}

// This crate treats AKI and SKI as opaque values, not as trusted derivates of
// the keys or certs.
//
// In order to concretely assert this behaviour, modify the SKI such that it is
// not equal to the KeyId.
pub(crate) fn generate_ski(key: &PrivateKey) -> Vec<u8> {
    let mut ski = key.public_key().key_id().to_vec();
    ski.reverse();
    ski.push(42);
    ski
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_serial_number_override() {
        let root = CertBuilder::new_root("root").build();

        let default = CertBuilder::new_leaf("default", &root)
            .san("default.example")
            .build();

        let mut b = CertBuilder::new_leaf("custom", &root).san("custom.example");
        b.set_serial_number([1, 2, 3]);
        let custom = b.build();

        let mut b = CertBuilder::new_root("custom-root");
        b.set_serial_number([4, 5, 6]);
        let custom_root = b.build();

        assert_eq!(root.cert().serial_number().as_bytes(), [42]);
        assert_eq!(default.cert().serial_number().as_bytes(), [42]);
        assert_eq!(custom.cert().serial_number().as_bytes(), [1, 2, 3]);
        assert_eq!(custom_root.cert().serial_number().as_bytes(), [4, 5, 6]);
    }
}
