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

use bytes::Bytes;
use rc_crypto::certificate::{
    Certificate, Fingerprint, InvalidDer, KeyUsage,
    id::{CertId, IssuerCertId},
};
use valuable::Valuable;

/// Raw DER bytes for a certificate received from the RC delivery server, not
/// yet parsed and therefore untrusted.
///
/// This type exists to statically mark certificate bytes taken directly off the
/// wire as untrusted. Use [`UntrustedCertBytes::parse()`] to attempt to parse
/// these raw bytes into an [`UntrustedCert`].
#[derive(Debug, Clone, PartialEq)]
#[cfg_attr(feature = "fuzzing", derive(arbitrary::Arbitrary))]
pub struct UntrustedCertBytes(
    #[cfg_attr(feature = "fuzzing", arbitrary(with = crate::fuzzing::arbitrary_bytes))] Bytes,
);

impl UntrustedCertBytes {
    /// Wrap `der` bytes obtained from an untrusted source, without parsing
    /// them.
    pub fn new(der: impl Into<Bytes>) -> Self {
        Self(der.into())
    }

    /// Parse these bytes into an [`UntrustedCert`].
    pub fn parse(self) -> Result<UntrustedCert, InvalidDer> {
        UntrustedCert::from_der(self.0)
    }
}

/// An [`UntrustedCert`] is a [`Certificate`] with a reduced API surface, that
/// has been received from the RC delivery server.
///
/// Any [`Certificate`] can be downgraded to an [`UntrustedCert`], but a
/// [`Certificate`] can be obtained from an [`UntrustedCert`] by validating it
/// chains to the root certificate.
#[derive(Debug, Clone)]
pub struct UntrustedCert(Certificate);

impl PartialEq for UntrustedCert {
    fn eq(&self, other: &Self) -> bool {
        self.fingerprint() == other.fingerprint()
    }
}

impl UntrustedCert {
    /// Parse an [`UntrustedCert`] from DER bytes obtained from an untrusted
    /// source.
    pub fn from_der(der: impl Into<Bytes>) -> Result<Self, InvalidDer> {
        Certificate::from_der(der).map(Self)
    }

    /// Return the DER bytes as a borrowed slice.
    pub fn as_der_slice(&self) -> &[u8] {
        self.0.as_der_slice()
    }

    /// Return the (unforgeable) [`Fingerprint`] that uniquely identifies the
    /// underlying [`Certificate`].
    pub fn fingerprint(&self) -> &Fingerprint {
        self.0.fingerprint()
    }

    /// Return the [`CertId`] for this certificate.
    pub fn cert_id(&self) -> &CertId {
        self.0.cert_id()
    }

    /// Return the [`IssuerCertId`] that claims to have signed this certificate.
    pub fn issuer_cert_id(&self) -> &IssuerCertId {
        self.0.issuer_cert_id()
    }

    /// Return the [`KeyUsage`] of this certificate, or [`None`] if the
    /// certificate has no Key Usage extension.
    pub fn key_usage(&self) -> Option<&KeyUsage> {
        self.0.key_usage()
    }

    /// Unwrap the [`UntrustedCert`], marking it as trusted at the type level.
    pub(crate) fn as_trusted(&self) -> &Certificate {
        &self.0
    }
}

impl From<Certificate> for UntrustedCert {
    fn from(value: Certificate) -> Self {
        Self(value)
    }
}

impl Valuable for UntrustedCert {
    fn as_value(&self) -> valuable::Value<'_> {
        self.0.as_value()
    }

    fn visit(&self, visit: &mut dyn valuable::Visit) {
        self.0.visit(visit);
    }
}
