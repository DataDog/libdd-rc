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

use std::sync::Arc;

use rc_crypto::{Signature, certificate::id::CertId};
use rc_x509_proto_helpers::CertFuseFilter;
use rc_x509_trust::{
    EndpointHostname,
    cert::UntrustedCert,
    crl::{CrlAcceptError, CrlState, UntrustedCrl},
    trust_store::{TrustStore, VerificationError},
};

use crate::{Payload, ProdSealed};

/// An abstract verifier of payload signatures.
///
/// Implementations must return [`Ok`] iff `signature` is a valid cryptographic
/// proof attesting the integrity and provenance of `payload`, and can be proven
/// to have been signed by `signing_cert_id`, which MUST chain to a explicitly
/// trusted root.
pub trait AttestationVerifier: std::fmt::Debug + Send + Sync + ProdSealed {
    /// Returns [`Ok`] iff this `payload` can be cryptographically proven to
    /// have been signed by `signing_cert_id`, and which chains to an explicitly
    /// trusted root.
    ///
    /// The signer certificate MUST be authorised to sign payloads for
    /// `endpoint`.
    ///
    /// # Logging
    ///
    /// The implementation MUST log user-visible verification errors.
    fn verify(
        &self,
        signing_cert_id: &CertId,
        signature: &Signature,
        payload: &Payload,
        endpoint: &EndpointHostname,
    ) -> Result<(), VerificationError>;

    /// Add the provided `certs` to the pool of certificates that are used to
    /// verify payload signatures.
    fn add<U>(&self, certs: U)
    where
        U: Iterator<Item = UntrustedCert>;

    /// Return a [`CertFuseFilter`] summarising the certificates currently known
    /// to this verifier.
    ///
    /// Returns [`None`] if the filter cannot be constructed, or if this
    /// verifier holds no certificate cache.
    fn cert_cache_filter(&self) -> Option<Arc<CertFuseFilter>>;

    /// Return a [`CrlState`] summary of every CRL currently held by this
    /// verifier.
    fn crl_state(&self) -> Vec<CrlState>;

    /// Merge the provided (untrusted) `crls` into the set of CRLs used to check
    /// for revocations when verifying payload signatures.
    ///
    /// If any CRL is rejected, an error is returned and no CRLs are applied.
    fn add_crls<U>(&self, crls: U) -> Result<(), CrlAcceptError>
    where
        U: Iterator<Item = UntrustedCrl>;
}

impl<T> AttestationVerifier for Arc<T>
where
    T: AttestationVerifier,
{
    fn verify(
        &self,
        signing_cert_id: &CertId,
        signature: &Signature,
        payload: &Payload,
        endpoint: &EndpointHostname,
    ) -> Result<(), VerificationError> {
        T::verify(self, signing_cert_id, signature, payload, endpoint)
    }

    fn add<U>(&self, certs: U)
    where
        U: Iterator<Item = UntrustedCert>,
    {
        T::add(self, certs)
    }

    fn cert_cache_filter(&self) -> Option<Arc<CertFuseFilter>> {
        T::cert_cache_filter(self)
    }

    fn crl_state(&self) -> Vec<CrlState> {
        T::crl_state(self)
    }

    fn add_crls<U>(&self, crls: U) -> Result<(), CrlAcceptError>
    where
        U: Iterator<Item = UntrustedCrl>,
    {
        T::add_crls(self, crls)
    }
}

impl<T> ProdSealed for Arc<T> where T: ProdSealed {}

/// Allow using a [`TrustStore`] to verify signatures.
impl<const N: usize, T> AttestationVerifier for TrustStore<N, T>
where
    T: rc_x509_trust::trust_store::CertCache,
{
    fn verify(
        &self,
        signing_cert_id: &CertId,
        signature: &Signature,
        payload: &Payload,
        endpoint: &EndpointHostname,
    ) -> Result<(), VerificationError> {
        TrustStore::verify(
            self,
            signing_cert_id,
            signature,
            payload.as_bytes(),
            endpoint,
        )
    }

    fn add<U>(&self, certs: U)
    where
        U: Iterator<Item = UntrustedCert>,
    {
        TrustStore::add_certs(self, certs);
    }

    fn cert_cache_filter(&self) -> Option<Arc<CertFuseFilter>> {
        TrustStore::cert_cache_filter(self)
    }

    fn crl_state(&self) -> Vec<CrlState> {
        TrustStore::crl_state(self)
    }

    fn add_crls<U>(&self, crls: U) -> Result<(), CrlAcceptError>
    where
        U: Iterator<Item = UntrustedCrl>,
    {
        TrustStore::add_crls(self, crls)
    }
}

impl<const N: usize, T> ProdSealed for TrustStore<N, T> {}
