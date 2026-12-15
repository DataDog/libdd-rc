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

use std::time::Duration;

use bytes::Bytes;
use rc_crypto::{Signature, certificate::id::CertId};
use rustls_pki_types::UnixTime;
use webpki::{BorrowedCertRevocationList, CertRevocationList};
use x509_parser::{
    oid_registry::OID_SIG_ECDSA_WITH_SHA256, parse_x509_crl, time::ASN1Time,
    x509::AlgorithmIdentifier,
};

use crate::{cert::UntrustedCert, crl::CrlRejectReason};

/// A CRL that has been verified to have been issued by the (untrusted) CRL
/// issuer certificate, and valid at the time it was delivered.
///
/// A [`AcceptedCrl`] MAY expire in the future, and MAY be invalid.
#[derive(Debug)]
pub(crate) struct AcceptedCrl {
    /// The cert ID of the CRL issuer.
    issuer_cert_id: CertId,

    /// The DER encoded CRL.
    der: Bytes,

    /// The CRL `thisUpdate` value.
    this_update: UnixTime,

    /// The CRL `nextUpdate` value.
    next_update: UnixTime,

    /// The parsed CRL, for revocation checking during chain verification.
    crl: CertRevocationList<'static>,
}

impl AcceptedCrl {
    /// Verify `der` is a CRL issued by `issuer`, and is valid at `now`.
    ///
    /// `issuer` is untrusted. No chaining checks for `issuer` are performed.
    ///
    /// This call pre-filters CRLs that are delivered to the client, in order to
    /// return useful information to the server if the CRL is invalid. The
    /// security critical checks are delegated to signature verification.
    pub(super) fn try_accept(
        issuer: &UntrustedCert,
        der: Bytes,
        now: UnixTime,
    ) -> Result<Self, CrlRejectReason> {
        let (rem, crl) = parse_x509_crl(&der).map_err(|e| CrlRejectReason::Malformed(e.into()))?;
        if !rem.is_empty() {
            return Err(CrlRejectReason::TrailingData);
        }

        // The CRL MUST also be acceptable to the CRL implementation used for
        // revocation checking during chain verification, rejecting CRLs that
        // would otherwise only fail at verification time (e.g. delta CRLs,
        // unsupported critical extensions, etc).
        let owned = BorrowedCertRevocationList::from_der(&der)
            .and_then(|v| v.to_owned())
            .map_err(CrlRejectReason::Unsupported)?;

        // The issuer MUST be permitted to sign CRLs.
        if !issuer.key_usage().is_some_and(|v| v.crl_sign()) {
            return Err(CrlRejectReason::IssuerNotCrlSigner);
        }

        // It MUST be signed using an acceptable signature algorithm.
        if !is_allowed_algorithm(&crl.tbs_cert_list.signature, &crl.signature_algorithm) {
            return Err(CrlRejectReason::UnsupportedSignatureAlgorithm);
        }

        let signature = Signature::try_from(&*crl.signature_value.data)
            .map_err(|_| CrlRejectReason::SignatureInvalid)?;

        // Bind the CRL to the issuer, and verify the CRL signature.
        //
        // UNVERIFIED TRUST: the issuer certificate has NOT been verified as
        // chaining to a root. It is treated as trusted only within this scope
        // to be used for verification of cert parameters.
        {
            let issuer = issuer.as_trusted();

            // Revocation checking during chain verification selects the CRL
            // for a certificate by matching the CRL issuer name, which MUST
            // match the issuer.
            if crl.issuer().as_raw() != issuer.subject_name_der() {
                return Err(CrlRejectReason::IssuerNameMismatch);
            }

            issuer
                .public_key()
                .verify(crl.tbs_cert_list.as_ref(), &signature)
                .map_err(|_| CrlRejectReason::SignatureInvalid)?;
        }

        // And it MUST be is valid as of "now".
        let this_update = to_unix_time(crl.last_update());
        if this_update > now {
            return Err(CrlRejectReason::NotYetValid { now, this_update });
        }

        // And MUST NOT be expired as of "now".
        let next_update = crl
            .next_update()
            .map(to_unix_time)
            .ok_or(CrlRejectReason::MissingNextUpdate)?;
        if next_update <= now {
            return Err(CrlRejectReason::Expired { now, next_update });
        }

        Ok(Self {
            issuer_cert_id: issuer.cert_id().clone(),
            der,
            this_update,
            next_update,
            crl: owned.into(),
        })
    }

    /// The cert ID of the CRL issuer.
    pub(crate) fn issuer_cert_id(&self) -> &CertId {
        &self.issuer_cert_id
    }

    /// The DER encoded CRL.
    pub(crate) fn der(&self) -> &Bytes {
        &self.der
    }

    /// The CRL `thisUpdate` value.
    pub(crate) fn this_update(&self) -> UnixTime {
        self.this_update
    }

    /// The CRL `nextUpdate` value.
    pub(crate) fn next_update(&self) -> UnixTime {
        self.next_update
    }

    /// The parsed CRL, for revocation checking during chain verification.
    pub(crate) fn crl(&self) -> &CertRevocationList<'static> {
        &self.crl
    }
}

/// Returns true if the signature algorithm is accepted for CRL signatures.
///
/// Only ECDSA with SHA-256 is accepted, matching the algorithm used by
/// [`PublicKey::verify()`] to verify the CRL signature.
///
/// The signed (`tbs_alg`) and unsigned (`outer_alg`) signature algorithm
/// identifiers MUST be equal, preventing algorithm substitution.
///
/// [`PublicKey::verify()`]: rc_crypto::keys::PublicKey::verify
fn is_allowed_algorithm(
    tbs_alg: &AlgorithmIdentifier<'_>,
    outer_alg: &AlgorithmIdentifier<'_>,
) -> bool {
    tbs_alg == outer_alg && outer_alg.algorithm == OID_SIG_ECDSA_WITH_SHA256
}

/// Convert `t` to a [`UnixTime`], clamping times before the UNIX epoch to the
/// epoch.
fn to_unix_time(t: ASN1Time) -> UnixTime {
    UnixTime::since_unix_epoch(Duration::from_secs(
        u64::try_from(t.timestamp()).unwrap_or_default(),
    ))
}
