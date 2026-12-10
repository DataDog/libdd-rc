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
use rc_crypto::{
    Signature,
    certificate::id::CertId,
    hash::{HashAlgo, Sha256, Sha256Hash},
};
use rustls_pki_types::UnixTime;
use webpki::{BorrowedCertRevocationList, CertRevocationList};
use x509_parser::{
    extensions::ParsedExtension, oid_registry::OID_SIG_ECDSA_WITH_SHA256, parse_x509_crl,
    revocation_list::CertificateRevocationList as X509Crl, time::ASN1Time,
    x509::AlgorithmIdentifier,
};

use crate::{
    cert::UntrustedCert,
    crl::{CrlRejectReason, CrlState},
};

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

    /// The SHA256 hash of `der`.
    der_sha256: Sha256Hash,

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

        // Only the issuer of a certificate can revoke it - indirect CRLs MUST
        // NOT be accepted.
        if is_indirect(&crl) {
            return Err(CrlRejectReason::IndirectCrl);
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
            der_sha256: Sha256::hash(&der),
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

    /// The SHA256 hash of the DER encoded CRL.
    pub(crate) fn der_sha256(&self) -> &Sha256Hash {
        &self.der_sha256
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

    /// A [`CrlState`] summarising this CRL.
    pub(crate) fn state(&self) -> CrlState {
        CrlState::new(
            self.issuer_cert_id.clone(),
            self.der_sha256.clone(),
            self.this_update,
        )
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

/// Returns true if `crl` is an indirect CRL (RFC 5280 section 5.2.5), which
/// is identified by the `indirectCRL` bit in the Issuing Distribution Point
/// extension.
fn is_indirect(crl: &X509Crl<'_>) -> bool {
    crl.extensions().iter().any(|ext| {
        matches!(
            ext.parsed_extension(),
            ParsedExtension::IssuingDistributionPoint(idp) if idp.indirect_crl
        )
    })
}

/// Convert `t` to a [`UnixTime`], clamping times before the UNIX epoch to the
/// epoch.
fn to_unix_time(t: ASN1Time) -> UnixTime {
    UnixTime::since_unix_epoch(Duration::from_secs(
        u64::try_from(t.timestamp()).unwrap_or_default(),
    ))
}

#[cfg(test)]
pub(crate) mod tests {
    use std::sync::Arc;

    use assert_matches::assert_matches;
    use proptest::prelude::*;
    use rc_x509_test_helpers::test_issuer::{
        CertBuilder, CrlBuilder, DefectiveCrl, ExpiredCrl, ForgedSignatureCrl, FutureValidCrl,
        Identity, IndirectCrl, MismatchedIssuerNameCrl, MismatchedSignatureAlgorithmCrl,
        ModifiedSignatureCrl, PaddedSignatureCrl, TestCA, TestCrl, TrailingDataCrl, TruncatedCrl,
        UnsupportedSignatureAlgorithmCrl, ValidCrl, unknown_critical_extension,
    };
    use rcgen::{KeyUsagePurpose, date_time_ymd};
    use x509_parser::error::X509Error;

    use super::*;

    pub(crate) static CA: TestCA = TestCA::new();

    /// Call [`AcceptedCrl::try_accept()`] for `crl`, claiming to be issued by
    /// `issuer`.
    fn try_accept(issuer: &Identity, crl: &TestCrl) -> Result<AcceptedCrl, CrlRejectReason> {
        AcceptedCrl::try_accept(
            &UntrustedCert::from(issuer.cert().clone()),
            Bytes::copy_from_slice(crl.as_der()),
            UnixTime::now(),
        )
    }

    /// Generate a valid CRL issuer - either the root, or an intermediate.
    fn arbitrary_issuer(ca: &'static TestCA) -> impl Strategy<Value = Arc<Identity>> {
        prop_oneof![
            Just(()).prop_map(move |_| Arc::clone(ca.root())),
            Just(()).prop_map(move |_| {
                Arc::new(CertBuilder::new_intermediate("Intermediate", ca.root()).build())
            }),
        ]
    }

    /// Generate an issuer built by `f`, using `ca`.
    fn issuer_from(
        ca: &'static TestCA,
        f: fn(&TestCA) -> Identity,
    ) -> impl Strategy<Value = Arc<Identity>> {
        Just(()).prop_map(move |_| Arc::new(f(ca)))
    }

    /// CRL defects that MUST be rejected by [`AcceptedCrl::try_accept()`].
    pub(crate) fn arbitrary_invalid_crl(
        ca: &'static TestCA,
    ) -> impl Strategy<Value = DefectiveCrl<CrlRejectReason>> {
        prop_oneof![
            DefectiveCrl::rejected(
                "Expired",
                arbitrary_issuer(ca),
                ExpiredCrl,
                |got| assert_matches!(got, CrlRejectReason::Expired { .. })
            ),
            DefectiveCrl::rejected(
                "FutureValid",
                arbitrary_issuer(ca),
                FutureValidCrl,
                |got| assert_matches!(got, CrlRejectReason::NotYetValid { .. })
            ),
            DefectiveCrl::rejected(
                "Indirect",
                arbitrary_issuer(),
                IndirectCrl,
                |got| assert_matches!(got, CrlRejectReason::IndirectCrl)
            ),
            DefectiveCrl::rejected(
                "MismatchedIssuerName",
                arbitrary_issuer(ca),
                MismatchedIssuerNameCrl,
                |got| assert_matches!(got, CrlRejectReason::IssuerNameMismatch)
            ),
            DefectiveCrl::rejected(
                "ForgedSignature",
                arbitrary_issuer(ca),
                ForgedSignatureCrl,
                |got| assert_matches!(got, CrlRejectReason::SignatureInvalid)
            ),
            DefectiveCrl::rejected(
                "ModifiedSignature",
                arbitrary_issuer(ca),
                ModifiedSignatureCrl,
                |got| assert_matches!(got, CrlRejectReason::SignatureInvalid)
            ),
            DefectiveCrl::rejected(
                "PaddedSignature",
                arbitrary_issuer(ca),
                PaddedSignatureCrl,
                // The padding bit is the last bit of the (random) signature:
                // if it is non-zero, the DER is invalid and rejected by the
                // first parser, else the parser used during signature
                // verification rejects any padding.
                |got| assert_matches!(
                    got,
                    CrlRejectReason::Malformed(X509Error::InvalidSignatureValue)
                        | CrlRejectReason::Unsupported(webpki::Error::BadDer)
                )
            ),
            DefectiveCrl::rejected(
                "TrailingData",
                arbitrary_issuer(ca),
                TrailingDataCrl,
                |got| assert_matches!(got, CrlRejectReason::TrailingData)
            ),
            DefectiveCrl::rejected(
                "Truncated",
                arbitrary_issuer(ca),
                TruncatedCrl,
                |got| assert_matches!(got, CrlRejectReason::Malformed(_))
            ),
            DefectiveCrl::rejected(
                "MismatchedSignatureAlgorithm",
                arbitrary_issuer(ca),
                MismatchedSignatureAlgorithmCrl,
                |got| assert_matches!(
                    got,
                    CrlRejectReason::Unsupported(webpki::Error::SignatureAlgorithmMismatch)
                )
            ),
            DefectiveCrl::rejected(
                "UnsupportedSignatureAlgorithm",
                arbitrary_issuer(ca),
                UnsupportedSignatureAlgorithmCrl,
                |got| assert_matches!(got, CrlRejectReason::UnsupportedSignatureAlgorithm)
            ),
            DefectiveCrl::rejected(
                "IssuerNotCrlSigner",
                issuer_from(ca, |ca| {
                    let mut builder = CertBuilder::new_intermediate("Intermediate", ca.root());
                    builder.set_key_usages(vec![KeyUsagePurpose::KeyCertSign]);
                    builder.build()
                }),
                ValidCrl,
                |got| assert_matches!(got, CrlRejectReason::IssuerNotCrlSigner)
            ),
            DefectiveCrl::rejected(
                "IssuerWithoutKeyUsage",
                issuer_from(ca, |ca| {
                    let mut builder = CertBuilder::new_intermediate("Intermediate", ca.root());
                    builder.set_key_usages(vec![]);
                    builder.build()
                }),
                ValidCrl,
                |got| assert_matches!(got, CrlRejectReason::IssuerNotCrlSigner)
            ),
            DefectiveCrl::rejected(
                "LeafIssuer",
                issuer_from(ca, |ca| CertBuilder::new_leaf("Leaf", ca.root())
                    .san("leaf.itsallbroken.com")
                    .build()),
                ValidCrl,
                |got| assert_matches!(got, CrlRejectReason::IssuerNotCrlSigner)
            ),
        ]
    }

    /// CRL defects that are NOT detected by [`AcceptedCrl::try_accept()`].
    ///
    /// The chain to the CRL issuer is not verified when accepting a CRL. These
    /// cases are caught during signature verification.
    pub(crate) fn arbitrary_deferred_invalid_crl(
        ca: &'static TestCA,
    ) -> impl Strategy<Value = DefectiveCrl<CrlRejectReason>> {
        prop_oneof![
            DefectiveCrl::accepted(
                "IssuerExpired",
                issuer_from(ca, |ca| {
                    let mut builder = CertBuilder::new_intermediate("Intermediate", ca.root());
                    builder.set_not_after(date_time_ymd(2020, 1, 1));
                    builder.build()
                }),
                ValidCrl,
            ),
            DefectiveCrl::accepted(
                "IssuerNotYetValid",
                issuer_from(ca, |ca| {
                    let mut builder = CertBuilder::new_intermediate("Intermediate", ca.root());
                    builder.set_not_before(date_time_ymd(2100, 1, 1));
                    builder.build()
                }),
                ValidCrl,
            ),
            DefectiveCrl::accepted(
                "IssuerNotCa",
                issuer_from(ca, |ca| {
                    let mut builder =
                        CertBuilder::new_leaf("Leaf", ca.root()).san("leaf.itsallbroken.com");
                    builder.set_key_usages(vec![
                        KeyUsagePurpose::DigitalSignature,
                        KeyUsagePurpose::CrlSign,
                    ]);
                    builder.build()
                }),
                ValidCrl,
            ),
            DefectiveCrl::accepted(
                "IssuerUntrustedRoot",
                issuer_from(ca, |_| CertBuilder::new_root("Untrusted CA").build()),
                ValidCrl,
            ),
            DefectiveCrl::accepted(
                "IssuerForgedSignature",
                issuer_from(ca, |ca| {
                    // An evil root with the same cert ID as the trusted root,
                    // issuing an intermediate that claims to chain to the
                    // trusted root.
                    let mut builder = CertBuilder::new_root("Evil CA");
                    builder.set_cert_id(Vec::<u8>::from(ca.root().cert().cert_id().clone()));
                    let evil_root = builder.build();
                    CertBuilder::new_intermediate("Intermediate", &evil_root).build()
                }),
                ValidCrl,
            ),
            DefectiveCrl::accepted(
                "IssuerUnsupportedCriticalExtension",
                issuer_from(ca, |ca| {
                    let mut builder = CertBuilder::new_intermediate("Intermediate", ca.root());
                    builder.add_custom_extension(unknown_critical_extension());
                    builder.build()
                }),
                ValidCrl,
            ),
        ]
    }

    proptest! {
        /// A valid CRL is accepted, retaining the CRL fields.
        #[test]
        fn prop_accept(issuer in arbitrary_issuer(&CA)) {
            let crl = CrlBuilder::new(&issuer).build_with(&ValidCrl);

            let got = try_accept(&issuer, &crl).expect("valid CRL");

            prop_assert_eq!(
                got.issuer_cert_id().as_dangerous_comparable(),
                issuer.cert().cert_id().as_dangerous_comparable()
            );
            prop_assert_eq!(got.der().as_ref(), crl.as_der());
            prop_assert_eq!(got.der_sha256(), &Sha256::hash(crl.as_der()));
            prop_assert_eq!(
                got.this_update().as_secs(),
                crl.params().this_update.unix_timestamp() as u64
            );
            prop_assert_eq!(
                got.next_update().as_secs(),
                crl.params().next_update.unix_timestamp() as u64
            );
        }

        /// A CRL with a defect is rejected with the error specific to the
        /// defect.
        #[test]
        fn prop_reject_invalid(input in arbitrary_invalid_crl(&CA)) {
            input.assert_outcome(try_accept(input.issuer(), input.crl()));
        }

        /// A CRL with a defect that is deferred to signature verification is
        /// accepted.
        #[test]
        fn prop_accept_deferred_invalid(input in arbitrary_deferred_invalid_crl(&CA)) {
            input.assert_outcome(try_accept(input.issuer(), input.crl()));
        }
    }
}
