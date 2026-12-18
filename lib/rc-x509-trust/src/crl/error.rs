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

use rc_crypto::certificate::id::{CertId, InvalidLength};
use rustls_pki_types::UnixTime;
use thiserror::Error;
use x509_parser::error::X509Error;

use crate::chain::ChainBuildError;

/// Errors accepting a batch of CRLs.
///
/// If any CRL in a batch is rejected, the entire batch is discarded.
#[derive(Debug, Error)]
pub enum CrlAcceptError {
    /// The issuer cert ID of a CRL is not a valid cert ID.
    #[error("invalid CRL issuer cert ID: {0}")]
    InvalidIssuerCertId(#[from] InvalidLength),

    /// The CRL for `issuer_cert_id` violates the CRL acceptance criteria.
    #[error("rejected CRL for issuer cert ID {issuer_cert_id}: {reason}")]
    Rejected {
        /// The cert ID of the (claimed) CRL issuer.
        issuer_cert_id: CertId,

        /// The acceptance criteria that was violated.
        #[source]
        reason: Box<CrlRejectReason>, // Boxed due to size.
    },
}

/// The reason a single CRL was rejected.
#[derive(Debug, Error)]
pub enum CrlRejectReason {
    /// The issuer certificate is not a known root, and is not in the local
    /// certificate cache.
    #[error("CRL issuer certificate not found")]
    MissingIssuer,

    /// A chain from the issuer certificate to a known root cannot be built from
    /// the local certificate cache.
    #[error("cannot build chain to CRL issuer: {0}")]
    IssuerChainBuild(#[from] ChainBuildError),

    /// The issuer certificate does not have the `cRLSign` key usage bit set.
    #[error("CRL issuer certificate does not have the cRLSign key usage")]
    IssuerNotCrlSigner,

    /// The CRL DER cannot be parsed.
    #[error("malformed CRL: {0}")]
    Malformed(X509Error),

    /// The CRL DER is followed by trailing bytes.
    #[error("CRL DER contains trailing data")]
    TrailingData,

    /// The CRL is an indirect CRL (RFC 5280 section 5.2.5), which may revoke
    /// certificates issued by a CA other than the CRL issuer.
    #[error("indirect CRLs are not supported")]
    IndirectCrl,

    /// The CRL is not acceptable to the CRL implementation used to check
    /// revocations during signature verification.
    #[error("unsupported CRL: {0}")]
    Unsupported(webpki::Error),

    /// The issuer name in the CRL does not match the subject name of the issuer
    /// certificate.
    #[error("CRL issuer name does not match the issuer certificate subject")]
    IssuerNameMismatch,

    /// The CRL is signed using an algorithm that is not accepted.
    #[error("unsupported CRL signature algorithm")]
    UnsupportedSignatureAlgorithm,

    /// The CRL signature does not verify under the issuer public key.
    #[error("CRL signature is invalid for the issuer public key")]
    SignatureInvalid,

    /// The CRL `thisUpdate` is later than the local clock.
    #[error(
        "CRL is not yet valid (current local epoch is {}, this_update={})",
        .now.as_secs(),
        .this_update.as_secs(),
    )]
    NotYetValid {
        /// The current local clock.
        now: UnixTime,
        /// The CRL thisUpdate.
        this_update: UnixTime,
    },

    /// The CRL does not contain a `nextUpdate` value.
    #[error("CRL does not contain a nextUpdate value")]
    MissingNextUpdate,

    /// The CRL `nextUpdate` is less than or equal to the local clock.
    #[error(
        "CRL has expired (current local epoch is {}, next_update={})",
        .now.as_secs(),
        .next_update.as_secs(),
    )]
    Expired {
        /// The current local clock.
        now: UnixTime,
        /// The CRL nextUpdate.
        next_update: UnixTime,
    },

    /// The CRL is not newer than the CRL already held for this issuer, and is
    /// not byte-identical to it.
    #[error(
        "CRL is not newer than the existing CRL (existing this_update={}, this_update={})",
        .existing_this_update.as_secs(),
        .this_update.as_secs(),
    )]
    NotNewer {
        /// The thisUpdate of the CRL already held.
        existing_this_update: UnixTime,
        /// The thisUpdate of the rejected CRL.
        this_update: UnixTime,
    },
}
