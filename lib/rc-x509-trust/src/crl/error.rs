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

use rustls_pki_types::UnixTime;
use thiserror::Error;
use x509_parser::error::X509Error;

/// The reason a single CRL was rejected.
#[derive(Debug, Error)]
pub enum CrlRejectReason {
    /// The issuer certificate does not have the `cRLSign` key usage bit set.
    #[error("CRL issuer certificate does not have the cRLSign key usage")]
    IssuerNotCrlSigner,

    /// The CRL DER cannot be parsed.
    #[error("malformed CRL: {0}")]
    Malformed(X509Error),

    /// The CRL DER is followed by trailing bytes.
    #[error("CRL DER contains trailing data")]
    TrailingData,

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
}
