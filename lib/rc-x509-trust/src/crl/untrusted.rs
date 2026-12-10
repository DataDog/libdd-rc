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

/// A single CRL pushed by the server, as received on the wire.
///
/// This is untrusted input - the application is responsible for verifying
/// `crl_der` is signed by the certificate identified by `issuer_cert_id` (and
/// that the issuer is trusted) before use.
#[derive(Debug, PartialEq, Clone)]
#[cfg_attr(feature = "fuzzing", derive(arbitrary::Arbitrary))]
pub struct UntrustedCrl {
    /// The Subject Key Identifier (SKI) of the certificate that issued
    /// `crl_der`.
    #[cfg_attr(feature = "fuzzing", arbitrary(with = crate::fuzzing::arbitrary_bytes))]
    pub issuer_cert_id: Bytes,

    /// The DER-encoded CRL.
    #[cfg_attr(feature = "fuzzing", arbitrary(with = crate::fuzzing::arbitrary_bytes))]
    pub crl_der: Bytes,
}
