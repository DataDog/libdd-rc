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

use rc_crypto::{certificate::id::CertId, hash::Sha256Hash};
use rustls_pki_types::UnixTime;

/// A summary of a single CRL held by the client, used to report the client
/// revocation state to the server.
#[derive(Debug, Clone)]
pub struct CrlState {
    issuer_cert_id: CertId,
    der_sha256: Sha256Hash,
    this_update: UnixTime,
}

impl CrlState {
    /// Construct a [`CrlState`] for a CRL issued by `issuer_cert_id`.
    pub fn new(issuer_cert_id: CertId, der_sha256: Sha256Hash, this_update: UnixTime) -> Self {
        Self {
            issuer_cert_id,
            der_sha256,
            this_update,
        }
    }

    /// The cert ID of the CRL issuer.
    pub fn issuer_cert_id(&self) -> &CertId {
        &self.issuer_cert_id
    }

    /// The SHA256 hash of the CRL DER bytes.
    pub fn der_sha256(&self) -> &Sha256Hash {
        &self.der_sha256
    }

    /// The CRL `thisUpdate` value.
    pub fn this_update(&self) -> UnixTime {
        self.this_update
    }
}
