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

use crate::test_issuer::{
    CrlMutator, TestCrl,
    crl_issuer::mutator::{ecdsa_sha256_oid_offsets, set_ecdsa_sha384},
};

/// Produce a CRL where the outer (unsigned) signature algorithm differs from
/// the signature algorithm within the signed TBS.
#[derive(Debug, Default, Clone)]
pub struct MismatchedSignatureAlgorithmCrl;

impl CrlMutator for MismatchedSignatureAlgorithmCrl {
    fn complete(&self, mut crl: TestCrl) -> TestCrl {
        let outer = *ecdsa_sha256_oid_offsets(crl.as_der()).last().unwrap();
        set_ecdsa_sha384(crl.der_mut(), outer);
        crl
    }
}
