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

use crate::test_issuer::{CrlMutator, TestCrl};

/// Produce a CRL with a signature BIT STRING that declares unused (padding)
/// bits, leaving the signature bytes unchanged.
#[derive(Debug, Default, Clone)]
pub struct PaddedSignatureCrl;

impl CrlMutator for PaddedSignatureCrl {
    fn complete(&self, mut crl: TestCrl) -> TestCrl {
        let der = crl.der_mut();

        // Find the signature BIT STRING (tag, length, unused bits) - the last
        // field, extending to the end of the CRL.
        let offset = (0..der.len() - 2)
            .rev()
            .find(|&i| {
                der[i] == 0x03 && der[i + 1] as usize == der.len() - i - 2 && der[i + 2] == 0
            })
            .expect("signature bit string");

        der[offset + 2] = 1;
        crl
    }
}
