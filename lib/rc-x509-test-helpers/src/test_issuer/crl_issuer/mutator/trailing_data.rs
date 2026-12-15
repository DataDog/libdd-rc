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

/// Produce a CRL followed by trailing bytes.
#[derive(Debug, Default, Clone)]
pub struct TrailingDataCrl;

impl CrlMutator for TrailingDataCrl {
    fn complete(&self, mut crl: TestCrl) -> TestCrl {
        crl.der_mut().push(42);
        crl
    }
}
