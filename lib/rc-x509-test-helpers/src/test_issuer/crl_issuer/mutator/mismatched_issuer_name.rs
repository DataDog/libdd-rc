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

use rcgen::{DistinguishedName, DnType};

use crate::test_issuer::{CrlBuilder, CrlMutator};

/// Produce a CRL signed by the issuer key, with an issuer name that does not
/// match the issuer certificate subject.
#[derive(Debug, Default, Clone)]
pub struct MismatchedIssuerNameCrl;

impl CrlMutator for MismatchedIssuerNameCrl {
    fn builder<'a>(&self, builder: CrlBuilder<'a>) -> CrlBuilder<'a> {
        let mut name = DistinguishedName::new();
        name.push(DnType::CommonName, "Evil CA");
        builder.issuer_name(name)
    }
}
