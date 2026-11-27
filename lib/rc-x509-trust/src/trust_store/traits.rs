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

use std::sync::Arc;

use rc_crypto::certificate::id::CertId;
use rc_x509_proto_helpers::CertFuseFilter;

use crate::cert::UntrustedCert;

/// A [`CertCache`] holds [`Certificate`] instances locally, making them
/// available for retrieval and removal by their [`CertId`].
///
/// All certificates are untrusted inputs to the trust store, which verifies
/// they are valid for the time of use only.
///
/// # Panics
///
/// Implementations guarantee a stable mapping of [`CertId`] to [`Certificate`],
/// panicking if any inconsistent mapping is found under the assumption exactly
/// one [`Certificate`] exists per key.
///
/// [`Certificate`]: rc_crypto::certificate::Certificate
pub trait CertCache: Send + Sync + std::fmt::Debug + 'static {
    /// Insert `cert`, making it available to subsequent queries using its
    /// [`CertId`].
    fn insert(&self, cert: UntrustedCert);

    /// Retrieve a [`Certificate`] by the [`CertId`], if previously inserted.
    fn get(&self, cert_id: &CertId) -> Option<Arc<UntrustedCert>>;

    /// Remove the [`Certificate`] which has the specified [`CertId`].
    ///
    /// [`Certificate`]: rc_crypto::certificate::Certificate
    fn remove(&self, cert_id: &CertId);

    /// Construct a [`CertFuseFilter`] summarising the set of
    /// [`Certificate`] currently held in this cache.
    ///
    /// Returns [`None`] if the filter cannot be constructed.
    ///
    /// [`Certificate`]: rc_crypto::certificate::Certificate
    fn fingerprint(&self) -> Option<Arc<CertFuseFilter>>;
}
