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

use std::{
    collections::VecDeque,
    sync::{Arc, Mutex},
};

use rc_crypto::certificate::id::CertId;
use rc_x509_proto_helpers::CertFuseFilter;
use rc_x509_trust::{
    crl::{CrlAcceptError, CrlState, UntrustedCrl},
    trust_store::VerificationError,
};

use crate::{Payload, ProdSealed, connection::AttestationVerifier};

#[derive(Debug, Default)]
struct Inner {
    verify_ret: VecDeque<Result<(), VerificationError>>,
    crl_state: Vec<CrlState>,
    crl_pushes: Vec<Vec<UntrustedCrl>>,
}

#[derive(Debug, Default)]
pub(crate) struct MockVerifier(Mutex<Inner>);

impl MockVerifier {
    pub(crate) fn with_verify_ret(
        self,
        v: impl IntoIterator<Item = Result<(), VerificationError>>,
    ) -> Self {
        self.0.lock().unwrap().verify_ret = v.into_iter().collect();
        self
    }

    pub(crate) fn with_crl_state(self, v: impl IntoIterator<Item = CrlState>) -> Self {
        self.0.lock().unwrap().crl_state = v.into_iter().collect();
        self
    }

    /// Return each batch of CRLs passed to [`AttestationVerifier::add_crls()`],
    /// in call order.
    pub(crate) fn crl_pushes(&self) -> Vec<Vec<UntrustedCrl>> {
        self.0.lock().unwrap().crl_pushes.clone()
    }
}

impl AttestationVerifier for MockVerifier {
    fn verify(
        &self,
        _signing_cert_id: &CertId,
        _signature: &rc_crypto::Signature,
        _payload: &Payload,
        _endpoint: &rc_x509_trust::EndpointHostname,
    ) -> Result<(), VerificationError> {
        self.0
            .lock()
            .unwrap()
            .verify_ret
            .pop_front()
            .expect("no mock values configured for verify()")
    }

    fn add<U>(&self, _certs: U)
    where
        U: Iterator<Item = rc_x509_trust::cert::UntrustedCert>,
    {
        // It does nothing!
    }

    fn cert_cache_filter(&self) -> Option<Arc<CertFuseFilter>> {
        // There is no certificate cache.
        None
    }

    fn crl_state(&self) -> Vec<CrlState> {
        self.0.lock().unwrap().crl_state.clone()
    }

    fn add_crls<U>(&self, crls: U) -> Result<(), CrlAcceptError>
    where
        U: Iterator<Item = UntrustedCrl>,
    {
        // All CRLs are accepted (and recorded).
        self.0.lock().unwrap().crl_pushes.push(crls.collect());
        Ok(())
    }
}

impl ProdSealed for MockVerifier {}
