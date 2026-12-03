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

use rc_x509_client::{
    AbortOnDrop, AppInfo, ShutdownSignal,
    connection::AttestationVerifier,
    entrypoint::{DEFAULT_APPROX_MAX_CERT_CACHE_BYTES, LibraryEntrypoint, Main},
};
use rc_x509_roots::RootCertificate;
use rc_x509_trust::trust_store::{DefaultCertCache, TrustStore};
use tokio::sync::mpsc;
use tokio_stream::wrappers::ReceiverStream;

use crate::client::TestClient;

/// Configure a [`TestClient`] and initialise it for testing.
#[derive(Debug, Default)]
pub struct TestClientBuilder {
    ca: Option<RootCertificate>,
    max_deferred_payload_bytes: Option<usize>,
}

impl TestClientBuilder {
    /// Construct the [`TestClient`] according to the current config of `self`.
    pub fn build(self) -> TestClient {
        let mut client = Main::new(
            AppInfo::new("test", "0.0.0"),
            rc_x509_client::test_support::TestCapabilities::default(),
        );

        if let Some(v) = self.max_deferred_payload_bytes {
            client = client.with_max_deferred_payload_bytes(v);
        }

        if let Some(ca) = &self.ca {
            cfg_select! {
                debug_assertions => client = client.with_testing_verifier(
                    TrustStore::new(
                        [ca.clone(), ca.clone()],
                        DefaultCertCache::new(DEFAULT_APPROX_MAX_CERT_CACHE_BYTES as _),
                    )
                ),
                _ => panic!("enabling testing roots is only possible in debug builds"),
            };
        }

        self.do_build(client)
    }

    /// Set the root CA to use when verifying payloads.
    ///
    /// NOTE: this can only be used in "dev" builds (with `debug_assertions`
    /// enabled) else building the client will fail with a compiler error.
    pub fn with_testing_roots(mut self, roots: RootCertificate) -> Self {
        self.ca = Some(roots);
        self
    }

    /// Set the maximum total payload size (in bytes) of dispatch requests that
    /// may be pending deferred verification.
    pub fn with_max_deferred_payload_bytes(mut self, max: usize) -> Self {
        self.max_deferred_payload_bytes = Some(max);
        self
    }

    fn do_build<V>(
        self,
        client: Main<V, rc_x509_client::test_support::TestCapabilities>,
    ) -> TestClient
    where
        V: AttestationVerifier + 'static,
    {
        let (signal, stop) = ShutdownSignal::new();
        let (event_tx, event_rx) = mpsc::channel(1);
        let handle = AbortOnDrop::from(tokio::spawn(
            client.entrypoint(signal, ReceiverStream::from(event_rx)),
        ));

        TestClient::new(handle, stop, event_tx)
    }
}
