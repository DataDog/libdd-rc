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

use rc_crypto::connection_id::IdNonce;
use rc_x509_proto_helpers::CertFuseFilter;
use rc_x509_trust::crl::CrlState;
use tokio_util::bytes::Bytes;

use crate::{app_info::AppInfo, codec::ClientToServer, instance_state::InstanceState};

pub(super) fn build_hello(
    app_info: &AppInfo,
    instance_state: &InstanceState,
    cert_cache_filter: Option<Arc<CertFuseFilter>>,
    crls: Vec<CrlState>,
) -> (IdNonce, ClientToServer) {
    let nonce = IdNonce::default();
    let client_nonce = Bytes::copy_from_slice(nonce.as_bytes());

    (
        nonce,
        ClientToServer::ClientHello {
            client_nonce,
            graceful: instance_state.graceful_disconnect(),
            ungraceful: instance_state.ungraceful_disconnect(),
            last_closed_connection_duration: instance_state.last_conn_duration(),
            reconnection_data: instance_state.reconnection_data(),
            version_info: instance_state.version().clone(),
            app_name: app_info.name().clone(),       // Refclone
            app_version: app_info.version().clone(), // Refclone
            metadata: instance_state.host_metadata().latest(),
            cert_cache_filter,
            crls,
        },
    )
}

#[cfg(test)]
mod tests {
    use rc_x509_proto::protocol::v1::{self, client_to_server::Message};

    use super::*;
    use crate::host_metadata::HostMetadataPublisher;

    /// The host tags are sent on the wire as the ClientHello's metadata
    /// snapshot.
    #[test]
    fn test_hello_encodes_metadata_snapshot() {
        let publisher = HostMetadataPublisher::new();
        publisher.set_tags(["env:prod", "app:web"]);

        let (_nonce, hello) = build_hello(
            &AppInfo::new("test", "0.0.0"),
            &InstanceState::new(publisher),
            None,
            Vec::new(),
        );

        let wire: v1::ClientToServer =
            rc_x509_proto::decode(Bytes::from(hello)).expect("valid encoding");
        let snapshot = match wire.message {
            Some(Message::ClientHello(v)) => v.metadata_snapshot.expect("snapshot is set"),
            other => panic!("unexpected message {other:?}"),
        };
        assert_eq!(snapshot.host_tags, ["app:web", "env:prod"]);
        assert!(snapshot.integration_metadata.is_empty());
    }
}
