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

use rc_x509_trust::EndpointHostname;
use tokio_util::sync::CancellationToken;
use tracing::{debug, warn};

use crate::{
    app_info::AppInfo,
    codec::{DecodingError, ProtocolError, ServerToClient},
    connection::handler::{
        AttestationVerifier, SendToServer, ServerMessageDelegate, delegate::state::State,
    },
    dispatch::DispatchPublisher,
    instance_state::InstanceState,
};

use super::fsm;

/// Handler for [`ServerToClient`] messages (an implementation of
/// [`ServerMessageDelegate`]).
#[derive(Debug)]
pub(crate) struct MessageDelegate<V>(State<V>);

impl<V> MessageDelegate<V>
where
    V: AttestationVerifier,
{
    pub(crate) fn new(
        stop: CancellationToken,
        instance_state: Arc<InstanceState>,
        dispatch: DispatchPublisher,
        app_info: AppInfo,
        endpoint_hostname: EndpointHostname,
        verifier: V,
        max_deferred_payload_bytes: usize,
    ) -> Self {
        Self(State::PreHandshake(fsm::Fsm::new(
            instance_state,
            stop,
            dispatch,
            app_info,
            verifier,
            endpoint_hostname,
            max_deferred_payload_bytes,
        )))
    }

    /// Process `msg`, reporting any deserialisation error to the server and
    /// otherwise dispatching to the current phase.
    async fn process_impl<IO>(
        state: State<V>,
        msg: Result<ServerToClient, DecodingError>,
        reply: &mut IO,
    ) -> State<V>
    where
        IO: SendToServer,
    {
        // If the connection has been marked as having experienced a protocol
        // error, all further messages are dropped. This client is waiting for
        // the server to close the connection.
        if let State::Error(s) = state {
            debug!("dropping message due to protocol error");
            return State::Error(s);
        }

        // Report any deserialisation errors to the server.
        let msg = match msg {
            Ok(v) => v,
            Err(e) => {
                warn!(
                    error=%e,
                    endpoint_hostname = %state.endpoint_hostname(),
                    "dropping invalid message from server"
                );

                return state
                    .protocol_error(reply, ProtocolError::DeserialisationFailed(e.to_string()))
                    .await;
            }
        };

        state.process(msg, reply).await
    }

    /// Returns the current lifecycle state.
    #[cfg(test)]
    pub(super) fn state(&self) -> &State<V> {
        &self.0
    }
}

impl<IO, V> ServerMessageDelegate<IO> for MessageDelegate<V>
where
    IO: SendToServer,
    V: AttestationVerifier,
{
    async fn send_hello(self, reply: &mut IO) -> Self {
        Self(self.0.send_hello(reply).await)
    }

    async fn process(self, msg: Result<ServerToClient, DecodingError>, reply: &mut IO) -> Self {
        Self(Self::process_impl(self.0, msg, reply).await)
    }

    fn is_active(&self) -> bool {
        matches!(self.0, State::Active(_))
    }
}

#[cfg(test)]
mod tests {
    use assert_matches::assert_matches;
    use futures::FutureExt;
    use proptest::prelude::*;
    use rc_crypto::connection_id::{ConnectionId, IdNonce, UntrustedConnectionId};
    use rc_x509_trust::{
        cert::UntrustedCertBytes,
        crl::{CrlState, UntrustedCrl},
    };
    use tokio_util::bytes::Bytes;

    use crate::{
        build_version::BuildVersion,
        codec::{
            CertPushViolation, ClientToServer, DispatchViolation, HandshakeViolation,
            tests::SAMPLE_CERT_DER,
        },
        connection::{
            ReconnectionData,
            handler::delegate::fsm::test_helpers::{
                any_server_to_client, arbitrary_connection_id, arbitrary_invalid_dispatch_request,
                arbitrary_untrusted_crls, arbitrary_valid_dispatch_request, do_handshake,
                filter_allowed_after_handshake, filter_allowed_at_any_time, has_reply,
            },
            mock_verifier::MockVerifier,
        },
        dispatch::new_dispatcher_interconnect,
        entrypoint::DEFAULT_MAX_DEFERRED_PAYLOAD_BYTES,
        host_metadata::HostMetadata,
        mocks::{io::new_io_pair, mock_endpoint_hostname},
        tests::arbitrary_crl_states,
    };

    use super::*;

    /// Test handling of a PING server message.
    #[tokio::test]
    async fn test_ping_pong() {
        let (dispatch_publish, _dispatch_stream, _dispatch_responder) =
            new_dispatcher_interconnect();
        let d = MessageDelegate::new(
            CancellationToken::default(),
            Arc::new(InstanceState::default()),
            dispatch_publish,
            AppInfo::new("bananas", "1.0.0"),
            mock_endpoint_hostname(),
            MockVerifier::default(),
            DEFAULT_MAX_DEFERRED_PAYLOAD_BYTES,
        );

        let (mut client, mut server) = new_io_pair();

        d.process(Ok(ServerToClient::Ping), &mut client).await;

        let got = server.recv().await.expect("must reply");
        assert_matches!(got, ClientToServer::Pong);
    }

    /// Reconnection data received on one connection is reflected back in the
    /// `ClientHello` of subsequent connections from the same instance.
    #[tokio::test]
    async fn test_reconnection_data_in_hello() {
        let instance_state = Arc::new(InstanceState::default());

        let new_delegate = || {
            let (dispatch_publish, _dispatch_stream, _dispatch_responder) =
                new_dispatcher_interconnect();
            MessageDelegate::new(
                CancellationToken::default(),
                Arc::clone(&instance_state),
                dispatch_publish,
                AppInfo::new("bananas", "1.0.0"),
                mock_endpoint_hostname(),
                MockVerifier::default(),
                DEFAULT_MAX_DEFERRED_PAYLOAD_BYTES,
            )
        };

        let (mut client, mut server) = new_io_pair();

        // The first connection receives reconnection data from the server
        // before the handshake.
        let want = ReconnectionData::new(Bytes::from_static(b"platanos"));
        let d = new_delegate()
            .process(
                Ok(ServerToClient::SetReconnectionData(want.clone())),
                &mut client,
            )
            .await;
        assert_matches!(d.state(), State::PreHandshake(..));

        // Which is presented in the hello of the first connection:
        d.send_hello(&mut client).await;
        assert_matches!(
            server.recv().await,
            Some(ClientToServer::ClientHello { reconnection_data, .. }) => {
                assert_eq!(reconnection_data, Some(want));
            }
        );

        // And the server updates it after the handshake has started.
        let want = ReconnectionData::new(Bytes::from_static(b"bananas"));
        let d = new_delegate().send_hello(&mut client).await;
        let _ = server.recv().await.expect("must send hello");
        d.process(
            Ok(ServerToClient::SetReconnectionData(want.clone())),
            &mut client,
        )
        .await;

        // A new connection presents the latest reconnection data.
        new_delegate().send_hello(&mut client).await;
        assert_matches!(
            server.recv().await,
            Some(ClientToServer::ClientHello { reconnection_data, .. }) => {
                assert_eq!(reconnection_data, Some(want));
            }
        );
    }

    /// Happy path test for a successful handshake.
    #[tokio::test]
    async fn test_handshake() {
        let (dispatch_publish, _dispatch_stream, _dispatch_responder) =
            new_dispatcher_interconnect();
        let mut d = MessageDelegate::new(
            CancellationToken::default(),
            Arc::new(InstanceState::default()),
            dispatch_publish,
            AppInfo::new("bananas", "opaque 1.0.0"),
            mock_endpoint_hostname(),
            MockVerifier::default(),
            DEFAULT_MAX_DEFERRED_PAYLOAD_BYTES,
        );

        // The initial state is "pre-handshake":
        assert_matches!(d.state(), State::PreHandshake(..));

        let (mut client, mut server) = new_io_pair();

        // Trigger the delegate to send the initial handshake message.
        d = d.send_hello(&mut client).await;

        // Which drives the state to "handshaking":
        assert_matches!(d.state(), State::Handshaking(..));

        // Verify the data provided in the handshake, and extract the nonce:
        let client_nonce = assert_matches!(
            server.recv().await,
            Some(ClientToServer::ClientHello {
                client_nonce,
                graceful,
                ungraceful,
                last_closed_connection_duration,
                reconnection_data,
                version_info,
                app_name,
                app_version,
                metadata,
                cert_cache_filter,
                crls,
            }) => {
                assert_eq!(graceful.as_raw(), 0);
                assert_eq!(ungraceful.as_raw(), 0);
                assert_eq!(last_closed_connection_duration.as_seconds(), 0);
                assert_eq!(reconnection_data, None);
                assert_eq!(version_info, BuildVersion::from_build());
                assert_eq!(app_name.to_string(), "bananas");
                assert_eq!(app_version.to_string(), "opaque 1.0.0");
                assert_eq!(metadata, HostMetadata::default());
                assert_eq!(client_nonce.len(), 16); // 128 bits of randomness.

                // The mock verifier holds no certificate cache.
                assert!(cert_cache_filter.is_none());

                // The mock verifier holds no CRLs.
                assert!(crls.is_empty());

                client_nonce
            }
        );

        // Derive the final connection ID:
        let server_nonce = IdNonce::default();
        let connection_id = ConnectionId::new(&client_nonce, server_nonce.as_bytes());

        // Deliver the ACK to the delegate:
        d = d
            .process(
                Ok(ServerToClient::ClientHelloAck {
                    connection_id: UntrustedConnectionId::new(
                        Bytes::copy_from_slice(server_nonce.as_bytes()),
                        Bytes::copy_from_slice(connection_id.as_bytes()),
                    ),
                }),
                &mut client,
            )
            .await;

        // Which completes the handshake for the client:
        assert_matches!(d.state(), State::Active(..));
    }

    /// A message that could not be decoded off the wire raises a protocol
    /// error, and transitions the connection into the error state.
    #[tokio::test]
    async fn test_decode_error() {
        let (dispatch_publish, _dispatch_stream, _dispatch_responder) =
            new_dispatcher_interconnect();
        let mut d = MessageDelegate::new(
            CancellationToken::default(),
            Arc::new(InstanceState::default()),
            dispatch_publish,
            AppInfo::new("bananas", "1.0.0"),
            mock_endpoint_hostname(),
            MockVerifier::default(),
            DEFAULT_MAX_DEFERRED_PAYLOAD_BYTES,
        );

        let (mut client, mut server) = new_io_pair();

        d = d.process(Err(DecodingError::NoMessage), &mut client).await;

        assert_matches!(
            server.recv().await,
            Some(ClientToServer::ProtocolError {
                reason,
                is_handshake_complete
            }) => {
                assert!(!is_handshake_complete);
                assert_matches!(reason, ProtocolError::DeserialisationFailed(msg) => {
                    // Error message is reported to the server:
                    assert_eq!(msg, DecodingError::NoMessage.to_string());
                });
            }
        );

        assert_matches!(d.state(), State::Error(..));
    }

    /// A batch push of certificates causes a protocol violation if any one of
    /// them cannot be parsed into a valid certificate.
    #[tokio::test]
    async fn test_bad_der_is_protocol_violation() {
        let (dispatch_publish, _dispatch_stream, _dispatch_responder) =
            new_dispatcher_interconnect();
        let mut d = MessageDelegate::new(
            CancellationToken::default(),
            Arc::new(InstanceState::default()),
            dispatch_publish,
            AppInfo::new("bananas", "1.0.0"),
            mock_endpoint_hostname(),
            MockVerifier::default(),
            DEFAULT_MAX_DEFERRED_PAYLOAD_BYTES,
        );

        let (mut client, mut server) = new_io_pair();

        d = d
            .process(
                Ok(ServerToClient::CertificatePush(vec![
                    UntrustedCertBytes::new(SAMPLE_CERT_DER),
                    UntrustedCertBytes::new(vec![42]),
                ])),
                &mut client,
            )
            .await;

        assert_matches!(
            server.recv().await,
            Some(ClientToServer::ProtocolError {
                reason,
                is_handshake_complete
            }) => {
                assert!(!is_handshake_complete);
                assert_matches!(reason, ProtocolError::CertPush(CertPushViolation::InvalidDer(e)) => {
                    // Error message is reported to the server:
                    assert_eq!(e, "invalid der when parsing x509 cert: Parsing requires 1 bytes/chars");
                });
            }
        );

        assert_matches!(d.state(), State::Error(..));
    }

    proptest! {
        /// The CRL state held by the verifier is reported in the
        /// `ClientHello`.
        #[test]
        fn prop_crl_state_in_hello(crls in arbitrary_crl_states()) {
            tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .unwrap()
                .block_on(prop_crl_state_in_hello_body(crls));
        }

        /// A CRL push delivered before, during, or after the handshake is
        /// passed to the verifier, and confirmed by replying with the
        /// verifier's CRL state.
        #[test]
        fn prop_crl_push(
            pre_handshake in arbitrary_untrusted_crls(),
            during_handshake in arbitrary_untrusted_crls(),
            post_handshake in arbitrary_untrusted_crls(),
            crl_state in arbitrary_crl_states(),
        ) {
            tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .unwrap()
                .block_on(prop_crl_push_body(
                    pre_handshake,
                    during_handshake,
                    post_handshake,
                    crl_state,
                ));
        }

        /// Assert that a message that causes a deserialisation error causes the
        /// client to report a protocol error and refuse subsequent messages,
        /// even once the handshake has completed.
        #[test]
        fn prop_deserialisation_error_rejects_messages(
            msg in filter_allowed_after_handshake(any_server_to_client()),
        ) {
            tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .unwrap()
                .block_on(prop_deserialisation_error_rejects_messages_body(msg));
        }

        /// Deliver a ClientHelloAck before the client sends the ClientHello,
        /// and ensure a protocol error is reported.
        ///
        /// Assert all subsequent messages from the server are ignored.
        #[test]
        fn prop_handshake_ack_before_hello(
            post_ack_msg in any_server_to_client(),
        ) {
            tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .unwrap()
                .block_on(prop_handshake_ack_before_hello_body(post_ack_msg));
        }

        /// Deliver two ClientHelloAck and ensure a protocol error is reported.
        ///
        /// Assert all subsequent messages from the server are ignored.
        #[test]
        fn prop_handshake_duplicate_ack(
            post_ack_msg in any_server_to_client(),
        ) {
            tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .unwrap()
                .block_on(prop_handshake_duplicate_body(post_ack_msg));
        }

        /// Any non-handshake message can be delivered after the handshake has
        /// completed without causing it to transition into the error state.
        #[test]
        fn prop_any_message_after_handshake(
            msg in filter_allowed_after_handshake(any_server_to_client()),
        ) {
            tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .unwrap()
                .block_on(prop_any_message_after_handshake_body(msg));
        }

        /// An invalid dispatch request causes the client to transition to the
        /// error state, raise a protocol error, and refuse subsequent requests
        /// of any sort.
        #[test]
        fn prop_invalid_dispatch_raises_protocol_error(
            invalid_dispatch in arbitrary_invalid_dispatch_request(),
            valid_msg in any_server_to_client(),
        ) {
            tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .unwrap()
                .block_on(prop_invalid_dispatch_raises_protocol_error_body(invalid_dispatch, valid_msg));
        }

        /// A dispatch request targeting a connection ID other than the one
        /// agreed during the handshake causes the client to raise a protocol
        /// error, and refuse subsequent requests of any sort.
        #[test]
        fn prop_dispatch_connection_id_mismatch(
            dispatch in arbitrary_valid_dispatch_request(arbitrary_connection_id()),
            valid_msg in any_server_to_client(),
        ) {
            tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .unwrap()
                .block_on(prop_dispatch_connection_id_mismatch_body(dispatch, valid_msg));
        }

        /// Assert that the message types accepted by the
        /// `filter_allowed_at_any_time` function can be delivered at any stage
        /// of the handshake while still leading to a successful handshake.
        ///
        /// This optimisation allows PING/PONG messages to be sent, and
        /// certificates pre-staged on the client in parallel to the client
        /// generating and sending the HELLO message to reduce end-to-end
        /// latency for the first dispatch after connecting.
        #[test]
        fn prop_message_types_allowed_during_handshake(
            pre_handshake in proptest::option::of(filter_allowed_at_any_time(any_server_to_client())),
            during_handshake in proptest::option::of(filter_allowed_at_any_time(any_server_to_client())),
            post_handshake in proptest::option::of(filter_allowed_at_any_time(any_server_to_client())),
        ) {
            tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .unwrap()
                .block_on(prop_message_types_allowed_during_handshake_body(pre_handshake, during_handshake, post_handshake));
        }

        /// Assert the client rejects connection IDs that cannot be proven to
        /// have been derived from the client nonce.
        #[test]
        fn prop_handshake_connection_id_rejected(
            server_nonce in any::<[u8; 16]>(),
            proposed_id in any::<[u8; 16]>(),
            post_error_msg in any_server_to_client(),
        ) {
            tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .unwrap()
                .block_on(prop_handshake_connection_id_rejected_body(server_nonce, proposed_id, post_error_msg));
        }
    }

    async fn prop_crl_state_in_hello_body(crls: Vec<CrlState>) {
        let (dispatch_publish, _dispatch_stream, _dispatch_responder) =
            new_dispatcher_interconnect();
        let d = MessageDelegate::new(
            CancellationToken::default(),
            Arc::new(InstanceState::default()),
            dispatch_publish,
            AppInfo::new("bananas", "1.0.0"),
            mock_endpoint_hostname(),
            MockVerifier::default().with_crl_state(crls.clone()),
            DEFAULT_MAX_DEFERRED_PAYLOAD_BYTES,
        );

        let (mut client, mut server) = new_io_pair();

        d.send_hello(&mut client).await;

        let got = assert_matches!(
            server.recv().await,
            Some(ClientToServer::ClientHello { crls, .. }) => crls
        );
        assert_eq!(got, crls);
    }

    async fn prop_crl_push_body(
        pre_handshake: Vec<UntrustedCrl>,
        during_handshake: Vec<UntrustedCrl>,
        post_handshake: Vec<UntrustedCrl>,
        crl_state: Vec<CrlState>,
    ) {
        let (dispatch_publish, _dispatch_stream, _dispatch_responder) =
            new_dispatcher_interconnect();
        let verifier = Arc::new(MockVerifier::default().with_crl_state(crl_state.clone()));
        let mut d = MessageDelegate::new(
            CancellationToken::default(),
            Arc::new(InstanceState::default()),
            dispatch_publish,
            AppInfo::new("bananas", "1.0.0"),
            mock_endpoint_hostname(),
            Arc::clone(&verifier),
            DEFAULT_MAX_DEFERRED_PAYLOAD_BYTES,
        );

        let (mut client, mut server) = new_io_pair();

        // Before the handshake begins:
        d = d
            .process(
                Ok(ServerToClient::CrlPush(pre_handshake.clone())),
                &mut client,
            )
            .await;
        assert_matches!(
            server.recv().await,
            Some(ClientToServer::RevocationState { crls }) => {
                assert_eq!(crls, crl_state);
            }
        );
        assert_matches!(d.state(), State::PreHandshake(..));

        // During the handshake:
        d = d.send_hello(&mut client).await;
        let client_nonce = assert_matches!(
            server.recv().await,
            Some(ClientToServer::ClientHello { client_nonce, .. }) => client_nonce
        );
        d = d
            .process(
                Ok(ServerToClient::CrlPush(during_handshake.clone())),
                &mut client,
            )
            .await;
        assert_matches!(
            server.recv().await,
            Some(ClientToServer::RevocationState { crls }) => {
                assert_eq!(crls, crl_state);
            }
        );
        assert_matches!(d.state(), State::Handshaking(..));

        // After the handshake completes:
        let server_nonce = IdNonce::default();
        let connection_id = ConnectionId::new(&client_nonce, server_nonce.as_bytes());
        d = d
            .process(
                Ok(ServerToClient::ClientHelloAck {
                    connection_id: UntrustedConnectionId::new(
                        Bytes::copy_from_slice(server_nonce.as_bytes()),
                        Bytes::copy_from_slice(connection_id.as_bytes()),
                    ),
                }),
                &mut client,
            )
            .await;
        assert_matches!(d.state(), State::Active(..));
        d = d
            .process(
                Ok(ServerToClient::CrlPush(post_handshake.clone())),
                &mut client,
            )
            .await;
        assert_matches!(
            server.recv().await,
            Some(ClientToServer::RevocationState { crls }) => {
                assert_eq!(crls, crl_state);
            }
        );
        assert_matches!(d.state(), State::Active(..));

        // Every push reached the verifier, in order.
        assert_eq!(
            verifier.crl_pushes(),
            [pre_handshake, during_handshake, post_handshake]
        );
    }

    async fn prop_deserialisation_error_rejects_messages_body(msg: ServerToClient) {
        let (dispatch_publish, _dispatch_stream, _dispatch_responder) =
            new_dispatcher_interconnect();
        let mut d = MessageDelegate::new(
            CancellationToken::default(),
            Arc::new(InstanceState::default()),
            dispatch_publish,
            AppInfo::new("bananas", "1.0.0"),
            mock_endpoint_hostname(),
            MockVerifier::default(),
            DEFAULT_MAX_DEFERRED_PAYLOAD_BYTES,
        );

        let (mut client, mut server) = new_io_pair();

        // Drive a complete, successful handshake.
        (d, _) = do_handshake(d, &mut client, &mut server).await;

        // Nothing further from the client:
        assert_matches!(server.recv().now_or_never(), None);

        // Deliver a deserialisation error to the client:
        d = d.process(Err(DecodingError::NoMessage), &mut client).await;

        // Which should cause it to emit a protocol error:
        assert_matches!(
            server.recv().await,
            Some(ClientToServer::ProtocolError {
                reason,
                is_handshake_complete
            }) => {
                assert!(is_handshake_complete); // Complete
                assert_matches!(reason, ProtocolError::DeserialisationFailed(v) => {
                    assert_eq!(v, DecodingError::NoMessage.to_string());
                });
            }
        );

        // And transition to the error state:
        assert_matches!(d.state(), State::Error(..));

        // Causing it to reject all subsequent messages:
        d = d.process(Ok(msg), &mut client).await;

        assert_matches!(server.recv().now_or_never(), None);
        assert_matches!(d.state(), State::Error(..));
    }

    async fn prop_handshake_ack_before_hello_body(post_ack_msg: ServerToClient) {
        let (dispatch_publish, _dispatch_stream, _dispatch_responder) =
            new_dispatcher_interconnect();
        let mut d = MessageDelegate::new(
            CancellationToken::default(),
            Arc::new(InstanceState::default()),
            dispatch_publish,
            AppInfo::new("bananas", "1.0.0"),
            mock_endpoint_hostname(),
            MockVerifier::default(),
            DEFAULT_MAX_DEFERRED_PAYLOAD_BYTES,
        );

        let (mut client, mut server) = new_io_pair();

        // Derive some made up ID:
        let client_nonce = IdNonce::default();
        let server_nonce = IdNonce::default();
        let connection_id = ConnectionId::new(client_nonce.as_bytes(), server_nonce.as_bytes());

        assert_matches!(d.state(), State::PreHandshake(..));

        // Deliver the out-of-order ACK to the delegate:
        d = d
            .process(
                Ok(ServerToClient::ClientHelloAck {
                    connection_id: UntrustedConnectionId::new(
                        Bytes::copy_from_slice(server_nonce.as_bytes()),
                        Bytes::copy_from_slice(connection_id.as_bytes()),
                    ),
                }),
                &mut client,
            )
            .await;

        // The client MUST now report a protocol violation:
        let err = server.recv().await.expect("protocol violation notify");
        assert_matches!(err, ClientToServer::ProtocolError { reason, is_handshake_complete } => {
            assert!(!is_handshake_complete);
            assert_eq!(reason, ProtocolError::Handshake(HandshakeViolation::AckBeforeHello));
        });

        // It transitions to the error state to uphold the subsequent checks:
        assert_matches!(d.state(), State::Error(..));

        // The client MUST now be in the error state, and ignore any further
        // messages from the server, no matter their content:
        d = d.process(Ok(post_ack_msg), &mut client).await;
        assert_matches!(server.recv().now_or_never(), None);

        // Remaining in the error state:
        assert_matches!(d.state(), State::Error(..));

        // Avoids errors in the FFI layer until the server closes the
        // connection.
        assert!(!server.is_connection_closed());
    }

    async fn prop_handshake_duplicate_body(post_ack_msg: ServerToClient) {
        let (dispatch_publish, _dispatch_stream, _dispatch_responder) =
            new_dispatcher_interconnect();
        let mut d = MessageDelegate::new(
            CancellationToken::default(),
            Arc::new(InstanceState::default()),
            dispatch_publish,
            AppInfo::new("bananas", "1.0.0"),
            mock_endpoint_hostname(),
            MockVerifier::default(),
            DEFAULT_MAX_DEFERRED_PAYLOAD_BYTES,
        );

        let (mut client, mut server) = new_io_pair();

        // Drive a complete, successful handshake.
        (d, _) = do_handshake(d, &mut client, &mut server).await;

        // Which completes the handshake for the client:
        assert_matches!(d.state(), State::Active(..));

        // Attempt a second delivery - the content is irrelevant, as an ACK
        // received in the Active state is rejected regardless:
        d = d
            .process(
                Ok(ServerToClient::ClientHelloAck {
                    connection_id: UntrustedConnectionId::new(
                        Bytes::from_static(&[0; 16]),
                        Bytes::from_static(&[0; 16]),
                    ),
                }),
                &mut client,
            )
            .await;

        // Which errors the client:
        assert_matches!(d.state(), State::Error(..));

        // Causing it to emit a protocol error:
        assert_matches!(
            server.recv().await,
            Some(ClientToServer::ProtocolError {
                reason,
                is_handshake_complete
            }) => {
                assert!(is_handshake_complete); // Completed!
                assert_eq!(reason, ProtocolError::Handshake(HandshakeViolation::DuplicateAck));
            }
        );

        // The client is now in the error state, and MUST ignore any further
        // messages from the server, no matter their content:
        d = d.process(Ok(post_ack_msg), &mut client).await;
        assert_matches!(server.recv().now_or_never(), None);

        // Remaining in the error state:
        assert_matches!(d.state(), State::Error(..));

        // Avoids errors in the FFI layer until the server closes the
        // connection.
        assert!(!server.is_connection_closed());
    }

    async fn prop_any_message_after_handshake_body(mut msg: ServerToClient) {
        let (dispatch_publish, _dispatch_stream, _dispatch_responder) =
            new_dispatcher_interconnect();
        let mut d = MessageDelegate::new(
            CancellationToken::default(),
            Arc::new(InstanceState::default()),
            dispatch_publish,
            AppInfo::new("bananas", "1.0.0"),
            mock_endpoint_hostname(),
            MockVerifier::default().with_verify_ret([Ok(())]),
            DEFAULT_MAX_DEFERRED_PAYLOAD_BYTES,
        );

        let (mut client, mut server) = new_io_pair();

        // Drive a complete, successful handshake.
        let connection_id;
        (d, connection_id) = do_handshake(d, &mut client, &mut server).await;

        // Nothing further from the client:
        assert_matches!(server.recv().now_or_never(), None);

        // Generated dispatch requests target a random connection ID - retarget
        // them at this connection so they are accepted:
        if let ServerToClient::Dispatch {
            connection_id: id, ..
        } = &mut msg
        {
            *id = Bytes::copy_from_slice(connection_id.as_bytes());
        }

        // Deliver any message to the client:
        d = d.process(Ok(msg), &mut client).await;

        // The message is considered acceptable so long as the client stays in
        // the active connection state:
        assert_matches!(d.state(), State::Active(..));
    }

    async fn prop_invalid_dispatch_raises_protocol_error_body(
        mut invalid_dispatch: ServerToClient,
        valid_msg: ServerToClient,
    ) {
        let (dispatch_publish, _dispatch_stream, _dispatch_responder) =
            new_dispatcher_interconnect();
        let mut d = MessageDelegate::new(
            CancellationToken::default(),
            Arc::new(InstanceState::default()),
            dispatch_publish,
            AppInfo::new("bananas", "1.0.0"),
            mock_endpoint_hostname(),
            MockVerifier::default(),
            DEFAULT_MAX_DEFERRED_PAYLOAD_BYTES,
        );

        let (mut client, mut server) = new_io_pair();

        // Drive a complete, successful handshake.
        let connection_id;
        (d, connection_id) = do_handshake(d, &mut client, &mut server).await;

        assert_matches!(d.state(), State::Active(..));

        // Retarget the invalid dispatch at this connection, so that the
        // violation is caused by the generated defect, and not a connection ID
        // mismatch:
        assert_matches!(
            &mut invalid_dispatch,
            ServerToClient::Dispatch { connection_id: id, .. } => {
                *id = Bytes::copy_from_slice(connection_id.as_bytes());
            }
        );

        // Deliver the invalid dispatch message:
        d = d.process(Ok(invalid_dispatch), &mut client).await;

        // Which should cause the client to emit a protocol violation error:
        let err = assert_matches!(
            server.recv().await,
            Some(ClientToServer::ProtocolError {
                reason,
                is_handshake_complete
            }) => {
                assert!(is_handshake_complete); // Complete
                reason
            }
        );

        // The violation can only be one of these variants:
        assert_matches!(
            err,
            ProtocolError::Dispatch(
                _,
                DispatchViolation::BeforeHandshake
                    | DispatchViolation::MissingSignature
                    | DispatchViolation::MalformedSignature(..)
                    | DispatchViolation::CertIdInvalidLength(..)
            )
        );

        // The client MUST now be in the error state:
        assert_matches!(d.state(), State::Error(..));

        // Which causes it to refuse any subsequent valid message:
        d = d.process(Ok(valid_msg), &mut client).await;
        assert_matches!(server.recv().now_or_never(), None);
        assert_matches!(d.state(), State::Error(..));
    }

    async fn prop_dispatch_connection_id_mismatch_body(
        dispatch: ServerToClient,
        valid_msg: ServerToClient,
    ) {
        let (dispatch_publish, _dispatch_stream, _dispatch_responder) =
            new_dispatcher_interconnect();
        let mut d = MessageDelegate::new(
            CancellationToken::default(),
            Arc::new(InstanceState::default()),
            dispatch_publish,
            AppInfo::new("bananas", "1.0.0"),
            mock_endpoint_hostname(),
            MockVerifier::default(),
            DEFAULT_MAX_DEFERRED_PAYLOAD_BYTES,
        );

        let (mut client, mut server) = new_io_pair();

        // Drive a complete, successful handshake.
        let connection_id;
        (d, connection_id) = do_handshake(d, &mut client, &mut server).await;

        assert_matches!(d.state(), State::Active(..));

        // The otherwise valid dispatch targets a random connection ID:
        let correlation_id = assert_matches!(
            &dispatch,
            ServerToClient::Dispatch { connection_id: id, correlation_id, .. } => {
                // The chance of generating the agreed connection ID is
                // negligible.
                if id.as_ref() == connection_id.as_bytes() {
                    return;
                }
                *correlation_id
            }
        );

        d = d.process(Ok(dispatch), &mut client).await;

        // Which should cause the client to emit a protocol violation error:
        assert_matches!(
            server.recv().await,
            Some(ClientToServer::ProtocolError {
                reason,
                is_handshake_complete
            }) => {
                assert!(is_handshake_complete); // Complete
                assert_eq!(
                    reason,
                    ProtocolError::Dispatch(correlation_id, DispatchViolation::ConnectionIdMismatch)
                );
            }
        );

        // The client MUST now be in the error state:
        assert_matches!(d.state(), State::Error(..));

        // Which causes it to refuse any subsequent valid message:
        d = d.process(Ok(valid_msg), &mut client).await;
        assert_matches!(server.recv().now_or_never(), None);
        assert_matches!(d.state(), State::Error(..));
    }

    async fn prop_handshake_connection_id_rejected_body(
        server_nonce: [u8; 16],
        proposed_id: [u8; 16],
        post_error_msg: ServerToClient,
    ) {
        let (dispatch_publish, _dispatch_stream, _dispatch_responder) =
            new_dispatcher_interconnect();
        let mut d = MessageDelegate::new(
            CancellationToken::default(),
            Arc::new(InstanceState::default()),
            dispatch_publish,
            AppInfo::new("bananas", "1.0.0"),
            mock_endpoint_hostname(),
            MockVerifier::default(),
            DEFAULT_MAX_DEFERRED_PAYLOAD_BYTES,
        );

        // The initial state is "pre-handshake":
        assert_matches!(d.state(), State::PreHandshake(..));

        let (mut client, mut server) = new_io_pair();

        // Trigger the delegate to send the initial handshake message.
        d = d.send_hello(&mut client).await;

        // Which drives the state to "handshaking":
        assert_matches!(d.state(), State::Handshaking(..));

        // And sends the ClientHello.
        assert_matches!(
            server.recv().await,
            Some(ClientToServer::ClientHello { .. })
        );

        // Deliver the ACK containing a bogus ID:
        d = d
            .process(
                Ok(ServerToClient::ClientHelloAck {
                    connection_id: UntrustedConnectionId::new(
                        Bytes::copy_from_slice(&server_nonce),
                        Bytes::copy_from_slice(&proposed_id),
                    ),
                }),
                &mut client,
            )
            .await;

        // The client must now be in the error state:
        assert_matches!(d.state(), State::Error(..));

        // And should have notified the server of a protocol violation:
        assert_matches!(
            server.recv().await,
            Some(ClientToServer::ProtocolError {
                reason,
                is_handshake_complete
            }) => {
                assert!(!is_handshake_complete); // Incomplete
                assert_eq!(reason, ProtocolError::Handshake(HandshakeViolation::ConnectionIdRejected));
            }
        );

        // The client is now in the error state, and MUST ignore any further
        // messages from the server, no matter their content:
        d = d.process(Ok(post_error_msg), &mut client).await;
        assert_matches!(server.recv().now_or_never(), None);

        // Remaining in the error state:
        assert_matches!(d.state(), State::Error(..));

        // Avoids errors in the FFI layer until the server closes the
        // connection.
        assert!(!server.is_connection_closed());
    }

    async fn prop_message_types_allowed_during_handshake_body(
        pre_handshake: Option<ServerToClient>,
        during_handshake: Option<ServerToClient>,
        post_handshake: Option<ServerToClient>,
    ) {
        let (dispatch_publish, _dispatch_stream, _dispatch_responder) =
            new_dispatcher_interconnect();
        let mut d = MessageDelegate::new(
            CancellationToken::default(),
            Arc::new(InstanceState::default()),
            dispatch_publish,
            AppInfo::new("bananas", "1.0.0"),
            mock_endpoint_hostname(),
            MockVerifier::default(),
            DEFAULT_MAX_DEFERRED_PAYLOAD_BYTES,
        );

        let (mut client, mut server) = new_io_pair();

        // If the test has selected a pre-handshake message, send it (and
        // optionally drain any response it generates):
        if let Some(msg) = pre_handshake {
            let has_reply = has_reply(&msg);
            d = d.process(Ok(msg), &mut client).await;
            if has_reply {
                server.recv().await.expect("must reply");
            }
        }

        // Trigger the delegate to send the initial handshake message.
        d = d.send_hello(&mut client).await;

        // Verify the data provided in the handshake, and extract the nonce:
        let client_nonce = assert_matches!(
            server.recv().await,
            Some(ClientToServer::ClientHello {
                client_nonce,
                ..
            }) => client_nonce
        );

        // If the test has selected a during handshake message, send it (and
        // optionally drain any response it generates):
        if let Some(msg) = during_handshake {
            let has_reply = has_reply(&msg);
            d = d.process(Ok(msg), &mut client).await;
            if has_reply {
                server.recv().await.expect("must reply");
            }
        }

        // Derive the final connection ID:
        let server_nonce = IdNonce::default();
        let connection_id = ConnectionId::new(&client_nonce, server_nonce.as_bytes());

        // Deliver the ACK to the delegate:
        d = d
            .process(
                Ok(ServerToClient::ClientHelloAck {
                    connection_id: UntrustedConnectionId::new(
                        Bytes::copy_from_slice(server_nonce.as_bytes()),
                        Bytes::copy_from_slice(connection_id.as_bytes()),
                    ),
                }),
                &mut client,
            )
            .await;

        // If the test has selected a post-handshake message, send it (and
        // optionally drain any response it generates):
        if let Some(msg) = post_handshake {
            let has_reply = has_reply(&msg);
            d = d.process(Ok(msg), &mut client).await;
            if has_reply {
                server.recv().await.expect("must reply");
            }
        }

        // The client stays in the active connection state:
        assert_matches!(d.state(), State::Active(..));

        // And will respond to further requests:
        d.process(Ok(ServerToClient::Ping), &mut client).await;
        assert_matches!(server.recv().await, Some(ClientToServer::Pong));
    }
}
