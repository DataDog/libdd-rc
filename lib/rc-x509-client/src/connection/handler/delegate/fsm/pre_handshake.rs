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

//! Initial FSM state.

use std::fmt::Debug;
use std::sync::Arc;

use rc_x509_trust::EndpointHostname;
use tokio_util::sync::CancellationToken;

use crate::{
    app_info::AppInfo,
    codec::{ClientToServer, DispatchViolation, HandshakeViolation, ProtocolError, ServerToClient},
    connection::{
        AttestationVerifier,
        handler::{
            SendToServer,
            delegate::{retry_send, state::State},
            hello::build_hello,
        },
    },
    dispatch::DispatchPublisher,
    instance_state::InstanceState,
};

use super::{Fsm, Handshaking, ServerMessageDelegate};

/// The opening handshake has not been started (no nonce has been generated and
/// no [`ClientToServer::ClientHello`] sent).
///
/// Call [`ServerMessageDelegate::send_hello()`] to begin the handshake.
#[derive(Debug)]
pub(crate) struct PreHandshake {
    app_info: AppInfo,
}

impl<V> Fsm<PreHandshake, V> {
    pub(crate) fn new(
        instance_state: Arc<InstanceState>,
        stop: CancellationToken,
        dispatch: DispatchPublisher,
        app_info: AppInfo,
        verifier: V,
        endpoint_hostname: EndpointHostname,
        max_deferred_payload_bytes: usize,
    ) -> Self {
        Self {
            instance_state,
            stop,
            dispatch,
            verifier,
            endpoint_hostname,
            max_deferred_payload_bytes,
            state: PreHandshake { app_info },
        }
    }
}

impl PreHandshake {
    pub(crate) const IS_HANDSHAKE_COMPLETE: bool = false;
}

impl<IO, V> ServerMessageDelegate<IO, V> for Fsm<PreHandshake, V>
where
    IO: SendToServer,
    V: AttestationVerifier,
{
    const IS_HANDSHAKE_COMPLETE: bool = PreHandshake::IS_HANDSHAKE_COMPLETE;

    /// Send a `ClientHello`, (re)starting the handshake and transitioning to
    /// [`Handshaking`] with a freshly generated nonce.
    async fn send_hello(self, reply: &mut IO) -> State<V> {
        let (nonce, hello) = build_hello(
            &self.state.app_info,
            &self.instance_state,
            self.verifier.cert_cache_filter(),
            self.verifier.crl_state(),
        );
        retry_send(reply, hello, &self.stop).await;

        State::Handshaking(self.into_state(Handshaking(nonce)))
    }

    async fn process(self, msg: ServerToClient, reply: &mut IO) -> State<V> {
        match msg {
            ServerToClient::Ping => {
                retry_send(reply, ClientToServer::Pong, &self.stop).await;
                State::PreHandshake(self)
            }

            ServerToClient::CertificatePush(certs) => {
                self.handle_cert_push_ignore_deferred(reply, certs).await
            }

            ServerToClient::SetReconnectionData(v) => {
                self.instance_state.set_reconnection_data(v);
                State::PreHandshake(self)
            }

            ServerToClient::CrlPush(crls) => self.handle_crl_push(reply, crls).await,

            // The client has not yet sent the HELLO, so an ACK is a protocol
            // violation.
            ServerToClient::ClientHelloAck { .. } => {
                self.protocol_error(
                    PreHandshake::IS_HANDSHAKE_COMPLETE,
                    reply,
                    ProtocolError::Handshake(HandshakeViolation::AckBeforeHello),
                )
                .await
            }

            // The connection ID must have been established before a dispatch
            // request can arrive.
            ServerToClient::Dispatch { correlation_id, .. } => {
                self.protocol_error(
                    PreHandshake::IS_HANDSHAKE_COMPLETE,
                    reply,
                    ProtocolError::Dispatch(correlation_id, DispatchViolation::BeforeHandshake),
                )
                .await
            }
        }
    }
}
