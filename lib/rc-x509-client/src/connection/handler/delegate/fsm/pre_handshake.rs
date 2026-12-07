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

use rc_crypto::connection_id::ConnectionId;
use rc_x509_trust::EndpointHostname;
use tokio::sync::watch;
use tokio_util::sync::CancellationToken;

use libdd_capabilities::SleepCapability;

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

impl<V, C> Fsm<PreHandshake, V, C> {
    pub(crate) fn new(
        instance_state: Arc<InstanceState>,
        stop: CancellationToken,
        dispatch: DispatchPublisher,
        sleep: C,
        app_info: AppInfo,
        verifier: V,
        endpoint_hostname: EndpointHostname,
        max_deferred_payload_bytes: usize,
        connection_id_tx: Option<watch::Sender<Option<ConnectionId>>>,
    ) -> Self {
        Self {
            instance_state,
            stop,
            dispatch,
            sleep,
            verifier,
            endpoint_hostname,
            connection_id_tx,
            max_deferred_payload_bytes,
            state: PreHandshake { app_info },
        }
    }
}

impl PreHandshake {
    pub(crate) const IS_HANDSHAKE_COMPLETE: bool = false;
}

impl<IO, V, C> ServerMessageDelegate<IO, V, C> for Fsm<PreHandshake, V, C>
where
    IO: SendToServer,
    V: AttestationVerifier,
    C: SleepCapability,
{
    const IS_HANDSHAKE_COMPLETE: bool = PreHandshake::IS_HANDSHAKE_COMPLETE;

    /// Send a `ClientHello`, (re)starting the handshake and transitioning to
    /// [`Handshaking`] with a freshly generated nonce.
    async fn send_hello(self, reply: &mut IO) -> State<V, C> {
        let (nonce, hello) = build_hello(
            &self.state.app_info,
            &self.instance_state,
            self.verifier.cert_cache_filter(),
        );
        retry_send(&self.sleep, reply, hello, &self.stop).await;

        State::Handshaking(self.into_state(Handshaking(nonce)))
    }

    async fn process(self, msg: ServerToClient, reply: &mut IO) -> State<V, C> {
        match msg {
            ServerToClient::Ping => {
                retry_send(&self.sleep, reply, ClientToServer::Pong, &self.stop).await;
                State::PreHandshake(self)
            }

            ServerToClient::CertificatePush(certs) => {
                self.handle_cert_push_ignore_deferred(reply, certs).await
            }

            ServerToClient::SetReconnectionData(v) => {
                self.instance_state.set_reconnection_data(v);
                State::PreHandshake(self)
            }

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
