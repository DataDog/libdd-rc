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

use std::fmt::Debug;

use libdd_capabilities::SleepCapability;
use rc_x509_trust::EndpointHostname;

use crate::{
    codec::{ProtocolError, ServerToClient},
    connection::handler::{
        AttestationVerifier, SendToServer,
        delegate::fsm::{Active, Error, Fsm, Handshaking, PreHandshake, ServerMessageDelegate},
    },
};

/// The current typestate of the [`Fsm`] for the connection.
#[derive(Debug)]
pub(crate) enum State<V, C> {
    /// No nonce has been generated and no `ClientHello` has been sent.
    PreHandshake(Fsm<PreHandshake, V, C>),

    /// The `ClientHello` has been sent and the client is waiting for the
    /// server to return the `ClientHelloAck`.
    Handshaking(Fsm<Handshaking, V, C>),

    /// The handshake completed successfully - the connection is accepting
    /// dispatch requests.
    Active(Fsm<Active, V, C>),

    /// The connection has experienced a protocol error and all future messages
    /// are ignored.
    ///
    /// When a protocol error occurs, the client sends a
    /// [`ClientToServer::ClientProtocolError`] to the backend reporting the
    /// specifics of the failure for debugging purposes prior to switching to
    /// this phase.
    ///
    /// ## Indirect Connection Close
    ///
    /// A client in this phase is waiting for the connection to close.
    ///
    /// This client cannot directly close the connection held by the FFI
    /// handler, but the server MUST close the connection after receiving a
    /// protocol error, causing the FFI host to close the connection in this
    /// client.
    ///
    /// [`ClientToServer::ClientProtocolError`]:
    ///     rc_x509_proto::protocol::v1::ClientToServer
    Error(Fsm<Error, V, C>),
}

impl<V, C> From<Fsm<PreHandshake, V, C>> for State<V, C> {
    fn from(v: Fsm<PreHandshake, V, C>) -> Self {
        Self::PreHandshake(v)
    }
}

impl<V, C> From<Fsm<Handshaking, V, C>> for State<V, C> {
    fn from(v: Fsm<Handshaking, V, C>) -> Self {
        Self::Handshaking(v)
    }
}

impl<V, C> From<Fsm<Active, V, C>> for State<V, C> {
    fn from(v: Fsm<Active, V, C>) -> Self {
        Self::Active(v)
    }
}

impl<V, C> From<Fsm<Error, V, C>> for State<V, C> {
    fn from(v: Fsm<Error, V, C>) -> Self {
        Self::Error(v)
    }
}

impl<V, C> State<V, C>
where
    V: Debug + Send + Sync,
    C: SleepCapability,
{
    /// Send a `ClientHello` handshake message, dispatching to whichever phase
    /// `self` currently is.
    ///
    /// # Panics
    ///
    /// Panics if this is not the first call to `self`.
    pub(crate) async fn send_hello<IO>(self, reply: &mut IO) -> State<V, C>
    where
        IO: SendToServer,
        V: AttestationVerifier,
    {
        match self {
            State::PreHandshake(s) => s.send_hello(reply).await,
            State::Handshaking(s) => s.send_hello(reply).await,
            State::Active(s) => s.send_hello(reply).await,
            State::Error(s) => s.send_hello(reply).await,
        }
    }

    /// Process the decoded `msg`, dispatching to whichever phase `self`
    /// currently is.
    pub(crate) async fn process<IO>(self, msg: ServerToClient, reply: &mut IO) -> State<V, C>
    where
        IO: SendToServer,
        V: AttestationVerifier,
    {
        match self {
            State::PreHandshake(s) => s.process(msg, reply).await,
            State::Handshaking(s) => s.process(msg, reply).await,
            State::Active(s) => s.process(msg, reply).await,
            State::Error(s) => s.process(msg, reply).await,
        }
    }

    /// Log and report a protocol error `reason` to the backend, and
    /// transition to the terminal [`Error`] phase, dispatching to whichever
    /// phase `self` currently is.
    pub(crate) async fn protocol_error<IO>(
        self,
        reply: &mut IO,
        reason: ProtocolError,
    ) -> State<V, C>
    where
        IO: SendToServer,
    {
        match self {
            State::PreHandshake(s) => {
                s.protocol_error(PreHandshake::IS_HANDSHAKE_COMPLETE, reply, reason)
                    .await
            }
            State::Handshaking(s) => {
                s.protocol_error(Handshaking::IS_HANDSHAKE_COMPLETE, reply, reason)
                    .await
            }
            State::Active(s) => {
                s.protocol_error(Active::IS_HANDSHAKE_COMPLETE, reply, reason)
                    .await
            }
            State::Error(s) => {
                s.protocol_error(Error::IS_HANDSHAKE_COMPLETE, reply, reason)
                    .await
            }
        }
    }

    /// Return the connected [`EndpointHostname`] this FSM is using to verify
    /// against.
    pub(crate) fn endpoint_hostname(&self) -> &EndpointHostname {
        match self {
            State::PreHandshake(s) => s.endpoint_hostname(),
            State::Handshaking(s) => s.endpoint_hostname(),
            State::Active(s) => s.endpoint_hostname(),
            State::Error(s) => s.endpoint_hostname(),
        }
    }
}
