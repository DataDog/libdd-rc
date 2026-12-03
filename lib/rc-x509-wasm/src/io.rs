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

//! The wasm-side of the host↔client connection.

use futures::Stream;
use rc_x509_client::codec::{ClientToServer, DecodingError, ServerToClient};
use rc_x509_client::host_runtime::{Connection, ConnectionErr};
use tokio::sync::mpsc;
use tokio_stream::wrappers::UnboundedReceiverStream;

/// A [`Connection`] implementation brokered through the JavaScript host: the
/// wasm equivalent of the FFI layer's `IOHandle`.
///
/// The host-facing side is a pair of unbounded channels:
///
/// * [`Self::tx`]: outgoing `ClientToServer` messages, drained by a spawned
///   task that delivers each frame to the JS `onSend` callback (the
///   `SendCb` equivalent).
/// * [`Self::rx`]: incoming `ServerToClient` frames, fed by
///   [`RcX509Client::on_frame`] (the `rc_conn_recv` equivalent).
///
/// Unbounded channels are used because the wasm host cannot exert
/// back-pressure: there is no blocking send, and both ends of every channel
/// are driven by the same (single-threaded) event loop.
///
/// [`RcX509Client::on_frame`]: crate::RcX509Client::on_frame
#[derive(Debug)]
pub struct WasmIo {
    tx: mpsc::UnboundedSender<ClientToServer>,
    rx: Option<mpsc::UnboundedReceiver<Result<ServerToClient, DecodingError>>>,
}

impl WasmIo {
    pub(crate) fn new(
        tx: mpsc::UnboundedSender<ClientToServer>,
        rx: mpsc::UnboundedReceiver<Result<ServerToClient, DecodingError>>,
    ) -> Self {
        Self { tx, rx: Some(rx) }
    }
}

impl Connection for WasmIo {
    type Incoming = UnboundedReceiverStream<Result<ServerToClient, DecodingError>>;

    async fn send(&mut self, payload: ClientToServer) -> Result<(), ConnectionErr> {
        // The unbounded channel is only closed if the host-side loop stopped
        // (e.g. a send error closed the connection).
        self.tx.send(payload).map_err(|_| ConnectionErr::Closed)
    }

    fn take_recv_stream(&mut self) -> Option<Self::Incoming> {
        self.rx.take().map(UnboundedReceiverStream::new)
    }
}

// `Incoming` must satisfy the trait's `Stream` bound; this assertion keeps
// the wrapper type honest if the underlying stream type ever changes.
const _: () = {
    fn assert_stream<T: Stream>() {}
    fn call() {
        assert_stream::<UnboundedReceiverStream<Result<ServerToClient, DecodingError>>>();
    }
};
