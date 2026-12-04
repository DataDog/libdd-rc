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

//! The wasm-bindgen host adapter for the RC X509 client.
//!
//! See the crate docs (`lib.rs`) for the host contract; this module is the
//! equivalent of the FFI layer in `rc-x509-ffi` (`ctx.rs` + `connection.rs`),
//! with all blocking threads replaced by event-loop tasks and all C
//! callbacks replaced by JS functions.

use std::cell::RefCell;
use std::rc::Rc;

use js_sys::Uint8Array;
use rc_x509_proto::protocol::v1::DispatchResponsePayload;
use tracing::{debug, error};
use wasm_bindgen::{JsError, JsValue, prelude::wasm_bindgen};

use libdd_capabilities::executor::{ExecutorCapability, TaskHandle};
use rc_x509_client::codec::{DecodingError, ServerToClient};
use rc_x509_client::connection::{ConnectionEvent, ConnectionUpdate};
use rc_x509_client::dispatch::{DispatchError, DispatchResult, new_dispatcher_interconnect};
use rc_x509_client::entrypoint::{LibraryEntrypoint, Main};
use rc_x509_client::host_runtime::Connection;
use rc_x509_client::{AppInfo, EndpointHostname, ShutdownCtl, ShutdownSignal};
use tokio::sync::mpsc;
use tokio_stream::{StreamExt, wrappers::UnboundedReceiverStream};
use tokio_util::bytes::Bytes;
use tokio_util::sync::CancellationToken;

use crate::capabilities::{WasmCapabilities, WasmTaskHandle};
use crate::io::WasmIo;

/// Host-side state of one active websocket session.
struct Session {
    /// Feeds decoded `ServerToClient` frames to the client library (fed by
    /// [`RcX509Client::on_frame`]).
    ffi2lib_tx: mpsc::UnboundedSender<Result<ServerToClient, DecodingError>>,

    /// Cancellation signal for the outgoing-frame delivery task (the FFI
    /// layer's `io_task`).
    io_task_stop: CancellationToken,

    /// Cancellation signal for the dispatch delivery task (the FFI layer's
    /// `dispatch_task`).
    dispatch_task_stop: CancellationToken,

    /// Handles of the delivery tasks; abort-on-drop.
    io_task: WasmTaskHandle,
    dispatch_task: WasmTaskHandle,
}

struct Inner {
    capabilities: WasmCapabilities,

    /// The JS callback invoked with each outgoing protobuf
    /// `ClientToServer` frame (the `SendCb` equivalent).
    on_send: js_sys::Function,

    /// The JS callback invoked for each verified `DispatchRequestPayload`
    /// (the `DispatchCb` equivalent). It returns a promise of the
    /// `DispatchResponsePayload` response bytes.
    on_dispatch: js_sys::Function,

    /// Connection-lifecycle event sink into the client library entrypoint.
    events_tx: mpsc::UnboundedSender<ConnectionUpdate<WasmIo>>,

    /// The client library entrypoint task (aborted when dropped).
    entrypoint: Option<WasmTaskHandle>,

    shutdown: Option<ShutdownCtl>,

    /// The active session, if the host has opened a connection.
    session: Option<Session>,
}

/// A client connection to the Remote Config X509 delivery backend, driven by
/// a JavaScript host.
///
/// See the crate documentation for the full host contract.
#[wasm_bindgen]
pub struct RcX509Client {
    inner: Rc<RefCell<Inner>>,
}

#[wasm_bindgen]
impl RcX509Client {
    /// Create a new client instance, starting its entrypoint on the JS event
    /// loop.
    ///
    /// * `app_name` / `version`: reported to the backend in the client hello
    ///   (must be semver).
    /// * `on_send(frame: Uint8Array)`: called for every outgoing frame; the
    ///   host writes it to the websocket. Must not block. Returning / throwing
    ///   from it is treated as the connection closing.
    /// * `on_dispatch(correlationId: number, request: Uint8Array) => Promise<Uint8Array>`:
    ///   called for every signature-verified `DispatchRequestPayload`; the
    ///   resolved value is the `DispatchResponsePayload` response bytes. A
    ///   rejection reports a handler error.
    ///
    /// The websocket itself is owned by the host; dialing it, reconnect
    /// backoff and graceful teardown ordering are host responsibilities
    /// (mirroring the Go host's `client.go` / `session.go`).
    #[wasm_bindgen(constructor)]
    pub fn new(
        app_name: &str,
        version: &str,
        on_send: js_sys::Function,
        on_dispatch: js_sys::Function,
    ) -> Result<RcX509Client, JsError> {
        let (events_tx, events_rx) = mpsc::unbounded_channel();
        let (shutdown_signal, shutdown) = ShutdownSignal::new();

        let capabilities = WasmCapabilities::default();
        let main = Main::new(AppInfo::new(app_name, version), WasmCapabilities::default());

        // Run the client library entrypoint on the event loop (the FFI
        // layer's dedicated runtime thread, replaced by spawn_local).
        let entrypoint = capabilities
            .spawn(main.entrypoint(shutdown_signal, UnboundedReceiverStream::new(events_rx)));

        let inner = Rc::new(RefCell::new(Inner {
            capabilities,
            on_send,
            on_dispatch,
            events_tx: events_tx.clone(),
            entrypoint: Some(entrypoint),
            shutdown: Some(shutdown),
            session: None,
        }));

        // Publish the connection as initialised (the FFI layer's
        // `rc_conn_new`).
        let _ = events_tx.send(ConnectionUpdate::new(ConnectionEvent::Init));

        Ok(RcX509Client { inner })
    }

    /// Report that the host's websocket connection has been established.
    ///
    /// `endpoint_hostname` must be the delivery-control domain the host
    /// dialed (e.g. `config.datadoghq.com`): it is used to verify that
    /// certificate chains presented by the backend are valid for the
    /// connection.
    pub fn on_open(&self, endpoint_hostname: &str) -> Result<(), JsError> {
        let mut inner = self.inner.borrow_mut();
        if inner.session.is_some() {
            return Err(JsError::new("connection already open"));
        }

        let endpoint_hostname = EndpointHostname::try_from(String::from(endpoint_hostname))
            .map_err(|e| JsError::new(&format!("invalid endpoint hostname: {e}")))?;

        // Frame channels between the client library and the host.
        //
        // Both are unbounded: the event loop is single-threaded, so a
        // bounded channel could not apply back-pressure anyway.
        let (ffi2lib_tx, ffi2lib_rx) = mpsc::unbounded_channel();
        let (lib2ffi_tx, lib2ffi_rx) = mpsc::unbounded_channel();

        // The I/O handle handed to the client library.
        let io = WasmIo::new(lib2ffi_tx, ffi2lib_rx);

        // The dispatch interconnect: the publisher goes to the client
        // library, the stream is drained by the dispatch delivery task, and
        // responses flow back through the responder.
        let (publisher, dispatch_stream, responder) = new_dispatcher_interconnect();

        // The outgoing-frame delivery task (the FFI layer's blocking
        // `io_task`, as an event-loop task).
        let io_task_stop = CancellationToken::new();
        let io_task = spawn_io_task(
            &inner.capabilities,
            inner.on_send.clone(),
            io_task_stop.clone(),
            lib2ffi_rx,
        );

        // The dispatch delivery task (the FFI layer's blocking
        // `dispatch_task`, as an event-loop task).
        let dispatch_task_stop = CancellationToken::new();
        let dispatch_task = spawn_dispatch_task(
            &inner.capabilities,
            inner.on_dispatch.clone(),
            dispatch_task_stop.clone(),
            dispatch_stream,
            responder,
        );

        inner.session = Some(Session {
            ffi2lib_tx,
            io_task_stop,
            dispatch_task_stop,
            io_task,
            dispatch_task,
        });

        // Publish the connection (the FFI layer's `rc_conn_connected`).
        let _ = inner
            .events_tx
            .send(ConnectionUpdate::new(ConnectionEvent::Connected(
                io,
                publisher,
                endpoint_hostname,
            )));

        Ok(())
    }

    /// Deliver one inbound websocket frame (a serialized `ServerToClient`
    /// message) to the client library.
    ///
    /// Equivalent of the FFI `rc_conn_recv()`.
    pub fn on_frame(&self, frame: &[u8]) -> Result<(), JsError> {
        let inner = self.inner.borrow();
        let Some(session) = &inner.session else {
            return Err(JsError::new("frame received while not connected"));
        };

        // Decode the frame; decoding errors are forwarded to the client
        // library exactly as the FFI layer does, letting the protocol state
        // machine decide whether they are fatal.
        let payload = ServerToClient::try_from(frame);
        if session.ffi2lib_tx.send(payload).is_err() {
            // The client library dropped its incoming stream (connection
            // being torn down).
            error!("client library is not listening for frames");
        }
        Ok(())
    }

    /// Report that the host's websocket connection has closed.
    ///
    /// The current session is terminal: after this call, a subsequent
    /// [`Self::on_open`] starts a fresh session. Equivalent of the FFI
    /// `rc_conn_disconnected()` (which additionally blocks until delivery
    /// tasks stop — impossible without threads, the tasks here stop at
    /// subsequent event-loop turns).
    pub fn on_closed(&self) {
        let mut inner = self.inner.borrow_mut();
        // Replacing the session drops the task handles, aborting the
        // delivery tasks, and cancels their stop tokens.
        if let Some(session) = inner.session.take() {
            session.io_task_stop.cancel();
            session.dispatch_task_stop.cancel();
            drop(session);
        }

        let _ = inner
            .events_tx
            .send(ConnectionUpdate::new(ConnectionEvent::Disconnected));
    }

    /// Shut the client down, aborting the entrypoint and any active session.
    ///
    /// This client must not be used afterwards. Equivalent of the FFI
    /// `rc_free()`.
    pub fn shutdown(&self) {
        let mut inner = self.inner.borrow_mut();
        if let Some(session) = inner.session.take() {
            session.io_task_stop.cancel();
            session.dispatch_task_stop.cancel();
            drop(session);
        }
        if let Some(shutdown) = inner.shutdown.take() {
            shutdown.shutdown_now();
        }
        // Dropping the entrypoint handle aborts the entrypoint task.
        inner.entrypoint = None;
    }
}

/// The outgoing-frame delivery loop: forwards client-library frames to the
/// JS `onSend` callback.
///
/// The FFI layer runs this as a blocking task on a dedicated thread; on wasm
/// it is an event-loop task, which is only correct because the JS callback
/// is non-blocking by contract.
fn spawn_io_task(
    capabilities: &WasmCapabilities,
    on_send: js_sys::Function,
    stop: CancellationToken,
    mut lib2ffi_rx: mpsc::UnboundedReceiver<rc_x509_client::codec::ClientToServer>,
) -> WasmTaskHandle {
    capabilities.spawn(async move {
        debug!("starting connection I/O task");

        loop {
            let payload = tokio::select! {
                biased;

                _ = stop.cancelled() => {
                    debug!("connection I/O task stopping due to force stop signal");
                    break;
                }

                payload = lib2ffi_rx.recv() => {
                    match payload {
                        Some(v) => v,
                        None => break,
                    }
                }
            };

            let bytes: Bytes = payload.into();
            let arg: JsValue = Uint8Array::from(bytes.as_ref()).into();

            // A JS send callback that throws is treated as the connection
            // closing (the FFI `SendRet::Closed` semantics): break, closing
            // the outgoing channel so the client library observes the
            // closure on its next send.
            if on_send.call1(&JsValue::UNDEFINED, &arg).is_err() {
                debug!("connection indicated as disconnected by send handler");
                break;
            }
        }

        debug!("stopping connection I/O task");
    })
}

/// The dispatch delivery loop: forwards signature-verified
/// `DispatchRequestPayload`s to the JS `onDispatch` callback and returns
/// the response to the client library.
fn spawn_dispatch_task(
    capabilities: &WasmCapabilities,
    on_dispatch: js_sys::Function,
    stop: CancellationToken,
    mut stream: rc_x509_client::dispatch::DispatchStream,
    responder: rc_x509_client::dispatch::DispatchResponder,
) -> WasmTaskHandle {
    capabilities.spawn(async move {
        debug!("starting dispatch task");

        loop {
            let dispatch = tokio::select! {
                biased;

                _ = stop.cancelled() => {
                    debug!("dispatch task stopping due to force stop signal");
                    break;
                }

                dispatch = stream.next() => {
                    match dispatch {
                        Some(v) => v,
                        None => break,
                    }
                }
            };

            let correlation_id = dispatch.correlation_id;

            // Hand the request to the JS handler. Note: correlation IDs are
            // passed as JS numbers (f64), exact to 2^53.
            let result = match call_dispatch(
                &on_dispatch,
                correlation_id.get(),
                dispatch.payload.as_bytes(),
            )
            .await
            {
                Ok(response) => rc_x509_proto::decode::<DispatchResponsePayload>(response.as_ref())
                    .map_err(DispatchError::ReplyDeserialisation),
                Err(()) => Err(DispatchError::UnknownHostDispatchError),
            };

            if responder
                .send_response(DispatchResult {
                    correlation_id,
                    result,
                })
                .await
                .is_err()
            {
                // The client library went away.
                break;
            }
        }

        debug!("stopping dispatch task");
    })
}

/// Invoke the JS dispatch handler and await its response.
///
/// The handler returns a promise of `DispatchResponsePayload` bytes; a
/// rejection (a JS exception in the handler) maps to a host dispatch error.
async fn call_dispatch(
    on_dispatch: &js_sys::Function,
    correlation_id: u64,
    payload: &Bytes,
) -> Result<Bytes, ()> {
    let arg: JsValue = Uint8Array::from(payload.as_ref()).into();
    let promise = on_dispatch
        .call2(
            &JsValue::UNDEFINED,
            &JsValue::from_f64(correlation_id as f64),
            &arg,
        )
        .map(js_sys::Promise::from)
        .map_err(|_| ())?;

    let out = wasm_bindgen_futures::JsFuture::from(promise)
        .await
        .map_err(|_| ())?;

    // Safety: the host contract requires a `Uint8Array`; any other value
    // fails to decode and surfaces as a deserialisation error.
    let bytes = Uint8Array::from(out).to_vec();
    Ok(Bytes::from(bytes))
}
