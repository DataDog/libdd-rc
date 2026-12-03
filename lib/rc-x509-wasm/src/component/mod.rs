// Copyright 2026-Present Datadog, Inc. https://www.datadoghq.com/
// SPDX-License-Identifier: Apache-2.0

//! The `datadog:x509/client` Component-Model surface: the WIT export
//! implementation, the per-instance registry and the session wiring.
//!
//! This module is the component-model equivalent of the wasm-bindgen adapter
//! in [`crate::client`] — same client-library wiring (entrypoint, WasmIo,
//! dispatch interconnect, unbounded channels), with the JS callbacks
//! replaced by the inverted events()/complete() protocol and the event-loop
//! tasks replaced by the pump executor.

use std::cell::RefCell;
use std::collections::HashMap;

mod capabilities;
mod executor;
mod shared;

use rc_x509_proto::protocol::v1::DispatchResponsePayload;
use tracing::debug;

use libdd_capabilities::ExecutorCapability;
use rc_crypto::connection_id::ConnectionId;
use rc_x509_client::codec::{ClientToServer, DecodingError, ServerToClient};
use rc_x509_client::connection::{ConnectionEvent, ConnectionUpdate};
use rc_x509_client::dispatch::{
    Dispatch, DispatchError, DispatchResponder, DispatchResult, DispatchStream,
    new_dispatcher_interconnect,
};
use rc_x509_client::entrypoint::{LibraryEntrypoint, Main};
use rc_x509_client::{AppInfo, EndpointHostname, ShutdownCtl, ShutdownSignal};
use tokio::sync::{mpsc, watch};
use tokio_stream::{StreamExt, wrappers::UnboundedReceiverStream};
use tokio_util::bytes::Bytes;
use tokio_util::sync::CancellationToken;

use crate::io::WasmIo;

use self::bindings::exports::datadog::x509::client as wit;
use self::capabilities::ComponentCapabilities;
use self::executor::{ComponentTaskHandle, pump as pump_tasks};
use self::shared::{PendingCompletion, PendingEvent, Shared};

mod bindings {
    use super::ComponentApi;

    wit_bindgen::generate!({
        path: "wit",
        with: {
            "wasi:random/random@0.2.0": generate,
        },
    });
    export!(ComponentApi);
}

// ---------------------------------------------------------------------------
// instance + session state

/// The live state of one client instance (one `create`).
struct Instance {
    shared: Shared,
    capabilities: ComponentCapabilities,
    shutdown_ctl: Option<ShutdownCtl>,
    /// The entrypoint task; aborts (completing it) when dropped.
    entrypoint: ComponentTaskHandle,
    /// The connection-ID watcher (upstream PR #401 pattern) polled in the
    /// pump to emit `connected` events.
    conn_id_rx: watch::Receiver<Option<ConnectionId>>,
    /// The last connection ID emitted as a `connected` event.
    last_emitted_id: Option<String>,
    /// The entrypoint's connection-event feed.
    events_tx: mpsc::UnboundedSender<ConnectionUpdate<WasmIo>>,
    /// The active websocket session, if any.
    session: Option<Session>,
}

/// One websocket session (one `open`..`closed` cycle). The delivery-task
/// handles are abort-on-drop: dropping the session tears the tasks down.
struct Session {
    /// Feed of decoded ServerToClient frames into the client library.
    ffi2lib_tx: mpsc::UnboundedSender<Result<ServerToClient, DecodingError>>,
    io_task_stop: CancellationToken,
    dispatch_task_stop: CancellationToken,
    io_task: ComponentTaskHandle,
    dispatch_task: ComponentTaskHandle,
}

thread_local! {
    static REGISTRY: RefCell<HashMap<u32, Instance>> = RefCell::new(HashMap::new());
    static NEXT_HANDLE: RefCell<u32> = const { RefCell::new(1) };
}

fn protocol_error(detail: impl Into<String>) -> wit::X509Error {
    wit::X509Error::Protocol(detail.into())
}

fn invalid_handle() -> wit::X509Error {
    wit::X509Error::InvalidHandle
}

impl Instance {
    /// Poll tasks to a fixed point, then translate any new connection ID
    /// into a `connected` event.
    fn pump(&mut self) {
        pump_tasks(&self.shared);

        if self.conn_id_rx.has_changed().unwrap_or(false) {
            let current = self.conn_id_rx.borrow_and_update().clone();
            let current_string = current.map(|id| id.to_string());
            if current_string != self.last_emitted_id {
                if let Some(id) = &current_string {
                    self.shared.queue(PendingEvent::Connected(id.clone()));
                }
                self.last_emitted_id = current_string;
            }
        }
    }
}

// ---------------------------------------------------------------------------
// the WIT export

struct ComponentApi;

impl wit::Guest for ComponentApi {
    fn create(options: wit::Options) -> Result<u32, wit::X509Error> {
        // Build the instance state: capabilities, entrypoint, watcher.
        let capabilities = ComponentCapabilities::new();
        let shared = capabilities.shared().clone();

        let (main, conn_id_rx) = Main::new(
            AppInfo::new(options.app_name.as_str(), options.app_version.as_str()),
            capabilities.clone(),
        )
        .with_connection_id_watcher();
        let (shutdown_signal, shutdown_ctl) = ShutdownSignal::new();

        let (events_tx, events_rx) = mpsc::unbounded_channel();
        let entrypoint = capabilities
            .clone()
            .spawn(main.entrypoint(shutdown_signal, UnboundedReceiverStream::new(events_rx)));

        let handle = NEXT_HANDLE.with(|next| {
            let id = *next.borrow();
            *next.borrow_mut() += 1;
            id
        });

        // The FFI layer publishes Init at Ctx construction (see ctx.rs);
        // mirror it, then pump so the entrypoint registers the instance.
        let _ = events_tx.send(ConnectionUpdate::new(ConnectionEvent::Init));
        REGISTRY.with_borrow_mut(|registry| {
            registry.insert(
                handle,
                Instance {
                    shared: shared.clone(),
                    capabilities,
                    shutdown_ctl: Some(shutdown_ctl),
                    entrypoint,
                    conn_id_rx,
                    last_emitted_id: None,
                    events_tx,
                    session: None,
                },
            );
            registry.get_mut(&handle).expect("just inserted").pump();
        });

        Ok(handle)
    }

    fn open(handle: u32, endpoint_hostname: String) -> Result<(), wit::X509Error> {
        REGISTRY.with_borrow_mut(|registry| {
            let instance = registry.get_mut(&handle).ok_or_else(invalid_handle)?;
            if instance.session.is_some() {
                return Err(protocol_error("session already open"));
            }

            let endpoint_hostname = EndpointHostname::try_from(endpoint_hostname)
                .map_err(|e| protocol_error(format!("invalid endpoint hostname: {e}")))?;

            // Frame channels between the client library and the host. Both
            // unbounded: the guest cannot apply back-pressure in the
            // inverted protocol.
            let (ffi2lib_tx, ffi2lib_rx) = mpsc::unbounded_channel();
            let (lib2ffi_tx, lib2ffi_rx) = mpsc::unbounded_channel();

            let io = WasmIo::new(lib2ffi_tx, ffi2lib_rx);

            let (publisher, dispatch_stream, responder) = new_dispatcher_interconnect();

            // The delivery tasks (the FFI layer's blocking io_task /
            // dispatch_task, as pump tasks emitting host events).
            let io_task_stop = CancellationToken::new();
            let io_task = instance.capabilities.spawn(io_loop(
                instance.shared.clone(),
                io_task_stop.clone(),
                lib2ffi_rx,
            ));
            let dispatch_task_stop = CancellationToken::new();
            let dispatch_task = instance.capabilities.spawn(dispatch_loop(
                instance.shared.clone(),
                dispatch_task_stop.clone(),
                dispatch_stream,
                responder,
            ));

            instance.session = Some(Session {
                ffi2lib_tx,
                io_task_stop,
                dispatch_task_stop,
                io_task,
                dispatch_task,
            });

            // Publish the connection (the FFI layer's rc_conn_connected).
            let _ = instance
                .events_tx
                .send(ConnectionUpdate::new(ConnectionEvent::Connected(
                    io,
                    publisher,
                    endpoint_hostname,
                )));

            instance.pump();
            Ok(())
        })
    }

    fn frame(handle: u32, bytes: Vec<u8>) -> Result<(), wit::X509Error> {
        REGISTRY.with_borrow_mut(|registry| {
            let instance = registry.get_mut(&handle).ok_or_else(invalid_handle)?;
            let Some(session) = &instance.session else {
                return Err(protocol_error("frame received while not connected"));
            };

            // Decoding errors are forwarded to the client library exactly
            // as the FFI layer does; the protocol FSM decides if fatal.
            let payload = ServerToClient::try_from(&bytes[..]);
            if session.ffi2lib_tx.send(payload).is_err() {
                tracing::warn!("client library is not listening for frames");
            }

            instance.pump();
            Ok(())
        })
    }

    fn closed(handle: u32) -> Result<(), wit::X509Error> {
        REGISTRY.with_borrow_mut(|registry| {
            let instance = registry.get_mut(&handle).ok_or_else(invalid_handle)?;
            // The session is terminal: dropping it aborts the delivery
            // tasks (abort-on-drop) and cancels their stop tokens.
            if let Some(session) = instance.session.take() {
                session.io_task_stop.cancel();
                session.dispatch_task_stop.cancel();
            }

            let _ = instance
                .events_tx
                .send(ConnectionUpdate::new(ConnectionEvent::Disconnected));
            instance.pump();
            Ok(())
        })
    }

    fn events(handle: u32) -> Result<Vec<wit::HostEvent>, wit::X509Error> {
        REGISTRY.with_borrow_mut(|registry| {
            let instance = registry.get_mut(&handle).ok_or_else(invalid_handle)?;
            // Pump first: tasks may have queued work since the last call.
            instance.pump();
            let pending = instance.shared.drain_events();
            Ok(pending
                .into_iter()
                .map(|event| match event {
                    PendingEvent::Send(frame) => wit::HostEvent::Send(frame),
                    PendingEvent::Sleep { id, milliseconds } => {
                        wit::HostEvent::Sleep(wit::SleepEvent { id, milliseconds })
                    }
                    PendingEvent::Cancel(id) => wit::HostEvent::Cancel(id),
                    PendingEvent::Dispatch {
                        id,
                        correlation_id,
                        payload,
                    } => wit::HostEvent::Dispatch(wit::DispatchEvent {
                        id,
                        correlation_id,
                        payload,
                    }),
                    PendingEvent::Connected(id) => wit::HostEvent::Connected(id),
                })
                .collect())
        })
    }

    fn complete(
        handle: u32,
        operation: u32,
        completion: wit::Completion,
    ) -> Result<(), wit::X509Error> {
        REGISTRY.with_borrow_mut(|registry| {
            let instance = registry.get_mut(&handle).ok_or_else(invalid_handle)?;
            let resolved = match completion {
                wit::Completion::Timer => instance.shared.complete_sleep(operation),
                wit::Completion::DispatchResponse(response) => {
                    instance.shared.complete_dispatch(operation, Ok(response))
                }
                wit::Completion::DispatchError(detail) => {
                    instance.shared.complete_dispatch(operation, Err(detail))
                }
            };
            if !resolved {
                // Unknown ids are ignored by design (the guest may have
                // cancelled or dropped the task meanwhile); see the WIT.
                debug!(operation, "completion for unknown operation id ignored");
            }
            instance.pump();
            Ok(())
        })
    }

    fn connection_id(handle: u32) -> Result<Option<String>, wit::X509Error> {
        REGISTRY.with_borrow_mut(|registry| {
            let instance = registry.get_mut(&handle).ok_or_else(invalid_handle)?;
            Ok(instance
                .conn_id_rx
                .borrow_and_update()
                .as_ref()
                .map(ToString::to_string))
        })
    }

    fn shutdown(handle: u32) -> Result<(), wit::X509Error> {
        REGISTRY.with_borrow_mut(|registry| {
            let Some(mut instance) = registry.remove(&handle) else {
                return Err(invalid_handle());
            };
            // Mirror the FFI Ctx::shutdown: signal, release the event feed,
            // then drop everything (the entrypoint handle aborts on drop).
            if let Some(ctl) = instance.shutdown_ctl.take() {
                ctl.shutdown_now();
            }
            let _ = instance
                .events_tx
                .send(ConnectionUpdate::new(ConnectionEvent::Release));
            instance.pump();
            instance.shared.drop_all();
            instance.session = None;
            Ok(())
        })
    }
}

// ---------------------------------------------------------------------------
// the delivery tasks (pump tasks; the FFI layer's blocking loops inverted)

/// Drain the client library's outgoing frames and emit `send` events
/// (fire-and-forget: socket errors surface as `closed`).
async fn io_loop(
    shared: Shared,
    stop: CancellationToken,
    mut lib2ffi_rx: mpsc::UnboundedReceiver<ClientToServer>,
) {
    debug!("starting io task");
    loop {
        let frame = tokio::select! {
            biased;

            _ = stop.cancelled() => break,
            frame = lib2ffi_rx.recv() => match frame {
                Some(v) => v,
                None => break,
            }
        };

        // Encoded ClientToServer message; the host sends it verbatim over
        // the websocket.
        let bytes: Bytes = frame.into();
        shared.queue(PendingEvent::Send(bytes.to_vec()));
    }
    debug!("stopping io task");
}

/// Drain the dispatch interconnect, emit `dispatch` events, park on the
/// host's completion, and deliver the response through the responder.
async fn dispatch_loop(
    shared: Shared,
    stop: CancellationToken,
    mut stream: DispatchStream,
    responder: DispatchResponder,
) {
    debug!("starting dispatch task");
    loop {
        let dispatch = tokio::select! {
            biased;

            _ = stop.cancelled() => {
                debug!("dispatch task stopping due to force stop signal");
                break;
            }
            dispatch = stream.next() => match dispatch {
                Some(v) => v,
                None => break,
            }
        };

        let Dispatch {
            correlation_id,
            payload,
        } = dispatch;

        // Hand the request to the host through the event queue, and park
        // until complete() resolves the oneshot.
        let id = shared.alloc_op_id();
        let (tx, rx) = futures::channel::oneshot::channel::<Result<Vec<u8>, String>>();
        shared.register_completion(id, PendingCompletion::Dispatch(tx));
        shared.queue(PendingEvent::Dispatch {
            id,
            correlation_id: correlation_id.get(),
            payload: payload.as_bytes().to_vec(),
        });

        let result = match rx.await {
            Ok(Ok(response)) => rc_x509_proto::decode::<DispatchResponsePayload>(&response[..])
                .map_err(DispatchError::ReplyDeserialisation),
            // The host reported a handler failure; the backend sees the
            // error kind (the detail string is host-local).
            Ok(Err(_detail)) => Err(DispatchError::UnknownHostDispatchError),
            // The instance was dropped (task cancelled): report as an
            // unknown host error too.
            Err(_cancelled) => Err(DispatchError::UnknownHostDispatchError),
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
}
