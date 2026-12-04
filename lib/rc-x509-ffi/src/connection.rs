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

//! FFI functions to manage the lifecycle of connections to the RC backend.

use core::slice;
use std::ffi::c_void;

use futures::{StreamExt, executor::block_on};
use libdd_capabilities::{BlockingTaskHandle, ExecutorCapability};
use rc_x509_proto::decode;
use tokio::{select, sync::mpsc};
use tokio_util::{bytes::Bytes, sync::CancellationToken};
use tracing::{debug, error, warn};

use rc_x509_client::EndpointHostname;
use rc_x509_client::{
    codec::{ClientToServer, DecodingError, ServerToClient},
    connection::{ConnectionEvent, ConnectionUpdate},
    dispatch::{
        DispatchError, DispatchResponder, DispatchResult, DispatchStream,
        new_dispatcher_interconnect,
    },
    host_runtime::CorrelationId,
};

use crate::capabilities::{HostBlockingTask, HostCapabilities};
use crate::io_handle::IOHandle;

use super::Ctx;

/// The number of payloads that can be enqueued in either direction
/// (independently) before returning errors.
const QUEUE_BUFFER_LEN: usize = 100;

/// Report a caller-side state machine violation.
///
/// Debug builds panic immediately: an invalid state transition is a bug in
/// the FFI host, and CI/tests are expected to catch it loudly. Release
/// builds must not let a misbehaving host crash the process across the FFI
/// boundary, so they instead log the violation and evaluate to `$ret`.
macro_rules! invalid_state {
    ($msg:literal, $ret:expr) => {{
        if cfg!(debug_assertions) {
            panic!($msg);
        }
        error!($msg);
        $ret
    }};
}

/// Initialise a new client connection state.
///
/// The `user_data` pointer is for use by the caller to pass state to the
/// subsequent [`DispatchCb`] calls, and is never referenced internally. It MAY
/// be null, but it MUST be safe to pass between threads.
///
///   * Called by: `host runtime`.
///   * Ownership: passes mutable reference of `conn` for the duration of the
///     call, and returns ownership of [`FFIConnection`].
///
/// # Safety
///
/// This call is safe iff `ctx` points to a handle obtained from a [`rc_init()`]
/// call that has not yet been freed, and is concurrency safe.
///
/// The caller MUST provide a non-null `dispatch` callback that is safe to call
/// concurrently at all times, until [`rc_conn_free()`] is called at which
/// point it is guaranteed the callback will not be invoked again.
///
/// [`rc_init()`]: super::rc_init()
#[unsafe(no_mangle)]
pub unsafe extern "C" fn rc_conn_new(
    ctx: *const Ctx,
    dispatch: DispatchCb,
    user_data: *const c_void,
) -> *mut FFIConnection {
    assert!(!ctx.is_null());

    let conn = {
        let ctx = unsafe { &*ctx };
        ctx.new_connection(dispatch, DispatchCbUserData(user_data))
    };

    Box::into_raw(conn)
}

/// The callback invoked to deliver application messages.
///
/// The payload data provided by this call is always a protobuf encoded
/// [`rc_x509_proto::protocol::v1::DispatchRequestPayload`], whose signature has
/// already been verified by the client library. The callback
/// MUST NOT block this call, which stalls the client library. The callback
/// SHOULD enqueue work into a channel for deferred processing.
///
/// For each payload delivered through this callback, exactly one call to
/// either [`rc_conn_dispatch_result()`] or [`rc_conn_dispatch_error()`] MUST
/// be made to return the call result after processing.
///
/// The correlation ID is an opaque identifier with no guarantees the callee can
/// rely on.
///
/// Passes a reference to a byte slice of `length` number of bytes that is valid
/// for the lifetime of the function call, and a correlation ID that should be
/// used when generating a dispatch response via [`rc_conn_dispatch_result()`].
///
/// The callback is invoked with the `user_data` value provided by the caller
/// when configuring the dispatch callback.
///
///   * Called by: `client library`.
///   * Ownership: passes shared reference to the `data` array to the host
///     runtime for the duration of the call.
///
/// This callback MUST be valid for the lifetime of the call, and MUST be safe
/// to call concurrently.
///
/// NOTE: the client library retains ownership of `data` after this call, and it
/// may be freed or modified at any time after this function returns.
pub type DispatchCb = unsafe extern "C" fn(
    correlation_id: u64,
    data: *const u8,
    length: u32,
    user_data: *const c_void,
) -> DispatchRet;

/// The return value from a [`DispatchCb`] call.
#[derive(Debug, PartialEq, Eq)]
#[repr(i32)]
pub enum DispatchRet {
    /// The request was successfully dispatched to the registered handler.
    Success = 0,

    /// The client does not support the payload type being dispatched.
    UnknownPayload = 1,

    /// The client supports the type of payload being sent, but there is no
    /// handler registered to process it.
    NoDispatchHandler = 2,

    /// The dispatch handler delivery queue is full.
    ///
    /// This occurs when the dispatch handler is not consuming messages fast
    /// enough to keep up with the rate of new requests arriving. The message
    /// will not be delivered.
    QueueFull = 3,

    /// An unknown error occurred.
    Unknown = i32::MAX,
}

/// Errors an FFI host can report for a dispatched message via
/// [`rc_conn_dispatch_error()`], in place of a call to
/// [`rc_conn_dispatch_result()`].
#[derive(Debug, PartialEq, Eq)]
#[cfg_attr(test, derive(proptest_derive::Arbitrary))]
#[repr(i32)]
pub enum DispatchHostError {
    /// The dispatch handler exceeded the allowed maximum execution duration.
    HandlerExecTimeout = 0,
}

impl From<DispatchHostError> for DispatchError {
    fn from(value: DispatchHostError) -> Self {
        match value {
            DispatchHostError::HandlerExecTimeout => Self::HandlerExecTimeout,
        }
    }
}

/// A container to hold the callback context pointer for a [`DispatchCb`] call.
///
/// NOTE: the pointer MAY be null and MUST never be dereferenced or modified.
#[derive(Debug, Clone, Copy)]
pub(crate) struct DispatchCbUserData(*const c_void);

/// Safety: the FFI caller guarantees this pointer can be sent between threads.
/// This pointer is never dereferenced by this library.
unsafe impl Send for DispatchCbUserData {}

/// Return the result of asynchronously processing a previously dispatched
/// message.
///
/// The data provided to this call MUST be a protobuf serialised
/// [`rc_x509_proto::protocol::v1::DispatchResponsePayload`] message.
///
/// Exactly one call to either this function or [`rc_conn_dispatch_error()`]
/// per message delivered through [`DispatchCb`] MUST be made, referencing
/// the same `correlation_id`.
///
///   * Called by: `host runtime`.
///   * Ownership: passes shared reference of [`FFIConnection`] and `data` to
///     client library for the duration of the call.
///
/// NOTE: the host runtime retains ownership of `data` after this call, and is
/// responsible for freeing the memory backing it after this call completes.
///
/// # Safety
///
/// The provided `data` MUST be valid for a read of `length` bytes for the
/// duration of this function call.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn rc_conn_dispatch_result(
    conn: *mut FFIConnection,
    correlation_id: u64,
    data: *const u8,
    length: u32,
) {
    assert!(!conn.is_null());
    assert!(!data.is_null());

    if length == 0 {
        return;
    }

    let correlation_id = CorrelationId::new(correlation_id);

    // Build a slice from the raw pointer + length tuple.
    let payload = unsafe { slice::from_raw_parts(data, length as usize) };

    // Deserialise the byte buffer ref into an owned in-memory representation.
    //
    // This impl is guaranteed to copy all values from the source into the
    // destination struct (by Form<slice> impl); ownership of the "data" buffer
    // is retained by the caller.
    let result = match decode(payload) {
        Ok(result) => Ok(result),
        Err(e) => Err(DispatchError::ReplyDeserialisation(e)),
    };

    // Call into the connection to enqueue the deserialised message (or
    // deserialisation error).
    let conn = unsafe { &*conn };
    conn.handle_dispatch_result(DispatchResult {
        correlation_id,
        result,
    });
}

/// Report an error for a previously dispatched message, in place of a
/// successful [`rc_conn_dispatch_result()`] call.
///
/// Exactly one call to either [`rc_conn_dispatch_result()`] or this function
/// per message delivered through [`DispatchCb`] MUST be made, referencing the
/// same `correlation_id`.
///
///   * Called by: `host runtime`.
///   * Ownership: passes shared reference of [`FFIConnection`] to client
///     library for the duration of the call.
///
/// # Safety
///
/// This call is safe iff `conn` points to a valid [`FFIConnection`].
#[unsafe(no_mangle)]
pub unsafe extern "C" fn rc_conn_dispatch_error(
    conn: *mut FFIConnection,
    correlation_id: u64,
    error: DispatchHostError,
) {
    assert!(!conn.is_null());

    let correlation_id = CorrelationId::new(correlation_id);

    let result = Err(DispatchError::from(error));

    let conn = unsafe { &*conn };
    conn.handle_dispatch_result(DispatchResult {
        correlation_id,
        result,
    });
}

/// Mark the connection as established.
///
/// The caller MUST have made a previous call to [`rc_conn_send_callback()`].
/// Calling this out of order is a debug-build panic; release builds instead
/// return [`ConnRet::InvalidState`] and leave the connection unchanged.
///
/// `endpoint_hostname` is the DNS address of the Datadog datacenter this
/// connection was established to (e.g. `config.datadoghq.com`). This value is
/// critical to signature verification and SHOULD match the Datadog domain name
/// for the Remote Config subdomain of the DC this connection is open to. If
/// this value is not a valid DNS address, [`ConnRet::InvalidEndpoint`] is
/// returned and the connection is not marked as connected.
///
///   * Called by: `host runtime`.
///   * Ownership: passes mutable reference of [`FFIConnection`] to client
///     library for the duration of the call. `endpoint_hostname` is copied into
///     the connection state; ownership of the buffer backing it is retained by
///     the caller.
///
/// # Safety
///
/// `endpoint_hostname` MUST be valid for a read of `endpoint_hostname_len`
/// bytes for the duration of this function call, and MUST reference valid
/// UTF-8.
///
/// This call is not concurrency safe.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn rc_conn_connected(
    conn: *mut FFIConnection,
    endpoint_hostname: *const u8,
    endpoint_hostname_len: u32,
) -> ConnRet {
    assert!(!conn.is_null());
    assert!(!endpoint_hostname.is_null());

    let endpoint = {
        let endpoint_hostname =
            unsafe { slice::from_raw_parts(endpoint_hostname, endpoint_hostname_len as usize) };
        let endpoint_hostname =
            str::from_utf8(endpoint_hostname).expect("endpoint_hostname must be valid UTF-8");

        match EndpointHostname::try_from(endpoint_hostname.to_string()) {
            Ok(v) => v,
            Err(e) => {
                error!(
                    error = %e,
                    %endpoint_hostname,
                    "invalid endpoint provided to connection"
                );

                return ConnRet::InvalidEndpoint;
            }
        }
    };

    let conn = unsafe { &mut *conn };
    conn.set_connected(endpoint)
}

/// Mark the connection as closed.
///
/// This is a terminal state transition: the caller MUST NOT call
/// [`rc_conn_recv()`] or [`rc_conn_connected()`] for this `conn` again after
/// this call. The connection MUST be released via [`rc_conn_free()`] once
/// disconnected; a new connection MUST be created via [`rc_conn_new()`] to
/// reconnect.
///
/// This call blocks until in-flight [`SendCb`] calls are completed and the
/// internal I/O task exists cleanly, after which time it is guaranteed no more
/// calls to the [`SendCb`] will be made.
///
/// Calling this on a connection that is not currently connected is a
/// debug-build panic; release builds instead return
/// [`ConnRet::InvalidState`] and leave the connection unchanged.
///
///   * Called by: `host runtime`.
///   * Ownership: passes mutable reference of [`FFIConnection`] to client
///     library for the duration of the call.
///
/// # Safety
///
/// This call is not concurrency safe.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn rc_conn_disconnected(conn: *mut FFIConnection) -> ConnRet {
    assert!(!conn.is_null());

    let conn = unsafe { &mut *conn };
    conn.set_disconnected()
}

/// Pass data received from the RC delivery backend for the `conn` connection.
///
///   * Called by: `host runtime`.
///   * Ownership: passes shared reference of [`FFIConnection`] and `data` to
///     client library for the duration of the call.
///
/// NOTE: the host runtime retains ownership of `data` after this call, and is
/// responsible for freeing the memory backing it after this call completes.
///
/// # Safety
///
/// The `conn` MUST have previously been marked as ready using
/// [`rc_conn_connected()`], and the provided `data` MUST be valid for a read of
/// `length` bytes for the duration of this function call.
///
/// Calling this before the connection is ready is a debug-build panic;
/// release builds instead return [`RecvRet::InvalidState`] and drop the
/// payload.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn rc_conn_recv(
    conn: *const FFIConnection,
    data: *const u8,
    length: u32,
) -> RecvRet {
    assert!(!conn.is_null());
    assert!(!data.is_null());

    if length == 0 {
        return RecvRet::Success;
    }

    // Build a slice from the raw pointer + length tuple.
    let payload = unsafe { slice::from_raw_parts(data, length as usize) };

    // Deserialise the byte buffer ref into an owned in-memory representation.
    //
    // This impl is guaranteed to copy all values from the source into the
    // destination struct (by Form<slice> impl); ownership of the "data" buffer
    // is retained by the caller.
    let message = ServerToClient::try_from(payload);

    // Call into the connection to enqueue the deserialised message (or
    // deserialisation error).
    let conn = unsafe { &*conn };
    conn.recv_incoming(message)
}

/// Send `data` from the client library to the RC delivery backend over the
/// network [`FFIConnection`] the callback was registered to..
///
/// Passes a reference to a byte slice of `length` number of bytes that is valid
/// for the lifetime of the function call.
///
/// The callback is invoked with the `user_data` value provided by the caller
/// when configuring the send callback.
///
///   * Called by: `client library`.
///   * Ownership: passes shared reference to the `data` array to the host
///     runtime for the duration of the call.
///
/// NOTE: the client library retains ownership of `data` after this call, and it
/// may be freed or modified at any time after this function returns.
pub type SendCb =
    unsafe extern "C" fn(data: *const u8, length: u32, user_data: *const c_void) -> SendRet;

/// Configure the callback used by the client library to request data be sent to
/// the RC backend.
///
/// This call MUST be made before the first call to [`rc_conn_connected()`] for
/// the same `conn`.
///
/// The `user_data` pointer is for use by the caller to pass state to the
/// subsequent [`SendCb`] calls, and is never referenced internally. It MAY be
/// null, but it MUST be safe to pass between threads.
///
///   * Called by: `host runtime`.
///   * Ownership: passes mutable reference of `conn` for the duration of the
///     call.
///
/// # Safety
///
/// This call MUST provide a `cb` that is valid and safe to call concurrently at
/// all times after [`rc_conn_connected()`] is called for `conn`, until a
/// subsequent [`rc_conn_disconnected()`] for the same `conn` returns.
///
/// Calling this while connected, or after disconnecting, is a debug-build
/// panic; release builds instead return [`ConnRet::InvalidState`] and leave
/// the connection unchanged.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn rc_conn_send_callback(
    conn: *mut FFIConnection,
    cb: SendCb,
    user_data: *const c_void,
) -> ConnRet {
    assert!(!conn.is_null());

    let conn = unsafe { &mut *conn };
    conn.set_send_callback(cb, SendCbUserData(user_data))
}

/// Release the resources held by this `conn`.
///
///   * Called by: `host runtime`.
///   * Ownership: passes ownership of [`FFIConnection`] to client library.
///
/// # Safety
///
/// The `conn` MUST be marked as disconnected ([`rc_conn_disconnected()`]) prior
/// to freeing the connection.
///
/// Freeing a still-connected connection is a debug-build panic; release
/// builds instead log the violation and return [`ConnRet::InvalidState`],
/// leaving `conn` valid and unchanged: resources are only released once this
/// call returns [`ConnRet::Success`]. A caller that retries after a
/// [`ConnRet::InvalidState`] return without first calling
/// [`rc_conn_disconnected()`] gets [`ConnRet::InvalidState`] again rather
/// than a use-after-free.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn rc_conn_free(conn: *mut FFIConnection) -> ConnRet {
    assert!(!conn.is_null());

    let orig_ptr = conn;

    let conn = unsafe { Box::from_raw(conn) };

    match conn.free() {
        Ok(()) => ConnRet::Success,
        Err((conn, ret)) => {
            // Nothing is freed here: `conn` is a Box, so calling "into_raw"
            // consumes the Box<> pointer without deallocating it - the caller
            // retains a pointer to the boxed FFIConnection, which remains a
            // valid pointer to the still-live allocation.
            let new_ptr = Box::into_raw(conn);

            // Invariant: caller's pointer remains valid.
            assert_eq!(new_ptr, orig_ptr);

            ret
        }
    }
}

/// Result of sending data to the RC delivery backend, returned by the host
/// runtime.
#[derive(Debug, PartialEq, Eq)]
#[repr(i32)]
pub enum SendRet {
    /// The FFI host accepted this request.
    Success = 0,

    /// The connection is closed on the FFI side.
    Closed = 1,

    /// An unknown error occurred.
    Unknown = i32::MAX,
}

/// Result of pushing data received from the RC delivery backend into the
/// internal client library recv queue (returned by the client library).
#[derive(Debug, PartialEq)]
#[repr(i32)]
pub enum RecvRet {
    /// The message was successfully passed.
    Success = 0,

    /// The connection was not in a state where it could accept incoming
    /// data (e.g. not yet connected, or already disconnected). The payload
    /// was dropped.
    InvalidState = 1,
}

/// Result of a [`FFIConnection`] lifecycle call (e.g.
/// [`rc_conn_connected()`], [`rc_conn_disconnected()`],
/// [`rc_conn_send_callback()`], [`rc_conn_free()`]) made by the host runtime.
#[derive(Debug, PartialEq, Eq)]
#[repr(i32)]
pub enum ConnRet {
    /// The call completed successfully.
    Success = 0,

    /// The connection was not in a valid state for this call, e.g. it was
    /// called out of the expected lifecycle order. The call had no effect.
    InvalidState = 1,

    /// The endpoint hostname was an invalid DNS address.
    InvalidEndpoint = 2,
}

/// A container to hold the callback context pointer for a [`SendCb`] call.
///
/// NOTE: the pointer MAY be null and MUST never be dereferenced or modified.
#[derive(Debug, Clone, Copy)]
struct SendCbUserData(*const c_void);

/// Safety: caller guarantees the pointer can be sent between threads. This
/// pointer is never dereferenced by this library.
unsafe impl Send for SendCbUserData {}

/// The internal configuration state of a [`FFIConnection`].
///
/// ```text
///                          ┌──────────────┐
///                          │     Init     │
///                          └──────────────┘
///                                  │
///                                  ▼
///                          ┌──────────────┐
///                          │  Configured  │
///                          └──────────────┘
///                                  │
///                                  ▼
///                          ┌──────────────┐
///                          │  Connected   │
///                          └──────────────┘
///                                  │
///                                  │ Disconnect
///                                  ▼
///                          ┌──────────────┐
///                          │ Disconnected │
///                          └──────────────┘
/// ```
///
/// This type statically asserts the lifecycle of an FFI brokered connection by
/// requiring the `rc_init() -> rc_conn_send_callback() -> rc_conn_connected()`
/// progression in order to construct the [`State::Connected`] state.
///
/// [`State::Disconnected`] is terminal - once reached, this [`State`] MUST NOT
/// transition back to [`State::Connected`]. A new [`FFIConnection`] MUST be
/// created to reconnect.
#[derive(Debug)]
enum State {
    /// The connection has been initialised, but not yet configured or
    /// connected.
    Init,

    /// The connection is in a state where it can transition to
    /// [`State::Connected`].
    Configured {
        /// A FFI host provided callback.
        ///
        /// Safety: this callback should be considered invalid before a call to
        /// [`rc_conn_connected()`] by the FFI host to indicate it is safe to
        /// use.
        send: SendCb,
        user_data: SendCbUserData,
    },

    /// The connection is currently open to the RC backend.
    Connected {
        /// The channel through which the FFI [`rc_conn_recv()`] callback
        /// publishes incoming payloads from the RC backend.
        ffi2lib: mpsc::Sender<Result<ServerToClient, DecodingError>>,

        /// A task running in a dedicated OS thread, passing outgoing payloads
        /// through the FFI boundary to the FFI host to send to the RC backend.
        io_task: HostBlockingTask<()>,

        /// A signal to stop the io_task.
        io_task_stop: CancellationToken,

        /// A task running in a dedicated OS thread, passing dispatch payloads
        /// from the client library through the FFI boundary to the FFI host.
        dispatch_task: HostBlockingTask<()>,

        /// A signal to stop the dispatch_task.
        dispatch_task_stop: CancellationToken,

        /// A handle to deliver [`DispatchResult`] responses back to the client
        /// library, used by [`rc_conn_dispatch_result()`].
        ///
        /// [`rc_conn_dispatch_result()`]: crate::rc_conn_dispatch_result()
        dispatch_responder: DispatchResponder,
    },

    /// The connection has been closed by the FFI host and MUST NOT be reused.
    ///
    /// The only valid transition from this state is to be freed via
    /// [`rc_conn_free()`].
    Disconnected,
}

/// An [`FFIConnection`] brokers I/O between the client library and the FFI host
/// runtime, modelling a single connection to the RC backend.
///
/// One [`FFIConnection`] directly maps to one RC backend platform session,
/// where "session" is typically a single WebSocket connection.
///
/// The [`FFIConnection`] holds per-connection state, and is registered to a
/// [`Ctx`] by the host runtime. The connection to the RC backend is managed by
/// the host runtime, and connection lifecycle events are communicated to the
/// client library by calling FFI functions with the appropriate
/// [`FFIConnection`] handle.
///
/// # Handling I/O
///
/// Once the [`FFIConnection`] is in the [`State::Connected`] state, it can be
/// used to send outgoing I/O from the library, to the RC backend, and deliver
/// incoming payloads from the RC backend to the library.
///
/// All I/O is handled through an [`IOHandle`] presented to the non-FFI library
/// code as a safe, decoupled interface. Each [`FFIConnection`] runs an
/// [`io_task`] when in the [`State::Connected`] state to handle outgoing
/// payloads.
///
/// Outgoing I/O:
///
/// ```text
///                               libdd-rc
///                                  │
///                                  ▼
///                              IOHandle::send()
///                                  │
///                                  ▼
///                              lib2ffi channel
///                                  |
///                                  │       io_task pulls from the
///                                  ▼       lib2ffi & calls SendCb
///                                SendCb
///                                  │
///                                  ▼
///                            FFI Host Runtime
///                                  │
///                                  ▼
///                            RC Backend Server
/// ```
///
///   1. A call to [`IOHandle::send()`] is made, and the payload is added to an
///      internal FIFO queue.
///   2. Asynchronously the [`io_task`] assigned to this [`FFIConnection`] wakes
///      up, and pulls the payload from the queue.
///   3. The [`io_task`] calls the [`SendCb`] registered to the
///      [`FFIConnection`], invoking the callback on the FFI host.
///   4. The [`io_task`] frees the memory held by the payload.
///
/// Incoming I/O:
///
/// ```text
///                            RC Backend Server
///                                  │
///                                  ▼
///                            FFI Host Runtime
///                                  │
///                                  │ rc_conn_recv()
///                                  ▼
///                              ffi2lib channel
///                                  │
///                                  ▼
///                              IOHandle::recv()
///                                  │
///                                  ▼
///                               libdd-rc
/// ```
///
///   1. The FFI host calls into this library with [`rc_conn_recv()`] which
///      copies the payload into an internal queue.
///   2. A consumer in the non-FFI code eventually pulls this incoming message
///      from the queue and processes it.
///
/// # FFI Interface
///
/// This type is represented across the FFI boundary as an [opaque handle]; the
/// host runtime can reference the handle when making subsequent FFI functions,
/// but cannot interact with the internal fields.
///
/// This type is expected to emit [`ConnectionEvent`] lifecycle updates to
/// inform the main (non-FFI) library code of state changes.
///
/// [opaque handle]: https://interrupt.memfault.com/blog/opaque-pointers
#[derive(Debug)]
#[repr(Rust)] // Explicitly not exposing internals across FFI boundary.
pub struct FFIConnection {
    /// The capabilities of the [`Ctx`] this connection is registered to,
    /// through which the connection's blocking delivery tasks (I/O and
    /// dispatch) are spawned onto that Ctx's runtime.
    capabilities: HostCapabilities,

    /// An event sink through which updates for this connection are published.
    events: mpsc::UnboundedSender<ConnectionUpdate<IOHandle>>,

    /// The dispatch callback used to deliver application messages from this
    /// connection across the FFI boundary.
    ///
    /// Safety: the FFI host guarantees this callback is valid and safe to call
    /// concurrently for the lifetime of this [`FFIConnection`].
    dispatch: DispatchCb,
    dispatch_user_data: DispatchCbUserData,

    state: State,
}

#[allow(clippy::boxed_local)] // FFI init/free calls made through box only.
impl FFIConnection {
    pub(super) fn new(
        capabilities: HostCapabilities,
        events: mpsc::UnboundedSender<ConnectionUpdate<IOHandle>>,
        dispatch: DispatchCb,
        dispatch_user_data: DispatchCbUserData,
    ) -> Box<Self> {
        assert_ne!(dispatch as usize, 0, "dispatch callback must not be null");

        let s = Self {
            capabilities,
            events,
            dispatch,
            dispatch_user_data,
            state: State::Init,
        };

        // Publish that a new connection has been initialised.
        s.publish_event(ConnectionEvent::Init);

        Box::new(s)
    }

    /// Deliver a [`DispatchResult`] response (from the FFI host) to the client
    /// library for a previously-published [`Dispatch`] request from this
    /// connection.
    ///
    /// If the connection is not currently in the [`State::Connected`] state,
    /// the result is dropped. The host runtime should not be sending dispatch
    /// results for disconnected connections.
    ///
    /// [`Dispatch`]: rc_x509_client::dispatch::Dispatch
    fn handle_dispatch_result(&self, payload: DispatchResult) {
        match &self.state {
            State::Connected {
                dispatch_responder, ..
            } => match block_on(dispatch_responder.send_response(payload)) {
                Ok(()) => {}
                Err(e) => {
                    error!(error=%e, "dropping dispatch result");
                }
            },
            State::Init | State::Configured { .. } | State::Disconnected => {
                warn!("dispatch result received for non-connected connection, dropping");
            }
        }
    }

    /// A helper function to publish a [`ConnectionUpdate`] for this connection.
    fn publish_event(&self, event: ConnectionEvent<IOHandle>) {
        self.events
            .send(ConnectionUpdate::new(event))
            .expect("runtime task not running");
    }

    /// Mark the connection as available to handle I/O.
    ///
    /// This call spawns (or reuses a free) OS thread to perform outgoing I/O
    /// calls through the FFI layer, running the [`io_task`].
    ///
    /// # Panics
    ///
    /// In debug builds, this call panics if the connection has not yet been
    /// configured with a [`SendCb`] callback, or is already connected.
    /// Release builds instead return [`ConnRet::InvalidState`] and leave the
    /// connection unchanged.
    fn set_connected(&mut self, endpoint_hostname: EndpointHostname) -> ConnRet {
        // Correctness: the callback can only be changed when the connection is
        // not in use (and therefore the caller has an exclusive ref).
        //
        // A callback MAY be changed after being set.
        let (send, user_data) = match self.state {
            State::Configured { send, user_data } => (send, user_data),
            State::Init | State::Connected { .. } | State::Disconnected => {
                return invalid_state!("connection not in configured state", ConnRet::InvalidState);
            }
        };

        let (tx, lib2ffi) = mpsc::channel(QUEUE_BUFFER_LEN);
        let (ffi2lib, rx) = mpsc::channel(QUEUE_BUFFER_LEN);
        let io_handle = IOHandle::new(tx, rx);

        let io_task_stop = CancellationToken::new();

        // Spawn an I/O task on its own thread to handle calling across the FFI
        // boundary to push payloads through the send callback.
        //
        // Making these calls off of the runtime thread is important to enable
        // cooperative parallelism and avoid runtime stalls that add latency to
        // all async functions executing at the same time.
        //
        // This I/O task (and the thread it belongs to) is automatically stopped
        // when any of the following occur:
        //
        //  * When set_disconnected() is called, triggering io_task_stop.
        //  * The IOHandle goes out of scope, closing the lib2ffi channel.
        //  * The FFI host returns an error to a send call.
        //  * The runtime is stopped by closing the Ctx (though the connection
        //    SHOULD be disconnected and free'd by the FFI host first).
        //
        // This I/O task captures the send callback and MUST be stopped before
        // the send callback can be freed by the host, meaning the task MUST
        // have stopped prior to set_disconnected() returning complete to a®void
        // this race (and similar):
        //
        //  1. set_connected() spawns I/O task.
        //  2. set_disconnected()
        //  3. FFI host sets the callback to NULL / frees memory it references.
        //  4. I/O task, still running, invokes the send callback.
        //
        // The OS thread executing this I/O task will be reused if another
        // blocking (I/O) task is spawned onto it in the future, else it will
        // eventually be exited by the runtime if unused.
        // The capability handle aborts the task when dropped (i.e. if this
        // connection is released without disconnecting).
        let io_task = self.capabilities.spawn_blocking({
            let io_task_stop = io_task_stop.clone();
            move || io_task(lib2ffi, io_task_stop, send, user_data)
        });

        // Initialise per-connection dispatch communication, used to dispatch
        // messages from the client library, through a dedicated dispatch
        // thread, and into the host application via an FFI call.
        let (publisher, stream, dispatch_responder) = new_dispatcher_interconnect();
        let dispatch_task_stop = CancellationToken::new();

        let dispatch_task = self.capabilities.spawn_blocking({
            let dispatch = self.dispatch;
            let dispatch_user_data = self.dispatch_user_data;
            let dispatch_task_stop = dispatch_task_stop.clone();
            let dispatch_responder = dispatch_responder.clone();
            move || {
                dispatch_task(
                    stream,
                    dispatch_responder,
                    dispatch_task_stop,
                    dispatch,
                    dispatch_user_data,
                )
            }
        });

        self.state = State::Connected {
            io_task,
            io_task_stop,
            ffi2lib,
            dispatch_task,
            dispatch_task_stop,
            dispatch_responder,
        };

        self.publish_event(ConnectionEvent::Connected(
            io_handle,
            publisher,
            endpoint_hostname,
        ));

        ConnRet::Success
    }

    /// Receive a payload from the RC backend, to the library.
    ///
    /// # Panics
    ///
    /// In debug builds, this call panics if the connection is not in the
    /// "connected" state. Release builds instead return
    /// [`RecvRet::InvalidState`] and drop the payload.
    fn recv_incoming(&self, payload: Result<ServerToClient, DecodingError>) -> RecvRet {
        match &self.state {
            State::Connected { ffi2lib, .. } => {
                // Pass the payload to the I/O handle.
                if let Err(_e) = block_on(ffi2lib.send(payload)) {
                    // This can occur if the IOHandle has been dropped before
                    // the connection has closed.
                    error!("IOHandle is not listening for payloads");
                }
                RecvRet::Success
            }
            State::Init | State::Configured { .. } | State::Disconnected => {
                invalid_state!("invalid connection state for recv", RecvRet::InvalidState)
            }
        }
    }

    /// Mark this connection as being unavailable to deliver I/O.
    ///
    /// Payloads that have been delivered to [`Self::recv_incoming`] but not yet
    /// consumed from the [`IOHandle`] will be available after this call, but
    /// any outgoing payloads via calls to [`IOHandle::send()`] will fail after
    /// this call.
    ///
    /// This is a terminal transition: the connection MUST NOT be reused after
    /// this call. It MUST be released via [`FFIConnection::free()`].
    ///
    /// This call blocks until the [`io_task`] for this connection is stopped.
    ///
    /// # Panics
    ///
    /// In debug builds, this call panics if the connection was not in the
    /// "connected" state. Release builds instead return
    /// [`ConnRet::InvalidState`] and leave the connection unchanged.
    ///
    /// This call always panics if the [`io_task`] panicked.
    fn set_disconnected(&mut self) -> ConnRet {
        let last_state = std::mem::replace(&mut self.state, State::Disconnected);

        match last_state {
            State::Connected {
                io_task,
                io_task_stop,
                dispatch_task,
                dispatch_task_stop,
                ..
            } => {
                // Trigger the shutdown of the I/O and dispatch tasks.
                io_task_stop.cancel();
                dispatch_task_stop.cancel();

                // Block this call until both tasks have stopped, to prevent
                // the race described above (the same race applies to the
                // dispatch callback as to the send callback). Joining the
                // capability handles consumes them, defusing their
                // abort-on-drop.
                block_on(io_task.join()).expect("i/o task shutdown");
                block_on(dispatch_task.join()).expect("dispatch task shutdown");
            }
            State::Init | State::Configured { .. } | State::Disconnected => {
                // Restore the state - it was not actually connected.
                self.state = last_state;
                return invalid_state!(
                    "disconnect on connection not in connected state",
                    ConnRet::InvalidState
                );
            }
        };

        self.publish_event(ConnectionEvent::Disconnected);

        ConnRet::Success
    }

    /// Set the [`SendCb`] for this [`FFIConnection`].
    ///
    /// # Panics
    ///
    /// In debug builds, this call panics if the connection is in use
    /// ([`State::Connected`]) or already disconnected
    /// ([`State::Disconnected`]). Release builds instead return
    /// [`ConnRet::InvalidState`] and leave the connection unchanged.
    fn set_send_callback(&mut self, cb: SendCb, user_data: SendCbUserData) -> ConnRet {
        assert_ne!(cb as usize, 0, "send callback must not be null");

        // Correctness: the callback can only be changed when the connection is
        // not in use (and therefore the caller has an exclusive ref).
        //
        // A callback MAY be changed after being set.
        match &self.state {
            State::Init | State::Configured { .. } => { /* allowed */ }
            State::Connected { .. } => {
                return invalid_state!(
                    "must disconnect connection before changing send callbacks",
                    ConnRet::InvalidState
                );
            }
            State::Disconnected => {
                return invalid_state!(
                    "connection is disconnected and cannot be reconfigured",
                    ConnRet::InvalidState
                );
            }
        }

        self.state = State::Configured {
            send: cb,
            user_data,
        };

        ConnRet::Success
    }

    /// Free this [`FFIConnection`] and emit a [`ConnectionEvent::Release`] to
    /// any event observers.
    ///
    /// Returns `Err` with `self` handed back, unfreed, if the connection is
    /// still connected: freeing resources for a raw pointer the caller might
    /// retry would be a use-after-free, so freeing only happens on `Ok`.
    ///
    /// # Panics
    ///
    /// In debug builds, this call panics if the connection is still
    /// connected ([`State::Connected`]). Release builds instead log the
    /// violation and return `Err` without freeing anything.
    fn free(self: Box<Self>) -> Result<(), (Box<Self>, ConnRet)> {
        if matches!(self.state, State::Connected { .. }) {
            let ret = invalid_state!(
                "must disconnect connection before free",
                ConnRet::InvalidState
            );
            return Err((self, ret));
        }

        self.publish_event(ConnectionEvent::Release);

        Ok(())
    }
}

/// A task run in a dedicated OS thread per [`FFIConnection`] to make outgoing
/// FFI calls via `send`.
fn io_task(
    mut lib2ffi: mpsc::Receiver<ClientToServer>,
    stop: CancellationToken,
    send: SendCb,
    user_data: SendCbUserData,
) {
    debug!("starting connection I/O task");

    loop {
        // Block the thread, waiting for either a payload to dispatch, or a
        // signal to exit.
        let maybe_payload = block_on(async {
            select! {
                biased;

                _ = stop.cancelled() => {
                    debug!("connection I/O task stopping due to force stop signal");
                    None
                }

                v = lib2ffi.recv() => {v}
            }
        });

        let payload = match maybe_payload {
            Some(v) => v,
            None => {
                break;
            }
        };

        // Serialise the message into a RPC payload, and call into the FFI host
        // to send this data, blocking this thread until send() returns.
        //
        // Safety: this I/O task is spawned only after a FFI host indicates the
        // connection can be used as currently configured via a call to
        // [`rc_conn_connected()`]. This task is killed prior to
        // [`rc_conn_disconnected()`] returning. The FFI host is responsible for
        // and guarantees the callback is valid between these two FFI function
        // calls.
        let buf = Bytes::from(payload);
        let ret = unsafe { send(buf.as_ptr(), buf.len() as u32, user_data.0) };

        match ret {
            SendRet::Success => {}

            // The FFI host indicated the connection is closed /
            // erroring.
            //
            // Kill this connection by stopping this I/O task, closing
            // the "outgoing" channel, such that subsequent calls to
            // IOHandle::send() will return a "channel closed" error.
            //
            // Log a message, and include the best effort count of
            // dropped messages (inclusive of the failed message above).
            SendRet::Closed => {
                // Debug log for "normal" runtime behaviour.
                let dropped_messages = lib2ffi.len() + 1;
                debug!(%dropped_messages, "connection indicated as disconnected");
                break;
            }
            SendRet::Unknown => {
                // Warning log for ungraceful I/O error.
                let dropped_messages = lib2ffi.len() + 1;
                warn!(%dropped_messages, "connection I/O error");

                break;
            }
        }
    }

    debug!("stopping connection I/O task"); // Not logged when aborted
}

/// A task run in a dedicated OS thread per [`FFIConnection`] to make outgoing
/// FFI calls via `dispatch`.
fn dispatch_task(
    mut stream: DispatchStream,
    responder: DispatchResponder,
    stop: CancellationToken,
    dispatch: DispatchCb,
    user_data: DispatchCbUserData,
) {
    debug!("starting dispatch I/O task");

    loop {
        // Block the thread, waiting for either a payload to dispatch, or a
        // signal to exit.
        let maybe_payload = block_on(async {
            select! {
                biased;

                _ = stop.cancelled() => {
                    debug!("dispatch I/O task stopping due to force stop signal");
                    None
                }

                v = stream.next() => {v}
            }
        });

        let data = match maybe_payload {
            Some(v) => v,
            None => {
                break;
            }
        };

        // Serialise the dispatch payload, and call into the FFI host to handle
        // this data, blocking this thread until dispatch() returns.
        //
        // Safety: this dispatch task is spawned only after the FFI host
        // provides a valid, non-null callback at rc_conn_new() and indicates
        // it is safe to use via rc_conn_connected(). This task is signalled
        // to stop prior to rc_conn_disconnected() returning, ensuring no
        // calls are made to the dispatch callback after that point.
        let dispatch_ret = unsafe {
            dispatch(
                data.correlation_id.get(),
                data.payload.as_ptr(),
                data.payload.len() as u32,
                user_data.0,
            )
        };

        let return_value = match dispatch_ret {
            DispatchRet::Success => {
                debug!(
                    correlation_id = %data.correlation_id.get(),
                    "dispatch success"
                );

                // In the happy case, the DispatchResult message is
                // asynchronously sent via the FFI interface once the message
                // has been processed by the dispatch handler.
                //
                // In all error cases, a dispatch error response is returned.

                continue;
            }
            DispatchRet::NoDispatchHandler => {
                warn!(
                    correlation_id = %data.correlation_id.get(),
                    "no dispatch handler registered for payload type"
                );
                Err(DispatchError::NoDispatchHandler)
            }
            DispatchRet::UnknownPayload => {
                warn!(
                    correlation_id = %data.correlation_id.get(),
                    "dispatched unknown payload type"
                );
                Err(DispatchError::UnknownPayload)
            }
            DispatchRet::QueueFull => {
                warn!(
                    correlation_id = %data.correlation_id.get(),
                    "dispatch handler delivery queue is full"
                );
                Err(DispatchError::HandlerQueueFull)
            }
            DispatchRet::Unknown => {
                warn!(
                    correlation_id = %data.correlation_id.get(),
                    "unknown error returned from dispatch"
                );
                Err(DispatchError::UnknownHostDispatchError)
            }
        };

        // Return the error to the client library.
        if let Err(e) = block_on(responder.send_response(DispatchResult {
            correlation_id: data.correlation_id,
            result: return_value,
        })) {
            // The client library has dropped the dispatch handle and is not
            // listening, shut down the dispatch task.
            warn!(error=%e, "dispatch task cannot publish response");
            break;
        }
    }

    debug!("stopping dispatch I/O task"); // Not logged when aborted
}

#[cfg(test)]
mod tests {
    use std::{fmt::Debug, ptr};

    use assert_matches::assert_matches;
    use futures::{Stream, StreamExt, pin_mut};
    use proptest::prelude::*;
    use rc_x509_proto::{magic_tunnel, protocol::v1};
    use tokio::pin;

    use crate::ctx::{rc_free, rc_init};
    use rc_x509_client::{
        ShutdownSignal,
        dispatch::{Dispatch, DispatchPublisher},
        entrypoint::LibraryEntrypoint,
        host_runtime::{Connection, ConnectionErr},
    };

    use super::*;

    const fn is_send<T: Send>() {}
    const _: () = is_send::<FFIConnection>();

    /// The endpoint hostname passed to [`rc_conn_connected()`] in tests.
    const ENDPOINT_HOSTNAME: &str = "config.datadoghq.com";

    /// A mock [`LibraryEntrypoint`] that forwards all connection lifecycle
    /// events it observes to the provided event sink.
    #[derive(Debug)]
    struct Entrypoint<IO> {
        events: mpsc::Sender<ConnectionUpdate<IO>>,
    }
    impl<IO> LibraryEntrypoint<IO> for Entrypoint<IO>
    where
        IO: Debug + Send + Sync + 'static,
    {
        async fn entrypoint(
            self,
            _shutdown: ShutdownSignal,
            conn_events: impl futures::Stream<Item = ConnectionUpdate<IO>> + Send + Sync + 'static,
        ) {
            pin!(conn_events);
            while let Some(v) = conn_events.next().await {
                let _ = self.events.send(v).await;
            }
        }
    }

    #[test]
    fn test_connection_init_free() {
        unsafe extern "C" fn do_dispatch(
            _correlation_id: u64,
            _data: *const u8,
            _length: u32,
            _user_data: *const c_void,
        ) -> DispatchRet {
            DispatchRet::Unknown
        }

        let app_name = "test";
        let version = "0.0.0";
        let ctx = unsafe {
            rc_init(
                app_name.as_ptr(),
                app_name.len() as u32,
                version.as_ptr(),
                version.len() as u32,
            )
        };
        assert!(!ctx.is_null());

        let conn = unsafe { rc_conn_new(ctx, do_dispatch, ptr::null()) };
        assert!(!conn.is_null());
        assert_matches!(unsafe { &*conn }.state, State::Init);

        unsafe extern "C" fn do_send(
            _data: *const u8,
            _length: u32,
            _user_data: *const c_void,
        ) -> SendRet {
            SendRet::Unknown
        }

        unsafe {
            rc_conn_send_callback(conn, do_send, ptr::null());
            assert_matches!((&*conn).state, State::Configured { .. });
        }

        unsafe { rc_conn_free(conn) };
        unsafe { rc_free(ctx) };
    }

    /// This test drives the lifecycle of a connection, covering:
    ///
    ///   * Expected FFI usage is successful / no panics.
    ///   * Correct connection lifecycle events are emitted by the FFI layer.
    ///   * I/O thread management (creation / shutdown signal).
    ///   * Outgoing I/O is delivered from the IOHandle and into FFI callback.
    ///   * Incoming I/O is delivered from the FFI call, into the IOHandle.
    ///   * Closure of the lifecycle events channel during shutdown (else the
    ///     mock Entrypoint blocks forever and leaks).
    ///   * The SendCb user data from the caller is passed to the callback.
    ///
    #[tokio::test]
    async fn test_connection_lifecycle() {
        // A channel to notify the main thread that the callback succeeded, and
        // provide the payload it saw for verification.
        let (cb_tx, cb_rx) = std::sync::mpsc::channel::<Vec<u8>>();
        let cb_tx = Box::new(cb_tx);

        unsafe extern "C" fn do_dispatch(
            _correlation_id: u64,
            _data: *const u8,
            _length: u32,
            _user_data: *const c_void,
        ) -> DispatchRet {
            DispatchRet::Unknown
        }

        // A send callback that records if it was called at any point.
        unsafe extern "C" fn do_send(
            data: *const u8,
            length: u32,
            user_data: *const c_void,
        ) -> SendRet {
            let got_data = unsafe { slice::from_raw_parts(data, length as _) }.to_vec();
            let got_tx: Box<std::sync::mpsc::Sender<Vec<u8>>> =
                unsafe { Box::from_raw(user_data as _) };

            // Signal the callback was executed.
            got_tx.send(got_data).expect("must be waiting");

            SendRet::Success
        }

        // Configure a Ctx with an entrypoint that forwards all connection
        // events to "conn_events" instead of the real entrypoint called by
        // rc_init().
        let (tx, mut conn_events) = mpsc::channel(100);
        let mut ctx = Ctx::new(Entrypoint { events: tx });

        // FFI call: rc_conn_new()
        let conn = unsafe { rc_conn_new(&raw mut *ctx, do_dispatch, ptr::null()) };
        assert!(!conn.is_null());
        unsafe {
            let conn = &*conn;
            assert_matches!(conn.state, State::Init);
        }

        // Assert the correct lifecycle event was received.
        let got = conn_events.recv().await.unwrap();
        assert_matches!(got.event(), ConnectionEvent::Init);

        unsafe {
            // Configure the send callback and mark as connected.
            rc_conn_send_callback(conn, do_send, Box::into_raw(cb_tx) as _);
            rc_conn_connected(
                conn,
                ENDPOINT_HOSTNAME.as_ptr(),
                ENDPOINT_HOSTNAME.len() as u32,
            );
        }

        // Assert the connected lifecycle event was received.
        let got = conn_events.recv().await.unwrap();
        let (mut io, _dispatch) = assert_matches!(
            got.into_event(),
            ConnectionEvent::Connected(io, dispatch, _hostname) => (io, dispatch)
        );

        //
        // The connection is now active.
        //

        // Drive outgoing data through the I/O task, via the IOHandle.
        io.send(ClientToServer::Pong)
            .await
            .expect("allowed to send");

        // Verify the outgoing payload was delivered through the I/O task, to
        // the callback. This completes asynchronously, so wait on the channel
        // as a signal for it to occur:
        let got = cb_rx.recv().expect("must see callback payload");
        assert_eq!(got, Bytes::from(ClientToServer::Pong));

        // Simulate incoming data.
        let data = rc_x509_proto::encode(&v1::ServerToClient {
            message: Some(v1::server_to_client::Message::Ping(v1::Ping::default())),
        });
        unsafe {
            rc_conn_recv(conn, data.as_ptr(), data.len() as u32);
        }
        let got = io
            .take_recv_stream()
            .expect("first call yields stream")
            .next()
            .await
            .expect("data must arrive");
        assert_matches!(got, Ok(ServerToClient::Ping));

        //
        // The connection is now being closed by the FFI host.
        //

        unsafe {
            rc_conn_disconnected(conn);
        }

        // Assert the disconnected lifecycle event was received.
        let got = conn_events.recv().await.unwrap();
        assert_matches!(got.event(), ConnectionEvent::Disconnected);

        // At this point, the IO handle MUST be returning an error to further
        // sends, because the I/O task MUST have stopped.
        //
        // If the I/O task is still running, the Send callback may now be
        // invalid, causing a potential UAF.
        assert_matches!(
            io.send(ClientToServer::Pong).await,
            Err(ConnectionErr::Closed)
        );

        unsafe {
            rc_conn_free(conn);
        }

        // Assert the released lifecycle event was received.
        let got = conn_events.recv().await.unwrap();
        assert_matches!(got.event(), ConnectionEvent::Release);

        // Ctx not freed via FFI because not initialised via FFI.
        ctx.shutdown();
    }

    /// A mock [`LibraryEntrypoint`] that responds to any [`Dispatch`] by
    /// returning the same payload in the [`DispatchResult`].
    #[derive(Debug)]
    struct DispatchEchoEndpoint;
    impl<IO> LibraryEntrypoint<IO> for DispatchEchoEndpoint
    where
        IO: Connection,
    {
        async fn entrypoint(
            self,
            _shutdown: ShutdownSignal,
            conn_events: impl Stream<Item = ConnectionUpdate<IO>> + Send + Sync + 'static,
        ) {
            pin_mut!(conn_events);

            while let Some(event) = conn_events.next().await {
                if let ConnectionEvent::Connected(io, dispatch, _hostname) = event.into_event() {
                    tokio::task::spawn(handle_conn(io, dispatch));
                }
            }
        }
    }

    async fn handle_conn<IO>(mut io: IO, dispatch: DispatchPublisher)
    where
        IO: Connection,
    {
        let recv = io.take_recv_stream().expect("first use of connection I/O");
        pin_mut!(recv);

        while let Some(v) = recv.next().await {
            match v {
                Ok(ServerToClient::Dispatch {
                    correlation_id,
                    payload,
                    ..
                }) => {
                    dispatch
                        .dispatch(Dispatch {
                            correlation_id,
                            payload,
                        })
                        .await
                        .expect("FFI host must consume dispatch messages");
                }
                _ => {
                    // All other payloads do nothing for this test.
                }
            }
        }
    }

    #[test]
    fn test_dispatch() {
        const CORRELATION_ID: u64 = 42;

        // A dispatch callback that records if it was called at any point.
        unsafe extern "C" fn do_dispatch(
            correlation_id: u64,
            data: *const u8,
            length: u32,
            user_data: *const c_void,
        ) -> DispatchRet {
            let got_data = unsafe { slice::from_raw_parts(data, length as _) }.to_vec();
            let got_tx = unsafe { &*(user_data as *const std::sync::mpsc::Sender<(u64, Vec<u8>)>) };

            // Signal the callback was executed.
            got_tx
                .send((correlation_id, got_data))
                .expect("must be waiting");

            DispatchRet::Success
        }

        unsafe extern "C" fn do_send(
            _data: *const u8,
            _length: u32,
            _user_data: *const c_void,
        ) -> SendRet {
            SendRet::Success
        }

        let (tx, rx) = std::sync::mpsc::channel::<(u64, Vec<u8>)>();
        let tx_ptr = Box::into_raw(Box::new(tx));

        let ctx = Box::into_raw(Ctx::new(DispatchEchoEndpoint));

        // Now the library is initialised with the mock dispatch callback,
        // configure a connection and request a dispatch.

        let conn = unsafe { rc_conn_new(&raw mut *ctx, do_dispatch, tx_ptr as _) };
        assert!(!conn.is_null());

        unsafe {
            rc_conn_send_callback(conn, do_send, ptr::null());
            rc_conn_connected(
                conn,
                ENDPOINT_HOSTNAME.as_ptr(),
                ENDPOINT_HOSTNAME.len() as u32,
            );
        }

        // The connection is configured.
        //
        // Deliver the dispatch request to the client.

        let dispatch_request = v1::DispatchRequestPayload {
            connection_id: Some(v1::ConnectionId {
                uuid_v8: vec![
                    0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d,
                    0x0e, 0x0f, 0x10,
                ]
                .into(),
            }),
            payload: Some(v1::dispatch_request_payload::Payload::MagicTunnel(
                magic_tunnel::v1::MagicTunnelRequest {
                    uri: "rc.x509.magic_tunnel.remote_config.v1.DebugService/Ping".into(),
                    request: vec![1, 2, 3, 4].into(),
                },
            )),
        };
        let encoded_dispatch_request = rc_x509_proto::encode(&dispatch_request);
        let header_wrapped = v1::ServerToClient {
            message: Some(v1::server_to_client::Message::Dispatch(
                v1::DispatchRequest {
                    correlation_id: CORRELATION_ID,
                    signature: Some(rc_x509_proto::signature::v1::DetachedSignature {
                        cert_id: vec![1, 2, 3, 4].into(),
                        signature: vec![5, 6, 7, 8].into(),
                    }),
                    encoded_dispatch_request: encoded_dispatch_request.clone(),
                },
            )),
        };
        let encoded = rc_x509_proto::encode(&header_wrapped);
        unsafe {
            rc_conn_recv(conn, encoded.as_ptr(), encoded.len() as u32);
        }

        // The library should process this dispatch request and then invoke the
        // dispatch callback:
        let (correlation_id, got_data) = rx.recv().expect("can never leak");

        // The client strips the dispatch header, yielding only the actual payload.
        assert_eq!(encoded_dispatch_request, got_data);
        assert_eq!(correlation_id, CORRELATION_ID);

        // Clean up.
        unsafe {
            rc_conn_disconnected(conn);
            rc_conn_free(conn);
            drop(Box::from_raw(tx_ptr));

            rc_free(ctx);
        }
    }

    unsafe extern "C" fn noop_dispatch(
        _correlation_id: u64,
        _data: *const u8,
        _length: u32,
        _user_data: *const c_void,
    ) -> DispatchRet {
        DispatchRet::Unknown
    }

    /// Debug builds MUST panic on an invalid state transition; release
    /// builds MUST instead return an `InvalidState` sentinel and leave the
    /// connection's state unchanged. Exercised directly against the
    /// non-`extern "C"` state methods, since panicking across an `extern
    /// "C"` ABI boundary aborts the process rather than unwinding.
    #[test]
    fn test_set_connected_invalid_state() {
        let app_name = "test";
        let version = "0.0.0";
        let ctx = unsafe {
            rc_init(
                app_name.as_ptr(),
                app_name.len() as u32,
                version.as_ptr(),
                version.len() as u32,
            )
        };
        let conn = unsafe { rc_conn_new(ctx, noop_dispatch, ptr::null()) };

        // Never configured with a send callback: invalid transition to
        // Connected.
        let conn_ref = unsafe { &mut *conn };
        let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            conn_ref
                .set_connected(EndpointHostname::try_from(ENDPOINT_HOSTNAME.to_string()).unwrap())
        }));

        if cfg!(debug_assertions) {
            assert!(result.is_err(), "expected a panic in a debug build");
        } else {
            assert_matches!(result, Ok(ConnRet::InvalidState));
        }
        assert_matches!(unsafe { &*conn }.state, State::Init);

        unsafe {
            rc_conn_free(conn);
            rc_free(ctx);
        }
    }

    /// An endpoint hostname that is not a valid DNS name MUST be rejected with
    /// the `InvalidEndpoint` sentinel, leaving the connection unchanged so the
    /// host can retry the transition.
    #[test]
    fn test_conn_connected_invalid_endpoint() {
        const INVALID_ENDPOINT_HOSTNAME: &str = "https://config.datadoghq.com";

        unsafe extern "C" fn do_send(
            _data: *const u8,
            _length: u32,
            _user_data: *const c_void,
        ) -> SendRet {
            SendRet::Unknown
        }

        let app_name = "test";
        let version = "0.0.0";
        let ctx = unsafe {
            rc_init(
                app_name.as_ptr(),
                app_name.len() as u32,
                version.as_ptr(),
                version.len() as u32,
            )
        };
        let conn = unsafe { rc_conn_new(ctx, noop_dispatch, ptr::null()) };

        let got = unsafe {
            rc_conn_send_callback(conn, do_send, ptr::null());
            rc_conn_connected(
                conn,
                INVALID_ENDPOINT_HOSTNAME.as_ptr(),
                INVALID_ENDPOINT_HOSTNAME.len() as u32,
            )
        };

        assert_matches!(got, ConnRet::InvalidEndpoint);

        // The connection MUST remain in the pre-call state, and therefore
        // still accept a subsequent (valid) call to rc_conn_connected().
        assert_matches!(unsafe { &*conn }.state, State::Configured { .. });

        let got = unsafe {
            rc_conn_connected(
                conn,
                ENDPOINT_HOSTNAME.as_ptr(),
                ENDPOINT_HOSTNAME.len() as u32,
            )
        };
        assert_matches!(got, ConnRet::Success);
        assert_matches!(unsafe { &*conn }.state, State::Connected { .. });

        unsafe {
            rc_conn_disconnected(conn);
            rc_conn_free(conn);
            rc_free(ctx);
        }
    }

    #[test]
    fn test_set_disconnected_invalid_state() {
        let app_name = "test";
        let version = "0.0.0";
        let ctx = unsafe {
            rc_init(
                app_name.as_ptr(),
                app_name.len() as u32,
                version.as_ptr(),
                version.len() as u32,
            )
        };
        let conn = unsafe { rc_conn_new(ctx, noop_dispatch, ptr::null()) };

        // Never connected: invalid transition to Disconnected.
        let conn_ref = unsafe { &mut *conn };
        let result =
            std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| conn_ref.set_disconnected()));

        if cfg!(debug_assertions) {
            assert!(result.is_err(), "expected a panic in a debug build");
        } else {
            assert_matches!(result, Ok(ConnRet::InvalidState));
        }
        assert_matches!(unsafe { &*conn }.state, State::Init);

        unsafe {
            rc_conn_free(conn);
            rc_free(ctx);
        }
    }

    #[test]
    fn test_recv_incoming_invalid_state() {
        let app_name = "test";
        let version = "0.0.0";
        let ctx = unsafe {
            rc_init(
                app_name.as_ptr(),
                app_name.len() as u32,
                version.as_ptr(),
                version.len() as u32,
            )
        };
        let conn = unsafe { rc_conn_new(ctx, noop_dispatch, ptr::null()) };

        // Never connected: recv is not valid yet.
        let conn_ref = unsafe { &*conn };
        let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            conn_ref.recv_incoming(Ok(ServerToClient::Ping))
        }));

        if cfg!(debug_assertions) {
            assert!(result.is_err(), "expected a panic in a debug build");
        } else {
            assert_matches!(result, Ok(RecvRet::InvalidState));
        }

        unsafe {
            rc_conn_free(conn);
            rc_free(ctx);
        }
    }

    #[test]
    fn test_set_send_callback_invalid_state_disconnected() {
        unsafe extern "C" fn do_send(
            _data: *const u8,
            _length: u32,
            _user_data: *const c_void,
        ) -> SendRet {
            SendRet::Success
        }

        let app_name = "test";
        let version = "0.0.0";
        let ctx = unsafe {
            rc_init(
                app_name.as_ptr(),
                app_name.len() as u32,
                version.as_ptr(),
                version.len() as u32,
            )
        };
        let conn = unsafe { rc_conn_new(ctx, noop_dispatch, ptr::null()) };

        unsafe {
            rc_conn_send_callback(conn, do_send, ptr::null());
            rc_conn_connected(
                conn,
                ENDPOINT_HOSTNAME.as_ptr(),
                ENDPOINT_HOSTNAME.len() as u32,
            );
            rc_conn_disconnected(conn);
        }

        // Disconnected is terminal: reconfiguring the send callback is
        // invalid.
        let conn_ref = unsafe { &mut *conn };
        let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            conn_ref.set_send_callback(do_send, SendCbUserData(ptr::null()))
        }));

        if cfg!(debug_assertions) {
            assert!(result.is_err(), "expected a panic in a debug build");
        } else {
            assert_matches!(result, Ok(ConnRet::InvalidState));
        }
        assert_matches!(unsafe { &*conn }.state, State::Disconnected);

        unsafe {
            rc_conn_free(conn);
            rc_free(ctx);
        }
    }

    #[test]
    fn test_free_invalid_state_connected() {
        unsafe extern "C" fn do_send(
            _data: *const u8,
            _length: u32,
            _user_data: *const c_void,
        ) -> SendRet {
            SendRet::Success
        }

        let app_name = "test";
        let version = "0.0.0";
        let ctx = unsafe {
            rc_init(
                app_name.as_ptr(),
                app_name.len() as u32,
                version.as_ptr(),
                version.len() as u32,
            )
        };
        let conn = unsafe { rc_conn_new(ctx, noop_dispatch, ptr::null()) };

        unsafe {
            rc_conn_send_callback(conn, do_send, ptr::null());
            rc_conn_connected(
                conn,
                ENDPOINT_HOSTNAME.as_ptr(),
                ENDPOINT_HOSTNAME.len() as u32,
            );
        }

        // Still connected: freeing without disconnecting first is invalid.
        // `conn` MUST remain valid and unfreed, so a caller that retries
        // after seeing InvalidState is not left with a use-after-free.
        let boxed = unsafe { Box::from_raw(conn) };
        let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| boxed.free()));

        if cfg!(debug_assertions) {
            assert!(result.is_err(), "expected a panic in a debug build");
        } else {
            let (mut boxed, ret) = result.unwrap().unwrap_err();
            assert_eq!(ret, ConnRet::InvalidState);

            // Not freed: disconnecting first and retrying succeeds against
            // the same box.
            let ret = boxed.set_disconnected();
            assert_eq!(ret, ConnRet::Success);
            assert_matches!(boxed.free(), Ok(()));
        }

        unsafe {
            rc_free(ctx);
        }
    }

    /// [`rc_conn_dispatch_error()`] delivers a [`DispatchError::HandlerExecTimeout`]
    /// on the [`DispatchPublisher`]'s recv stream, in place of a payload
    /// delivered via [`rc_conn_dispatch_result()`].
    #[tokio::test]
    async fn test_dispatch_error() {
        const CORRELATION_ID: u64 = 42;

        unsafe extern "C" fn do_dispatch(
            _correlation_id: u64,
            _data: *const u8,
            _length: u32,
            _user_data: *const c_void,
        ) -> DispatchRet {
            DispatchRet::Unknown
        }

        unsafe extern "C" fn do_send(
            _data: *const u8,
            _length: u32,
            _user_data: *const c_void,
        ) -> SendRet {
            SendRet::Success
        }

        let (tx, mut conn_events) = mpsc::channel(100);
        let mut ctx = Ctx::new(Entrypoint { events: tx });

        let conn = unsafe { rc_conn_new(&raw mut *ctx, do_dispatch, ptr::null()) };
        assert!(!conn.is_null());

        // Discard the Init event.
        conn_events.recv().await.unwrap();

        unsafe {
            rc_conn_send_callback(conn, do_send, ptr::null());
            rc_conn_connected(
                conn,
                ENDPOINT_HOSTNAME.as_ptr(),
                ENDPOINT_HOSTNAME.len() as u32,
            );
        }

        let got = conn_events.recv().await.unwrap();
        let (_io, mut dispatch) = assert_matches!(
            got.into_event(),
            ConnectionEvent::Connected(io, dispatch, _hostname) => (io, dispatch)
        );
        let mut recv = dispatch
            .take_recv_stream()
            .expect("first call yields stream");

        unsafe {
            rc_conn_dispatch_error(conn, CORRELATION_ID, DispatchHostError::HandlerExecTimeout);
        }

        let got = recv.next().await.expect("must have queued response");
        assert_eq!(got.correlation_id, CorrelationId::new(CORRELATION_ID));
        assert_matches!(got.result, Err(DispatchError::HandlerExecTimeout));

        unsafe {
            rc_conn_disconnected(conn);
            rc_conn_free(conn);
        }

        // Assert lifecycle events were received (disconnected + released).
        let got = conn_events.recv().await.unwrap();
        assert_matches!(got.event(), ConnectionEvent::Disconnected);
        let got = conn_events.recv().await.unwrap();
        assert_matches!(got.event(), ConnectionEvent::Release);

        ctx.shutdown();
    }

    #[cfg(not(miri))]
    proptest! {
        /// Every generated [`DispatchHostError`] maps to a corresponding
        /// [`DispatchError`] variant.
        #[test]
        fn prop_dispatch_host_error_conversion(host_error in any::<DispatchHostError>()) {
            let converted = DispatchError::from(host_error);

            prop_assert!(matches!(converted, DispatchError::HandlerExecTimeout));
        }
    }
}
