# FFI Interface

This module defines a C compatible API for use as an FFI interface to the X509
client library.

All I/O performed by the client library is delegated to the host runtime which
is responsible for creating a connection to the RC backend, informing the client
library of connection lifecycle events (e.g. disconnects) while brokering data
received from and sent to the RC backend through this FFI interface.

### C Header

The C header for this interface, [`include/libdd_rc.h`], is generated from this
crate by cbindgen and ships with it. A copy also ships in the Go module at
`ffi-hosts/go/internal/libddrcffi/libdd_rc.h`. After changing the interface,
regenerate both from the repository root and commit the result:

```sh
cargo run -p rc-x509-ffi-header
```

CI verifies that the committed headers match the interface.

[`include/libdd_rc.h`]: include/libdd_rc.h

### FFI Isolation

This FFI crate is isolated from the rest of the client library; it is designed
to be a thin layer that "bridges" the unsafe FFI interface into the rest of the
system in order to simplify the integration code and FFI ownership semantics,
and therefore minimise bug risk.

All interaction with the non-FFI parts of the library are bridged through
channels:

  * Payloads are delivered through the FFI layer to the host application via a
    dedicated thread invoking the dispatch callback, which consumes dispatch
    requests from the client library and returns responses to it over a pair of
    per-[`Ctx`] channels.

  * Connection lifecycle events ([`ConnectionEvent`]) pass through a per-[`Ctx`]
    channel, which the client library [`entrypoint`] consumes to react to
    FFI-driven connection state changes.

  * Each connection initialised and marked as ready to perform I/O by the FFI
    interface ([`FFIConnection`]) has it's own [`IOHandle`], through which
    payloads are exchanged with the FFI layer, and in turn, FFI host.

[`DispatchStream`]: rc_x509_client::dispatch::DispatchStream

## Example Usage

An example using the FFI interface from rust:

```rust
use std::{ptr, ffi::c_void};
use rc_x509_ffi::*;

// Initialise the library Ctx and obtain a handle to this library instance.
let app_name = "my-app";
let version = "1.0.0";
let ctx = unsafe {
    rc_init(
        app_name.as_ptr(),
        app_name.len() as u32,
        version.as_ptr(),
        version.len() as u32,
    )
};

// Define a callback that will receive the validated messages for your
// application on this connection.
unsafe extern "C" fn do_dispatch(
    _correlation_id: u64,
    _data: *const u8,
    _length: u32,
    _user_data: *const c_void,
) -> DispatchRet {
    // Copy and enqueue the message for processing in your application here.
    DispatchRet::Unknown
}

// Initialising a new connection, referencing the message dispatch callback.
let conn = unsafe { rc_conn_new(ctx, do_dispatch, ptr::null()) };

// Configure the callback the library uses to ask the FFI host to forward data
// to the RC server.
//
// The "user_data" pointer is set by the caller, and provided to all subsequent
// callback invocations.
unsafe extern "C" fn do_send(
  _data: *const u8,
  _length: u32,
  _user_data: *const c_void
) -> SendRet {
  // Host sends data using native sockets here.
	SendRet::Success
}
unsafe { rc_conn_send_callback(conn, do_send, ptr::null()) };

// Mark the connection as available, providing the DNS address of the Datadog
// datacenter this connection was established to.
let endpoint_hostname = "config.datadoghq.com";
unsafe {
    rc_conn_connected(
        conn,
        endpoint_hostname.as_ptr(),
        endpoint_hostname.len() as u32,
    )
};

//
// At this point, I/O is allowed to flow in either direction.
//

// Clean up:
unsafe { rc_conn_disconnected(conn) };
unsafe { rc_conn_free(conn) };
unsafe { rc_free(ctx) };
```
