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

//! wasm-bindgen host adapter for the Remote Config X509 client.
//!
//! This crate embeds [`rc_x509_client`] in a `wasm32-unknown-unknown` module
//! driven by a JavaScript host, replacing both the C FFI layer of
//! `rc-x509-ffi` and the WASI-threads requirements of the previous
//! proof-of-concept wasm build: the module contains no OS threads, and every
//! task runs on the JS event loop.
//!
//! # Host contract
//!
//! The JavaScript host owns the websocket transport and the Magic Tunnel
//! dispatch handlers, mirroring the Go host (`ffi-hosts/go/rcx509`) and the
//! C FFI contract (`include/libdd_rc.h`), but with typed wasm-bindgen
//! functions instead of C callbacks:
//!
//! ```text
//! JS host                                     wasm module
//! ───────                                     ───────────
//! new RcX509Client(app, ver,                  Main::new(app_info,
//!             onSend, onDispatch)   ───────►               WasmCapabilities)
//! ws.onopen    ─ client.onOpen(hostname) ─►  ConnectionEvent::Connected
//! ws.onmessage ─ client.onFrame(bytes) ───►  rc_conn_recv equivalent
//! ws.onclose   ─ client.onClosed() ───────►  ConnectionEvent::Disconnected
//!                                              outgoing frames ──► onSend(bytes)
//!                                              dispatch requests ─► onDispatch(cid, bytes)
//!                                              dispatch responses ◄─ Promise resolution
//! ```
//!
//! * `onSend(frame: Uint8Array)` is called for every outgoing protobuf
//!   `ClientToServer` frame; the host writes it to the websocket as a binary
//!   message. It must not block.
//! * `onDispatch(correlationId: number, request: Uint8Array)` receives the
//!   protobuf `DispatchRequestPayload` bytes (whose signature the client
//!   library has already verified); it returns a `Promise` resolving to the
//!   protobuf `DispatchResponsePayload` bytes, or rejecting to report a
//!   handler error.
//!
//! # Capability backends
//!
//! Task spawning, sleeping and clock reads all run on the JS event loop (see
//! [`capabilities`]): `spawn_local` for tasks, `setTimeout` for sleeps, and
//! `Date.now()` for time.
//!
//! This crate only supports `wasm32-unknown-unknown`: it is empty (and a
//! trivial build) on every other target.

#![cfg(target_arch = "wasm32")]

mod capabilities;
mod client;
mod io;
mod logs;

pub use client::RcX509Client;
pub use io::WasmIo;

/// Component-Model export surface: the `datadog:x509/client` interface from
/// `wit/rc-x509.wit`. Compiled for wasm32-wasip2 with the `component` cargo
/// feature; the wasm-bindgen adapter above stays the interface of the
/// wasm32-unknown-unknown build. Layout and constraints follow the
/// libdatadog remote-config component POC (libdatadog worktree ban-wit).
#[cfg(feature = "component")]
mod component {
    mod bindings {
        use super::ComponentApi;

        wit_bindgen::generate!({
            path: "wit",
            with: {
                "wasi:random/random@0.2.0": generate,
                "wasi:clocks/monotonic-clock@0.2.0": generate,
                "wasi:io/poll@0.2.0": generate,
            },
        });
        export!(ComponentApi);
    }

    use bindings::exports::datadog::x509::client as wit;

    /// W0 spike: prove the pipeline (wasip2 component build, WASI-only import
    /// check, jco transpile, host call). The real client wiring — the pump
    /// executor and the full inverted event protocol — lands in W1.
    struct ComponentApi;

    impl wit::Guest for ComponentApi {
        fn create(options: wit::Options) -> u32 {
            // Reported through tracing on the wasm-bindgen build; for the
            // component spike the guest stays silent (no subscriber here).
            let _ = (options.app_name, options.app_version);
            1
        }
    }
}
