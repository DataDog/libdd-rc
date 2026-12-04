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

//! Golden tests for the wasm adapter, run headless in Node via
//! `wasm-bindgen-test`.
//!
//! These execute the same client library code as the native suites — with
//! the JS event loop as the executor — proving the module runs end-to-end
//! on `wasm32-unknown-unknown` with no WASI threads, no WASI syscalls and
//! no OS threads.

#![cfg(target_arch = "wasm32")]

use std::cell::RefCell;
use std::rc::Rc;

use js_sys::{Promise, Uint8Array};
use wasm_bindgen::{JsCast, JsValue};
use wasm_bindgen_test::wasm_bindgen_test;

use rc_x509_proto::protocol::v1::ClientToServer;
use rc_x509_proto::protocol::v1::client_to_server::Message as OutgoingMessage;
use rc_x509_wasm::RcX509Client;

/// A "websocket": collects outgoing frames and exposes the JS callbacks the
/// host would provide.
#[derive(Clone, Default)]
struct MockHost {
    sent: Rc<RefCell<Vec<Vec<u8>>>>,
}

impl MockHost {
    fn on_send_fn(&self) -> js_sys::Function {
        let sent = self.sent.clone();
        // A JS function calling into our collected frames.
        let closure = wasm_bindgen::closure::Closure::wrap(Box::new(move |frame: Uint8Array| {
            sent.borrow_mut().push(frame.to_vec());
        })
            as Box<dyn FnMut(Uint8Array)>);
        closure.into_js_value().unchecked_into()
    }

    fn on_dispatch_fn() -> js_sys::Function {
        // A dispatch handler that never gets invoked in these tests (no
        // signed dispatch payloads can be produced without the test CA);
        // resolve an empty response if it ever is.
        let closure = wasm_bindgen::closure::Closure::wrap(Box::new(
            move |_correlation_id: f64, _request: Uint8Array| Promise::resolve(&JsValue::UNDEFINED),
        )
            as Box<dyn FnMut(f64, Uint8Array) -> Promise>);
        closure.into_js_value().unchecked_into()
    }
}

/// Yield to the JS event loop, letting spawned client tasks run.
async fn tick() {
    let _ =
        wasm_bindgen_futures::JsFuture::from(js_sys::Promise::resolve(&JsValue::UNDEFINED)).await;
}

/// Wait (bounded) until `cond` holds, ticking the event loop between checks.
async fn wait_until(cond: impl Fn() -> bool) -> bool {
    for _ in 0..100 {
        if cond() {
            return true;
        }
        tick().await;
    }
    cond()
}

#[wasm_bindgen_test]
async fn client_sends_hello_when_connected() {
    let host = MockHost::default();

    let client = RcX509Client::new(
        "rc-x509-wasm-test",
        "0.1.0",
        host.on_send_fn(),
        MockHost::on_dispatch_fn(),
    )
    .expect("client construction");

    // Open the "websocket".
    client
        .on_open("config.datadoghq.com")
        .expect("connection opens");

    // The client library handshakes: the first outgoing frame is a
    // ClientHello.
    assert!(
        wait_until(|| !host.sent.borrow().is_empty()).await,
        "no frame sent after connecting"
    );
    let frame = host.sent.borrow()[0].clone();
    let msg: ClientToServer = rc_x509_proto::decode(frame.as_ref()).expect("valid protobuf");

    let hello = match msg.message {
        Some(OutgoingMessage::ClientHello(v)) => v,
        other => panic!("expected ClientHello, got: {other:?}"),
    };
    assert_eq!(hello.app_name, "rc-x509-wasm-test");
    assert_eq!(hello.app_version, "0.1.0");

    // Close the session and shut down.
    client.on_closed();
    client.shutdown();
}

#[wasm_bindgen_test]
async fn frames_before_connect_are_rejected() {
    let host = MockHost::default();
    let client = RcX509Client::new(
        "rc-x509-wasm-test",
        "0.1.0",
        host.on_send_fn(),
        MockHost::on_dispatch_fn(),
    )
    .expect("client construction");

    // on_frame before on_open is a host contract violation (the FFI layer
    // panics in debug builds; the wasm adapter reports a JS error).
    let err = client.on_frame(&[0u8, 1, 2]);
    assert!(err.is_err(), "frames must be rejected while not connected");

    // A frame with garbage protobuf must also be rejected when connected,
    // without disturbing the client (decoding errors are delivered to the
    // library, which decides they are non-fatal for unknown messages).
    client.on_open("config.datadoghq.com").unwrap();
    // 3 bytes cannot form a valid ServerToClient message.
    client.on_frame(&[0xff, 0xff, 0xff]).unwrap();

    client.on_closed();
    client.shutdown();
}
