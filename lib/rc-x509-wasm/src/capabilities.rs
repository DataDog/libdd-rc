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

//! JS-event-loop-backed capability implementations for wasm.
//!
//! This is the wasm counterpart of the native capability bundle:
//!
//! | Capability | Implementation |
//! |---|---|
//! | sleep | a `Promise` resolved by the platform's `setTimeout` |
//! | clock | `js_sys::Date::now()` (the JS host wall clock) |
//! | spawn | `wasm_bindgen_futures::spawn_local`, abortable + joinable |
//! | spawn_blocking | runs at the next event-loop turn — only correct for non-blocking closures |
//!
//! There are no OS threads and no blocking entry points: `block_on` does not
//! exist on this platform, and every long-running piece of work is an async
//! task polled by the JS event loop.

use std::cell::RefCell;
use std::future::Future;
use std::rc::Rc;
use std::time::Duration;

use futures::FutureExt;
use futures::channel::oneshot;
use futures::future::{AbortHandle, Abortable, Aborted, RemoteHandle};
use wasm_bindgen::{JsCast, JsValue, prelude::Closure};

use libdd_capabilities::executor::{BlockingTaskHandle, ExecutorCapability, TaskHandle};
use libdd_capabilities::maybe_send::{MaybeSend, MaybeSync};
use libdd_capabilities::spawn::SpawnError;
use libdd_capabilities::{ClockCapability, Instant, SleepCapability};

/// Capability bundle backed by the JS event loop.
#[derive(Clone, Debug, Default)]
pub struct WasmCapabilities;

impl SleepCapability for WasmCapabilities {
    fn new() -> Self {
        Self
    }

    fn sleep(&self, duration: Duration) -> impl Future<Output = ()> + MaybeSend + MaybeSync {
        // Clamp to the setTimeout argument range; longer waits (only ever
        // retry backoffs today) saturate rather than wrap.
        let ms = u32::try_from(duration.as_millis().min(u32::MAX as u128)).unwrap_or(u32::MAX);
        sleep_promise(ms)
    }
}

impl ClockCapability for WasmCapabilities {
    fn new() -> Self {
        Self
    }

    fn now(&self) -> Instant {
        // Date::now is milliseconds since the Unix epoch; Instant here is
        // an opaque monotonic-enough count over that epoch.
        let ms = js_sys::Date::now();
        Instant::from_nanos((ms.max(0.0) as u64).saturating_mul(1_000_000))
    }
}

/// A future that completes after `ms` milliseconds of event-loop time.
///
/// Uses the platform's global `setTimeout` (present in browsers and Node).
/// If `setTimeout` is unavailable the future completes immediately: a
/// missing timer platform means the host is not a JS runtime, and every
/// subsequent operation would fail anyway.
async fn sleep_promise(ms: u32) {
    let (tx, rx) = oneshot::channel::<()>();
    let tx = Rc::new(RefCell::new(Some(tx)));

    let on_tick = Closure::once_into_js(move || {
        if let Some(tx) = tx.borrow_mut().take() {
            let _ = tx.send(());
        }
    });

    if call_set_timeout(&on_tick, ms) {
        let _ = rx.await;
    }
}

/// Invoke the global `setTimeout(callback, ms)`; false if unavailable.
fn call_set_timeout(callback: &JsValue, ms: u32) -> bool {
    let global = js_sys::global();
    match js_sys::Reflect::get(&global, &JsValue::from_str("setTimeout"))
        .ok()
        .and_then(|v| v.dyn_into::<js_sys::Function>().ok())
    {
        Some(set_timeout) => set_timeout
            .call2(&global, callback, &JsValue::from_f64(f64::from(ms)))
            .is_ok(),
        None => false,
    }
}

/// Abort-on-drop handle to a spawned async task.
#[derive(Debug)]
pub struct WasmTaskHandle {
    abort: AbortHandle,
    join: Option<RemoteHandle<Result<(), Aborted>>>,
}

impl WasmTaskHandle {
    fn abort_inner(&self) {
        self.abort.abort();
    }
}

impl Drop for WasmTaskHandle {
    fn drop(&mut self) {
        self.abort_inner();
    }
}

impl TaskHandle for WasmTaskHandle {
    fn abort(&self) {
        self.abort_inner();
    }

    async fn join(mut self) -> Result<(), SpawnError> {
        match self.join.take() {
            Some(handle) => match handle.await {
                Ok(()) => Ok(()),
                Err(_aborted) => Err(SpawnError::new("task was aborted")),
            },
            None => Err(SpawnError::new("task handle already joined")),
        }
    }
}

/// Abort-on-drop handle to a spawned "blocking" task.
///
/// On wasm there is no blocking pool: the closure runs on the event loop at
/// the next turn.
#[derive(Debug)]
pub struct WasmBlockingTaskHandle<T> {
    abort: AbortHandle,
    join: Option<RemoteHandle<Result<T, Aborted>>>,
}

impl<T> WasmBlockingTaskHandle<T> {
    fn abort_inner(&self) {
        self.abort.abort();
    }
}

impl<T> Drop for WasmBlockingTaskHandle<T> {
    fn drop(&mut self) {
        self.abort_inner();
    }
}

impl<T: MaybeSend + 'static> BlockingTaskHandle<T> for WasmBlockingTaskHandle<T> {
    fn abort(&self) {
        self.abort_inner();
    }

    async fn join(mut self) -> Result<T, SpawnError> {
        match self.join.take() {
            Some(handle) => match handle.await {
                Ok(v) => Ok(v),
                Err(_aborted) => Err(SpawnError::new("task was aborted")),
            },
            None => Err(SpawnError::new("task handle already joined")),
        }
    }
}

impl ExecutorCapability for WasmCapabilities {
    type Handle = WasmTaskHandle;

    fn new() -> Self {
        Self
    }

    fn spawn<F>(&self, task: F) -> Self::Handle
    where
        F: Future<Output = ()> + MaybeSend + 'static,
    {
        let (abort, abort_reg) = AbortHandle::new_pair();
        let (remote, join) = Abortable::new(task, abort_reg).remote_handle();
        wasm_bindgen_futures::spawn_local(remote);
        WasmTaskHandle {
            abort,
            join: Some(join),
        }
    }

    fn spawn_blocking<F, T>(&self, task: F) -> impl BlockingTaskHandle<T>
    where
        F: FnOnce() -> T + MaybeSend + 'static,
        T: MaybeSend + 'static,
    {
        // wasm has no blocking pool. The closure runs on the event loop at
        // the next turn: correct only for closures that return promptly.
        // Nothing in this adapter calls this; the method exists to satisfy
        // the capability trait used by the native (threaded) backends.
        let (abort, abort_reg) = AbortHandle::new_pair();
        let (remote, join) = Abortable::new(async move { task() }, abort_reg).remote_handle();
        wasm_bindgen_futures::spawn_local(remote);
        WasmBlockingTaskHandle {
            abort,
            join: Some(join),
        }
    }
}
