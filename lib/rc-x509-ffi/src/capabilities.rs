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

//! Native capability implementations for the FFI layer.
//!
//! A minimal tokio-backed bundle covering exactly what the client library
//! needs (sleep, clock, executor), without dragging the full native
//! capability bundle (and its HTTP networking dependency) into this crate.

use std::future::Future;
use std::sync::{Arc, OnceLock};
use std::time::{Duration, Instant as StdInstant};

use tokio::runtime::Handle;
use tokio::task::JoinHandle;

use libdd_capabilities::executor::{BlockingTaskHandle, ExecutorCapability, TaskHandle};
use libdd_capabilities::maybe_send::{MaybeSend, MaybeSync};
use libdd_capabilities::spawn::SpawnError;
use libdd_capabilities::{ClockCapability, Instant, SleepCapability};

/// The capability bundle used by this crate's FFI layer.
///
/// Native / wasip1: tokio-backed. A future wasm32-unknown-unknown backend
/// swaps this alias (and [`HostBlockingTask`]) for event-loop-backed
/// implementations, leaving the connection lifecycle code unchanged.
pub(crate) type HostCapabilities = NativeClientCapabilities;

/// The blocking task handle type produced by [`HostCapabilities`].
pub(crate) type HostBlockingTask<T> = NativeBlockingTaskHandle<T>;

/// Tokio-backed capabilities for the native FFI layer: `tokio::time` sleep, a
/// `std::time::Instant`-based clock, and task spawning onto a tokio runtime.
#[derive(Clone, Debug, Default)]
pub(crate) struct NativeClientCapabilities {
    executor: NativeExecutor,
}

impl NativeClientCapabilities {
    /// Bind to an explicit tokio runtime handle.
    ///
    /// The FFI `Ctx` builds a dedicated runtime on its worker thread and
    /// hands a clone of these capabilities to every connection it creates,
    /// so their blocking tasks (I/O and dispatch delivery) run on that
    /// runtime's blocking pool.
    pub(crate) fn from_handle(handle: tokio::runtime::Handle) -> Self {
        Self {
            executor: NativeExecutor::from_handle(handle),
        }
    }
}

impl SleepCapability for NativeClientCapabilities {
    fn new() -> Self {
        Self::default()
    }

    fn sleep(&self, duration: Duration) -> impl Future<Output = ()> + MaybeSend + MaybeSync {
        tokio::time::sleep(duration)
    }
}

impl ClockCapability for NativeClientCapabilities {
    fn new() -> Self {
        Self::default()
    }

    fn now(&self) -> Instant {
        static EPOCH: OnceLock<StdInstant> = OnceLock::new();
        let start = EPOCH.get_or_init(StdInstant::now);
        // u64 nanoseconds cover ~584 years; saturate rather than wrap.
        Instant::from_nanos(start.elapsed().as_nanos().try_into().unwrap_or(u64::MAX))
    }
}

// Refining the trait's `impl BlockingTaskHandle<T>` return to the concrete
// handle type: the connection state machine stores these handles in fields,
// which requires naming the type.
#[allow(refining_impl_trait)]
impl ExecutorCapability for NativeClientCapabilities {
    type Handle = NativeTaskHandle;

    fn new() -> Self {
        Self::default()
    }

    fn spawn<F>(&self, task: F) -> Self::Handle
    where
        F: Future<Output = ()> + MaybeSend + 'static,
    {
        self.executor.spawn(task)
    }

    fn spawn_blocking<F, T>(&self, task: F) -> NativeBlockingTaskHandle<T>
    where
        F: FnOnce() -> T + MaybeSend + 'static,
        T: MaybeSend + 'static,
    {
        self.executor.spawn_blocking(task)
    }
}

/// A lazily-bound handle to the ambient tokio runtime.
#[derive(Clone, Debug, Default)]
struct NativeExecutor {
    handle: Arc<OnceLock<Handle>>,
}

impl NativeExecutor {
    fn runtime(&self) -> &Handle {
        self.handle.get_or_init(Handle::current)
    }

    /// Bind to an explicit runtime handle.
    fn from_handle(handle: Handle) -> Self {
        let cell = OnceLock::new();
        // `set` cannot fail on a fresh cell.
        cell.set(handle).ok();
        Self {
            handle: Arc::new(cell),
        }
    }
}

#[allow(refining_impl_trait)] // see NativeClientCapabilities impl above
impl ExecutorCapability for NativeExecutor {
    type Handle = NativeTaskHandle;

    fn new() -> Self {
        Self::default()
    }

    fn spawn<F>(&self, task: F) -> Self::Handle
    where
        F: Future<Output = ()> + MaybeSend + 'static,
    {
        NativeTaskHandle {
            inner: Some(self.runtime().spawn(task)),
        }
    }

    fn spawn_blocking<F, T>(&self, task: F) -> NativeBlockingTaskHandle<T>
    where
        F: FnOnce() -> T + MaybeSend + 'static,
        T: MaybeSend + 'static,
    {
        NativeBlockingTaskHandle {
            inner: Some(self.runtime().spawn_blocking(task)),
        }
    }
}

/// Abort-on-drop handle to a spawned async task.
#[derive(Debug)]
pub(crate) struct NativeTaskHandle {
    inner: Option<JoinHandle<()>>,
}

impl NativeTaskHandle {
    fn abort_inner(&self) {
        if let Some(inner) = &self.inner {
            inner.abort();
        }
    }
}

impl Drop for NativeTaskHandle {
    fn drop(&mut self) {
        self.abort_inner();
    }
}

impl TaskHandle for NativeTaskHandle {
    fn abort(&self) {
        self.abort_inner();
    }

    async fn join(mut self) -> Result<(), SpawnError> {
        match self.inner.take() {
            Some(inner) => match inner.await {
                Ok(()) => Ok(()),
                Err(e) => Err(SpawnError::new(e.to_string())),
            },
            None => Err(SpawnError::new("task handle already joined")),
        }
    }
}

/// Abort-on-drop handle to a spawned blocking task and its return value.
#[derive(Debug)]
pub(crate) struct NativeBlockingTaskHandle<T> {
    inner: Option<JoinHandle<T>>,
}

impl<T> NativeBlockingTaskHandle<T> {
    fn abort_inner(&self) {
        if let Some(inner) = &self.inner {
            inner.abort();
        }
    }
}

impl<T> Drop for NativeBlockingTaskHandle<T> {
    fn drop(&mut self) {
        self.abort_inner();
    }
}

impl<T: MaybeSend + 'static> BlockingTaskHandle<T> for NativeBlockingTaskHandle<T> {
    fn abort(&self) {
        self.abort_inner();
    }

    async fn join(mut self) -> Result<T, SpawnError> {
        match self.inner.take() {
            Some(inner) => match inner.await {
                Ok(v) => Ok(v),
                Err(e) => Err(SpawnError::new(e.to_string())),
            },
            None => Err(SpawnError::new("task handle already joined")),
        }
    }
}
