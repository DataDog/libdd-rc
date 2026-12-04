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

/// Tokio-backed capabilities for the native FFI layer: `tokio::time` sleep, a
/// `std::time::Instant`-based clock, and task spawning onto the ambient tokio
/// runtime.
///
/// The runtime handle is captured lazily on first spawn: the FFI `Ctx`
/// constructs its capabilities outside any runtime, and the client entrypoint
/// spawns its tasks from within the Ctx's dedicated runtime thread, where the
/// ambient handle resolves to that runtime.
#[derive(Clone, Debug, Default)]
pub(crate) struct NativeClientCapabilities {
    executor: NativeExecutor,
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

    fn spawn_blocking<F, T>(&self, task: F) -> impl BlockingTaskHandle<T>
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
}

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

    fn spawn_blocking<F, T>(&self, task: F) -> impl BlockingTaskHandle<T>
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
