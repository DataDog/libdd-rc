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

//! Tokio-backed capability implementations for tests, fuzzing and the test
//! client harness.
//!
//! These mirror the native capability implementations without pulling the
//! heavyweight native bundle (HTTP networking, etc.) into every test binary.

use std::future::Future;
use std::sync::{Arc, OnceLock};
use std::time::Duration;
use tokio::time::Instant as TokioInstant;

use tokio::runtime::Handle;
use tokio::task::JoinHandle;

use libdd_capabilities::executor::{BlockingTaskHandle, ExecutorCapability, TaskHandle};
use libdd_capabilities::maybe_send::{MaybeSend, MaybeSync};
use libdd_capabilities::spawn::SpawnError;
use libdd_capabilities::{ClockCapability, Instant, SleepCapability};

/// A bundle of tokio-backed capabilities: `tokio::time` sleep, a
/// `tokio::time::Instant`-based clock (so tests can virtualise time with
/// `tokio::time::pause` / `advance`), and spawning onto the ambient tokio
/// runtime.
///
/// Must be used from within a tokio runtime context (e.g. `#[tokio::test]`).
#[derive(Clone, Debug, Default)]
pub struct TestCapabilities {
    /// The clock epoch, fixed on the first `now()` call. Shared between
    /// clones so a client and its connections report durations from a common
    /// origin, but per-instance so parallel tests with separate runtimes do
    /// not contaminate each other.
    epoch: Arc<OnceLock<TokioInstant>>,
}

impl TestCapabilities {
    /// The ambient tokio runtime of the calling context.
    fn ambient() -> Handle {
        Handle::current()
    }

    /// The clock epoch of this capability instance.
    fn epoch(&self) -> TokioInstant {
        *self.epoch.get_or_init(TokioInstant::now)
    }
}

impl SleepCapability for TestCapabilities {
    fn new() -> Self {
        Self::default()
    }

    fn sleep(&self, duration: Duration) -> impl Future<Output = ()> + MaybeSend + MaybeSync {
        tokio::time::sleep(duration)
    }
}

impl ClockCapability for TestCapabilities {
    fn new() -> Self {
        Self::default()
    }

    fn now(&self) -> Instant {
        // u64 nanoseconds cover ~584 years; saturate rather than wrap.
        Instant::from_nanos(
            self.epoch()
                .elapsed()
                .as_nanos()
                .try_into()
                .unwrap_or(u64::MAX),
        )
    }
}

/// Abort-on-drop handle to a spawned async task.
#[derive(Debug)]
pub struct TestTaskHandle {
    inner: Option<JoinHandle<()>>,
}

impl TestTaskHandle {
    fn abort_inner(&self) {
        if let Some(inner) = &self.inner {
            inner.abort();
        }
    }
}

impl Drop for TestTaskHandle {
    fn drop(&mut self) {
        self.abort_inner();
    }
}

impl TaskHandle for TestTaskHandle {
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
pub struct TestBlockingTaskHandle<T> {
    inner: Option<JoinHandle<T>>,
}

impl<T> TestBlockingTaskHandle<T> {
    fn abort_inner(&self) {
        if let Some(inner) = &self.inner {
            inner.abort();
        }
    }
}

impl<T> Drop for TestBlockingTaskHandle<T> {
    fn drop(&mut self) {
        self.abort_inner();
    }
}

impl<T: MaybeSend + 'static> BlockingTaskHandle<T> for TestBlockingTaskHandle<T> {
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

impl ExecutorCapability for TestCapabilities {
    type Handle = TestTaskHandle;

    fn new() -> Self {
        Self::default()
    }

    fn spawn<F>(&self, task: F) -> Self::Handle
    where
        F: Future<Output = ()> + MaybeSend + 'static,
    {
        TestTaskHandle {
            inner: Some(Self::ambient().spawn(task)),
        }
    }

    fn spawn_blocking<F, T>(&self, task: F) -> impl BlockingTaskHandle<T>
    where
        F: FnOnce() -> T + MaybeSend + 'static,
        T: MaybeSend + 'static,
    {
        TestBlockingTaskHandle {
            inner: Some(Self::ambient().spawn_blocking(task)),
        }
    }
}
