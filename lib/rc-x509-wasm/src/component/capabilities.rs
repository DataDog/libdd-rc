// Copyright 2026-Present Datadog, Inc. https://www.datadoghq.com/
// SPDX-License-Identifier: Apache-2.0

//! The capability bundle for the Component-Model build: sleeps become
//! host-armed timer events, the clock is the standard-library monotonic
//! clock (WASI-backed on wasm32-wasip2), and task spawning parks futures in
//! the pump's task set.

use std::future::Future;
use std::time::{Duration, Instant as StdInstant};

use futures::{FutureExt, channel::oneshot};
use libdd_capabilities::executor::{BlockingTaskHandle, ExecutorCapability};
use libdd_capabilities::spawn::SpawnError;
use libdd_capabilities::{ClockCapability, Instant, MaybeSend, SleepCapability};
use std::sync::OnceLock;

use crate::component::executor::{ComponentTaskHandle, pump};
use crate::component::shared::{PendingCompletion, PendingEvent, Shared};

/// The per-instance capability bundle driving `Main<V, C>`.
///
/// `new()` builds a self-contained (empty) state, so `create` constructs one
/// per instance and hands the same `Shared` to the instance's WIT surface.
#[derive(Clone, Debug)]
pub(super) struct ComponentCapabilities {
    shared: Shared,
}

impl ComponentCapabilities {
    pub(super) fn shared(&self) -> &Shared {
        &self.shared
    }
}

impl SleepCapability for ComponentCapabilities {
    fn new() -> Self {
        Self {
            shared: Shared::new(),
        }
    }

    fn sleep(&self, duration: Duration) -> impl Future<Output = ()> + MaybeSend {
        let milliseconds = u64::try_from(duration.as_millis()).unwrap_or(u64::MAX);
        let id = self.shared.alloc_op_id();
        let (tx, rx) = oneshot::channel::<()>();
        self.shared
            .register_completion(id, PendingCompletion::Sleep(tx));
        self.shared.queue(PendingEvent::Sleep { id, milliseconds });

        // A dropped sender means the host cancelled or the whole task was
        // dropped: treat it as elapsed so retry loops cannot wedge.
        rx.map(|_| ())
    }
}

impl ClockCapability for ComponentCapabilities {
    fn new() -> Self {
        Self {
            shared: Shared::new(),
        }
    }

    fn now(&self) -> Instant {
        // std::time::Instant works on wasm32-wasip2 (WASI-backed), so no
        // host event is needed for the clock.
        static EPOCH: OnceLock<StdInstant> = OnceLock::new();
        let start = EPOCH.get_or_init(StdInstant::now);
        let nanos = u64::try_from(start.elapsed().as_nanos()).unwrap_or(u64::MAX);
        Instant::from_nanos(nanos)
    }
}

impl ExecutorCapability for ComponentCapabilities {
    type Handle = ComponentTaskHandle;

    fn new() -> Self {
        Self {
            shared: Shared::new(),
        }
    }

    fn spawn<F>(&self, task: F) -> Self::Handle
    where
        F: Future<Output = ()> + MaybeSend + 'static,
    {
        self.shared.spawn_handle(task)
    }

    fn spawn_blocking<F, T>(&self, task: F) -> impl BlockingTaskHandle<T>
    where
        F: FnOnce() -> T + MaybeSend + 'static,
        T: MaybeSend + 'static,
    {
        // wasm32-wasip2 is single-threaded: the closure runs at the next
        // pump pass. This adapter never calls spawn_blocking (it is a
        // native-only concept in the FFI layer); the implementation exists
        // for trait completeness.
        let (tx, rx) = oneshot::channel::<Result<T, SpawnError>>();
        let _join = self.shared.spawn_handle(async move {
            // Cannot report a panic across the oneshot cleanly: the task
            // wrapper catches nothing, matching the FFI layer's abort
            // semantics (panic = the whole guest aborts).
            let _ = tx.send(Ok(task()));
        });
        ComponentBlockingTaskHandle { rx }
    }
}

/// The spawn_blocking handle (unused by this adapter; see above).
struct ComponentBlockingTaskHandle<T> {
    rx: oneshot::Receiver<Result<T, SpawnError>>,
}

impl<T> BlockingTaskHandle<T> for ComponentBlockingTaskHandle<T> {
    fn abort(&self) {
        // Not reachable: this adapter never spawns blocking tasks.
    }

    async fn join(self) -> Result<T, SpawnError> {
        match self.rx.await {
            Ok(Ok(v)) => Ok(v),
            Ok(Err(e)) => Err(e),
            // The task was dropped (instance shutdown) before running.
            Err(_) => Err(SpawnError::new("blocking task dropped")),
        }
    }
}
