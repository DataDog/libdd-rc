// Copyright 2026-Present Datadog, Inc. https://www.datadoghq.com/
// SPDX-License-Identifier: Apache-2.0

//! The pump executor: a single-threaded task set polled to a fixed point at
//! the end of every host call.
//!
//! `wasm32-wasip2` has no JS event loop to schedule onto (unlike the
//! wasm-bindgen build's `spawn_local`), and the WIT interface cannot be
//! async (wasmtime-dotnet has no component API yet; see the WIT file's
//! header). So [`ExecutorCapability::spawn`] parks futures in a guest-side
//! task set, and every exported function ends with [`pump`]: poll each task
//! with a real waker, loop until nothing progresses, then return. Tasks
//! waiting on host completions (timers, dispatch responses) stay pending and
//! advance on the next host call.

use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::task::{Context, Poll, Waker};

use futures::channel::oneshot;
use futures::task::{ArcWake, waker};
use libdd_capabilities::executor::TaskHandle;
use libdd_capabilities::spawn::SpawnError;

use crate::component::shared::Shared;

/// The outcome of one pumped task, delivered to its join handle.
pub(super) type TaskOutcome = Result<(), SpawnError>;

/// A task handle: aborts the task on drop, joinable through the receiver
/// installed at spawn time.
pub struct ComponentTaskHandle {
    shared: Shared,
    index: usize,
    done: Option<oneshot::Receiver<TaskOutcome>>,
}

impl Drop for ComponentTaskHandle {
    fn drop(&mut self) {
        // Abort-on-drop: the pump removes the task at its next pass. A join
        // consumed `done` and defused this via `std::mem::forget`-like
        // consumption (see join).
        if self.done.is_some() {
            self.shared.set_abort(self.index);
        }
    }
}

impl TaskHandle for ComponentTaskHandle {
    fn abort(&self) {
        self.shared.set_abort(self.index);
    }

    async fn join(mut self) -> Result<(), SpawnError> {
        let done = self.done.take().expect("join called twice on one handle");
        // `done` is taken, so Drop will not abort the task while we wait.
        match done.await {
            Ok(outcome) => outcome,
            // The slot was dropped without a report (should not happen).
            Err(_) => Err(SpawnError::new("task dropped without outcome")),
        }
    }
}

/// The wake flag shared by every waker handed out during one pump: any wake
/// counts as progress and triggers another pass.
struct WakeFlag(AtomicBool);

impl ArcWake for WakeFlag {
    fn wake(self: Arc<Self>) {
        self.0.store(true, Ordering::Relaxed);
    }
    fn wake_by_ref(flag: &Arc<Self>) {
        flag.0.store(true, Ordering::Relaxed);
    }
}

/// Poll every task to a fixed point.
///
/// "Progress" is any task completing, or any waker firing during a pass
/// (channel sends inside one task wake others — e.g. the entrypoint
/// publishing a connection event wakes the connection actor). A hard pass
/// bound guards against pathological busy-loop futures.
pub(super) fn pump(shared: &Shared) {
    let flag = Arc::new(WakeFlag(AtomicBool::new(false)));
    let waker: Waker = waker(flag.clone());
    let mut cx = Context::from_waker(&waker);

    let mut passes: usize = 0;
    'fixed_point: loop {
        flag.0.store(false, Ordering::Relaxed);
        let mut any_ready = false;

        let len = shared.task_count();
        for index in 0..len {
            // Take the future out while not holding the borrow, so polling
            // may re-enter the shared state (queue events, resolve
            // completions) without aliasing RefCell borrows.
            let mut fut = shared.take_fut(index);
            let Some(task_fut) = fut.as_mut() else {
                // Slot empty: the task already completed or was aborted.
                continue;
            };

            if shared.task_aborted(index) {
                // Never poll again; report the abort to the join handle.
                shared.task_done(index, Err(SpawnError::new("task aborted")));
                continue;
            }

            match task_fut.as_mut().poll(&mut cx) {
                Poll::Ready(()) => {
                    shared.task_done(index, Ok(()));
                    any_ready = true;
                }
                Poll::Pending => {
                    // Put it back for the next pass or host call. `take_fut`
                    // cleared the slot, so aborted tasks cannot resurrect.
                    let task_fut = fut.take().expect("polled from Some");
                    shared.put_fut(index, task_fut);
                }
            }
        }

        passes += 1;
        if !any_ready && !flag.0.load(Ordering::Relaxed) {
            break 'fixed_point;
        }
        const MAX_PASSES: usize = 10_000;
        if passes >= MAX_PASSES {
            tracing::warn!(
                passes,
                "pump hit the pass bound; deferring to the next call"
            );
            break 'fixed_point;
        }
    }
}

impl Shared {
    /// Spawn one task and return its (abort-on-drop, joinable) handle.
    pub(super) fn spawn_handle(
        &self,
        fut: impl Future<Output = ()> + 'static,
    ) -> ComponentTaskHandle {
        let (index, done_rx) = self.spawn_task(Box::pin(fut));
        ComponentTaskHandle {
            shared: self.clone(),
            index,
            done: Some(done_rx),
        }
    }
}
