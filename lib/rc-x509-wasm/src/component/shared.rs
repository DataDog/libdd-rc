// Copyright 2026-Present Datadog, Inc. https://www.datadoghq.com/
// SPDX-License-Identifier: Apache-2.0

//! The per-instance shared state connecting the WIT surface, the pump
//! executor and the capability implementations.
//!
//! One `Shared` exists per client instance (created by `create`). Everything
//! is single-threaded — the component runs on the host's call thread — so a
//! `RefCell` is fine as long as no borrow is held across a task poll (the
//! pump's take/put discipline guarantees that).

use std::cell::RefCell;
use std::collections::HashMap;
use std::future::Future;
use std::pin::Pin;
use std::rc::Rc;

use futures::channel::oneshot;
use libdd_capabilities::spawn::SpawnError;

use crate::component::executor::TaskOutcome;

/// Work the guest wants the host to perform, in the internal representation
/// (converted to the WIT `host-event` when `events` drains).
pub(super) enum PendingEvent {
    /// Fire an encoded ClientToServer frame over the websocket.
    Send(Vec<u8>),
    /// Arm a timer; resolve via the registered sleep completion.
    Sleep { id: u32, milliseconds: u64 },
    /// Abort a previously emitted operation.
    Cancel(u32),
    /// Handle a signature-verified DispatchRequestPayload; resolve via the
    /// registered dispatch completion.
    Dispatch {
        id: u32,
        correlation_id: u64,
        payload: Vec<u8>,
    },
    /// A session's handshake completed, with its connection ID.
    Connected(String),
}

/// A pending operation waiting for the host's `complete` call.
pub(super) enum PendingCompletion {
    Sleep(oneshot::Sender<()>),
    Dispatch(oneshot::Sender<Result<Vec<u8>, String>>),
}

/// One task in the pump's set.
pub(crate) struct TaskSlot {
    pub(super) fut: Option<Pin<Box<dyn Future<Output = ()>>>>,
    pub(super) abort: bool,
    pub(super) done: Option<oneshot::Sender<TaskOutcome>>,
}

struct SharedState {
    events: Vec<PendingEvent>,
    completions: HashMap<u32, PendingCompletion>,
    next_op_id: u32,
    tasks: Vec<TaskSlot>,
}

/// The state shared between one instance, its capabilities and its tasks.
#[derive(Clone)]
pub(crate) struct Shared(Rc<RefCell<SharedState>>);

// Opaque: the internals (task futures) are not inspectable.
impl std::fmt::Debug for Shared {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Shared").finish_non_exhaustive()
    }
}

impl Shared {
    pub(super) fn new() -> Self {
        Shared(Rc::new(RefCell::new(SharedState {
            events: Vec::new(),
            completions: HashMap::new(),
            next_op_id: 1,
            tasks: Vec::new(),
        })))
    }

    // -- events -------------------------------------------------------------

    pub(super) fn queue(&self, event: PendingEvent) {
        self.with_state(|state| state.events.push(event));
    }

    pub(super) fn drain_events(&self) -> Vec<PendingEvent> {
        self.with_state(|state| std::mem::take(&mut state.events))
    }

    // -- operation ids + completions -----------------------------------------

    pub(super) fn alloc_op_id(&self) -> u32 {
        self.with_state(|state| {
            let id = state.next_op_id;
            state.next_op_id += 1;
            id
        })
    }

    pub(super) fn register_completion(&self, id: u32, completion: PendingCompletion) {
        self.with_state(|state| state.completions.insert(id, completion));
    }

    /// Resolve one sleep. Returns false for unknown ids (ignored — the guest
    /// may have cancelled or dropped the task meanwhile).
    pub(super) fn complete_sleep(&self, id: u32) -> bool {
        self.with_state(|state| match state.completions.remove(&id) {
            Some(PendingCompletion::Sleep(tx)) => {
                let _ = tx.send(());
                true
            }
            _ => false,
        })
    }

    pub(super) fn complete_dispatch(&self, id: u32, result: Result<Vec<u8>, String>) -> bool {
        self.with_state(|state| match state.completions.remove(&id) {
            Some(PendingCompletion::Dispatch(tx)) => {
                let _ = tx.send(result);
                true
            }
            _ => false,
        })
    }

    // -- task set ------------------------------------------------------------

    /// Spawn one task, returning its slot index and join receiver.
    pub(super) fn spawn_task(
        &self,
        fut: Pin<Box<dyn Future<Output = ()>>>,
    ) -> (usize, oneshot::Receiver<TaskOutcome>) {
        let (done_tx, done_rx) = oneshot::channel();
        let index = self.with_state(|state| {
            state.tasks.push(TaskSlot {
                fut: Some(fut),
                abort: false,
                done: Some(done_tx),
            });
            state.tasks.len() - 1
        });
        (index, done_rx)
    }

    pub(super) fn task_count(&self) -> usize {
        self.with_state(|state| state.tasks.len())
    }

    pub(super) fn take_fut(&self, index: usize) -> Option<Pin<Box<dyn Future<Output = ()>>>> {
        self.with_state(|state| state.tasks.get_mut(index).and_then(|slot| slot.fut.take()))
    }

    pub(super) fn put_fut(&self, index: usize, fut: Pin<Box<dyn Future<Output = ()>>>) {
        self.with_state(|state| {
            if let Some(slot) = state.tasks.get_mut(index) {
                slot.fut = Some(fut);
            }
        });
    }

    pub(super) fn task_aborted(&self, index: usize) -> bool {
        self.with_state(|state| state.tasks.get(index).is_some_and(|slot| slot.abort))
    }

    pub(super) fn set_abort(&self, index: usize) {
        self.with_state(|state| {
            if let Some(slot) = state.tasks.get_mut(index) {
                slot.abort = true;
            }
        });
    }

    /// Resolve a task's join sender and clear its slot.
    pub(super) fn task_done(&self, index: usize, outcome: TaskOutcome) {
        self.with_state(|state| {
            if let Some(slot) = state.tasks.get_mut(index) {
                slot.fut = None;
                if let Some(done) = slot.done.take() {
                    let _ = done.send(outcome);
                }
            }
        });
    }

    /// Drop everything (instance shutdown): resolve all join handles so a
    /// host-held handle cannot hang, and abandon pending events/completions.
    pub(super) fn drop_all(&self) {
        self.with_state(|state| {
            for slot in &mut state.tasks {
                if let Some(done) = slot.done.take() {
                    let _ = done.send(Err(SpawnError::new("instance dropped")));
                }
            }
            state.tasks.clear();
            state.events.clear();
            state.completions.clear();
        });
    }

    /// Run `f` with the state borrowed mutably. Never hold a borrow across
    /// a task poll (the pump's take/put discipline ensures that).
    fn with_state<R>(&self, f: impl FnOnce(&mut SharedState) -> R) -> R {
        f(&mut *self.0.borrow_mut())
    }
}
