//! One wall-clock deadline from first fault detection through original-read verification.

use std::sync::Arc;

use parking_lot::Mutex;
use tokio::sync::Notify;
use tokio::time::{Instant, sleep_until};

use super::retryable_probe;
use crate::model::{BackendSessionFailure, EntryOperationFailure};
use crate::storage::StorageRoleFailure;
use crate::traversal::TraversalTerminalFailure;

#[derive(Clone)]
pub(in crate::traversal) struct RecoveryBudget(Arc<Shared>);

struct Shared {
    state: Mutex<State>,
    changed: Notify,
}

#[derive(Clone)]
enum State {
    Active(Instant),
    Completed,
    Exhausted,
    Refused(TraversalTerminalFailure),
}

impl RecoveryBudget {
    pub(in crate::traversal) fn new(
        deadline: Instant,
        refusal: Option<TraversalTerminalFailure>,
    ) -> Self {
        // The original response precedes the recovery clock. A zero window
        // rules out reconnecting but cannot erase an already known refusal.
        let initial = refusal.map_or(State::Active(deadline), State::Refused);
        Self(Arc::new(Shared {
            state: Mutex::new(initial),
            changed: Notify::new(),
        }))
    }

    pub(in crate::traversal) fn try_complete(&self) -> bool {
        let mut state = self.0.state.lock();
        if !matches!(*state, State::Active(deadline) if Instant::now() < deadline) {
            return false;
        }
        *state = State::Completed;
        drop(state);
        self.0.changed.notify_waiters();
        true
    }

    // A probe runs concurrently with the old attempt draining its output.
    // Both must see the same terminal cause, even when the output is blocked.
    pub(in crate::traversal) fn refuse(&self, error: TraversalTerminalFailure) {
        let mut state = self.0.state.lock();
        if matches!(*state, State::Active(deadline) if Instant::now() < deadline) {
            *state = State::Refused(error);
        }
        drop(state);
        self.0.changed.notify_waiters();
    }

    pub(in crate::traversal) fn refusal(&self) -> Option<TraversalTerminalFailure> {
        match &*self.0.state.lock() {
            State::Refused(error) => Some(error.clone()),
            _ => None,
        }
    }

    pub(in crate::traversal) fn exhaust(&self) {
        let mut state = self.0.state.lock();
        if matches!(*state, State::Active(_)) {
            *state = State::Exhausted;
        }
        drop(state);
        self.0.changed.notify_waiters();
    }

    pub(in crate::traversal) fn is_exhausted(&self) -> bool {
        match *self.0.state.lock() {
            State::Active(deadline) => Instant::now() >= deadline,
            State::Completed => false,
            State::Exhausted | State::Refused(_) => true,
        }
    }

    pub(in crate::traversal) async fn exhausted(&self) {
        loop {
            let changed = self.0.changed.notified();
            tokio::pin!(changed);
            changed.as_mut().enable();
            let state = self.0.state.lock().clone();
            match state {
                State::Active(deadline) if Instant::now() < deadline => {
                    tokio::select! {
                        () = sleep_until(deadline) => {},
                        () = &mut changed => {},
                    }
                }
                State::Completed => changed.await,
                State::Active(_) | State::Exhausted | State::Refused(_) => return,
            }
        }
    }
}

#[derive(Debug, thiserror::Error)]
#[error("entry verification failed during traversal recovery")]
struct ProbeEntry(#[source] EntryOperationFailure);

pub(in crate::traversal) fn non_retryable_probe_failure(
    reason: StorageRoleFailure,
) -> Option<BackendSessionFailure> {
    let failure = match reason {
        StorageRoleFailure::Session(error) => error,
        StorageRoleFailure::Entry(error) => BackendSessionFailure::new(
            error.operation(),
            error.class(),
            error.transience(),
            ProbeEntry(error),
        )
        .unwrap_or_else(|_| unreachable!("static recovery diagnostic")),
    };
    (!retryable_probe(failure.class(), failure.transience())).then_some(failure)
}
