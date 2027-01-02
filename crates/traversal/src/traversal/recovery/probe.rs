//! One bounded reconnect/target probe runs alongside safe draining of the old attempt.
use std::sync::Arc;
use std::time::Duration;

use tokio::sync::oneshot;
use tokio::time::sleep;
use tokio_util::task::AbortOnDropHandle;

use super::{Ready, RecoveryCounters, TraversalReconnect, TraversalRecoveryState, Window};
use crate::model::{
    BackendSessionFailure, EntryOperationFailure, FailureClass, MetadataCapabilities, Transience,
};
use crate::storage::{Storage, StorageRoleFailure};
use crate::traversal::scan::{RecoveryTarget, RetainedOperation};
use crate::traversal::{ScanFailureSignal, TraversalRequest, TraversalTerminalFailure};

pub(super) struct Probe {
    pub(super) window: Arc<Window>,
    pub(super) result: oneshot::Receiver<Option<Ready>>,
    _task: AbortOnDropHandle<()>,
}

pub(super) struct ProbeContext {
    pub(super) counters: Arc<RecoveryCounters>,
    pub(super) window: Arc<Window>,
    pub(super) target: Option<RecoveryTarget>,
    pub(super) operation_timeout: Option<Duration>,
    pub(super) reconnect: TraversalReconnect,
    pub(super) request: TraversalRequest,
}

impl ProbeContext {
    pub(super) fn spawn(self) -> Probe {
        let window = self.window.clone();
        let (send, result) = oneshot::channel();
        let task = tokio::spawn(async move {
            let ready = self.run().await;
            if ready.is_some() && self.window.budget.try_complete() {
                self.counters.recovered();
                self.window
                    .state
                    .send_replace(TraversalRecoveryState::Running {
                        recoveries: self.counters.snapshot().successful_recoveries,
                    });
                let _ = send.send(ready);
            } else {
                let _ = self.window.exhaust(&self.request.cancel);
                let _ = send.send(None);
            }
        });
        Probe {
            window,
            result,
            _task: AbortOnDropHandle::new(task),
        }
    }

    async fn run(&self) -> Option<Ready> {
        let mut attempt = 0_u64;
        loop {
            attempt = attempt.saturating_add(1);
            if !self.window.report_attempt(attempt) {
                return None;
            }
            tokio::select! {
                biased;
                () = self.request.cancel.cancelled() => return None,
                () = self.window.budget.exhausted() => return None,
                () = sleep(Duration::from_millis(25)) => {},
            }
            self.counters.attempt();
            if !self.window.report_attempt(attempt) {
                return None;
            }
            let mut connect = RetainedOperation::new((self.reconnect)());
            let storage = tokio::select! {
                biased;
                () = self.request.cancel.cancelled() => return None,
                () = self.window.budget.exhausted() => return None,
                result = connect.wait() => result,
            };
            let Ok(storage) = storage else { continue };
            let Ok((source, guard)) = ScanFailureSignal::source(&storage, self.operation_timeout)
            else {
                continue;
            };
            // Never probe an inadmissible connection. The probe itself may update the
            // role's capability cache, so seal the replay policy before publishing success.
            let admit = || {
                source
                    .validate_metadata(&self.request)
                    .inspect_err(|error| {
                        self.window
                            .budget
                            .refuse(TraversalTerminalFailure::Configuration(*error))
                    })
                    .ok()
            };
            let before = admit()?;
            if self.verify(&storage, &guard, before.capabilities).await? {
                let admission = admit()?;
                return Some(Ready {
                    source,
                    signal: guard,
                    admission,
                });
            }
        }
    }

    async fn verify(
        &self,
        storage: &Storage,
        guard: &ScanFailureSignal,
        capabilities: MetadataCapabilities,
    ) -> Option<bool> {
        let Some(mut target) = self.target.clone() else {
            return Some(false);
        };
        target.apply_capabilities(capabilities);
        guard.watch_recovery(target.clone(), self.window.budget.clone());
        let result = tokio::select! {
            biased;
            () = self.request.cancel.cancelled() => return None,
            () = self.window.budget.exhausted() => return None,
            result = target.probe(storage, guard, self.request.cancel.child_token()) => result,
        };
        match result {
            Ok(verified) => {
                Some(verified && guard.failure().is_none() && !self.window.budget.is_exhausted())
            }
            Err(error) => {
                let reason = guard
                    .mixed_metadata_failure()
                    .map(|(cause, _)| cause)
                    .or_else(|| guard.failure().and_then(|failure| failure.source))
                    .unwrap_or(error);
                let failure = probe_failure(reason);
                if retryable(&failure) {
                    return Some(false);
                }
                self.window
                    .budget
                    .refuse(TraversalTerminalFailure::Session(failure));
                None
            }
        }
    }
}

fn retryable(error: &BackendSessionFailure) -> bool {
    matches!(
        error.class(),
        FailureClass::Connectivity | FailureClass::Timeout | FailureClass::Throttled
    ) && error.transience() != Transience::Permanent
}

#[derive(Debug, thiserror::Error)]
#[error("entry verification failed during traversal recovery")]
struct ProbeEntry(#[source] EntryOperationFailure);

fn probe_failure(reason: StorageRoleFailure) -> BackendSessionFailure {
    match reason {
        StorageRoleFailure::Session(error) => error,
        StorageRoleFailure::Entry(error) => BackendSessionFailure::new(
            error.operation(),
            error.class(),
            error.transience(),
            ProbeEntry(error),
        )
        .unwrap_or_else(|_| unreachable!("static recovery diagnostic")),
    }
}
