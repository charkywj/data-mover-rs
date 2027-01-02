//! One bounded reconnect/target probe runs alongside safe draining of the old attempt.
use std::sync::Arc;
use std::time::Duration;

use tokio::sync::oneshot;
use tokio::time::sleep;
use tokio_util::task::AbortOnDropHandle;

use super::{Ready, RecoveryCounters, TraversalReconnect, TraversalRecoveryState, Window};
use crate::model::MetadataCapabilities;
use crate::storage::Storage;
use crate::traversal::scan::{RecoveryTarget, RetainedOperation};
use crate::traversal::{ScanFailureSignal, TraversalRequest};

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
            self.window
                .state
                .send_replace(TraversalRecoveryState::Recovering {
                    first_failure: self.window.first.clone(),
                    attempt,
                });
            tokio::select! {
                biased;
                () = self.request.cancel.cancelled() => return None,
                () = self.window.budget.exhausted() => return None,
                () = sleep(Duration::from_millis(25)) => {},
            }
            self.counters.attempt();
            self.window.state.send_modify(|_| {});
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
                    .inspect_err(|error| self.window.budget.refuse(*error))
                    .ok()
            };
            let before = admit()?;
            if self.verify(&storage, &guard, before.capabilities).await {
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
    ) -> bool {
        let Some(mut target) = self.target.clone() else {
            return false;
        };
        target.apply_capabilities(capabilities);
        guard.watch_recovery(target.clone(), self.window.budget.clone());
        let verified = tokio::select! {
            biased;
            () = self.request.cancel.cancelled() => return false,
            () = self.window.budget.exhausted() => return false,
            result = target.probe(storage, guard, self.request.cancel.child_token()) => result,
        };
        verified && guard.failure().is_none() && !self.window.budget.is_exhausted()
    }
}
