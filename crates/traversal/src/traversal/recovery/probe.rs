//! One bounded reconnect/target probe runs alongside safe draining of the old attempt.
use std::sync::Arc;
use std::time::Duration;

use tokio::sync::oneshot;
use tokio::time::sleep;
use tokio_util::task::AbortOnDropHandle;

use super::failure::{permanent_connect_failure, permanent_probe_failure, setup_failure};
use super::{Ready, RecoveryCounters, TraversalReconnect, TraversalRecoveryState, Window};
use crate::model::MetadataCapabilities;
use crate::storage::{BackendConnectError, Storage};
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
        while !self.window.budget.is_exhausted() && !self.request.cancel.is_cancelled() {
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
            match self.verify_connection(storage).await {
                Ok(Some(ready)) => return Some(ready),
                Ok(None) => continue,
                Err(reason) => {
                    self.window.budget.refuse(reason);
                    return None;
                }
            }
        }
        None
    }

    async fn verify_connection(
        &self,
        connected: Result<Storage, BackendConnectError>,
    ) -> Result<Option<Ready>, TraversalTerminalFailure> {
        let storage = match connected {
            Ok(storage) => storage,
            Err(error) => {
                return match permanent_connect_failure(&error) {
                    Some(failure) => Err(TraversalTerminalFailure::Session(failure)),
                    None => Ok(None),
                };
            }
        };
        let (source, guard) =
            ScanFailureSignal::source(&storage, self.operation_timeout).map_err(setup_failure)?;
        // Never probe an inadmissible connection. A successful probe can also
        // change cached capabilities, so seal the replay policy afterwards.
        let admit = || {
            source
                .validate_metadata(&self.request)
                .map_err(TraversalTerminalFailure::Configuration)
        };
        if !self.verify(&storage, &guard, admit()?.capabilities).await? {
            return Ok(None);
        }
        Ok(Some(Ready {
            admission: admit()?,
            source,
            signal: guard,
        }))
    }

    async fn verify(
        &self,
        storage: &Storage,
        guard: &ScanFailureSignal,
        capabilities: MetadataCapabilities,
    ) -> Result<bool, TraversalTerminalFailure> {
        let Some(mut target) = self.target.clone() else {
            return Ok(false);
        };
        target.apply_capabilities(capabilities);
        guard.watch_recovery(target.clone(), self.window.budget.clone());
        let result = tokio::select! {
            biased;
            () = self.request.cancel.cancelled() => return Ok(false),
            () = self.window.budget.exhausted() => return Ok(false),
            result = target.probe(storage, guard, self.request.cancel.child_token()) => result,
        };
        match result {
            Ok(verified) => {
                Ok(verified && guard.failure().is_none() && !self.window.budget.is_exhausted())
            }
            Err(error) => {
                let refusal = guard
                    .mixed_metadata_failure()
                    .and_then(|(cause, _)| permanent_probe_failure(cause))
                    .or_else(|| {
                        let cause = guard.failure().and_then(|failure| failure.source);
                        permanent_probe_failure(cause.unwrap_or(error))
                    });
                match refusal {
                    Some(failure) => Err(TraversalTerminalFailure::Session(failure)),
                    None => Ok(false),
                }
            }
        }
    }
}
