//! The same typed reconnect errors end ordinary and consumer-completed recovery.
use crate::model::{
    BackendSessionFailure, EntryOperationFailure, FailureClass, Operation, Transience,
};
use crate::storage::{BackendConnectError, StorageRoleFailure};
use crate::traversal::{ScanSetupError, TraversalTerminalFailure};

fn retryable(error: &BackendSessionFailure) -> bool {
    matches!(
        error.class(),
        FailureClass::Connectivity | FailureClass::Timeout | FailureClass::Throttled
    ) && error.transience() != Transience::Permanent
}

pub(super) fn permanent_connect_failure(
    error: &BackendConnectError,
) -> Option<BackendSessionFailure> {
    if let Some(cause) = error.session_failure() {
        return (!retryable(cause)).then(|| cause.clone());
    }
    let (class, reason) = if error.is_not_compiled() {
        (
            FailureClass::Unsupported,
            "reconnect backend is unavailable",
        )
    } else {
        (
            FailureClass::Protocol,
            "backend reconnect returned no retry classification",
        )
    };
    Some(
        BackendSessionFailure::new(Operation::Connect, class, Transience::Permanent, reason)
            .unwrap_or_else(|_| unreachable!("static reconnect diagnostic")),
    )
}

pub(super) fn setup_failure(error: ScanSetupError) -> TraversalTerminalFailure {
    let class = match error {
        ScanSetupError::Configuration(reason) => {
            return TraversalTerminalFailure::Configuration(reason);
        }
        ScanSetupError::Capability(_) => FailureClass::Unsupported,
        ScanSetupError::Roles(_) => FailureClass::Protocol,
        ScanSetupError::InvalidDeadline => FailureClass::InvalidInput,
    };
    TraversalTerminalFailure::Session(
        BackendSessionFailure::new(Operation::Connect, class, Transience::Permanent, error)
            .unwrap_or_else(|_| unreachable!("bounded scan setup diagnostic")),
    )
}

#[derive(Debug, thiserror::Error)]
#[error("entry verification failed during traversal recovery")]
struct ProbeEntry(#[source] EntryOperationFailure);

pub(super) fn permanent_probe_failure(reason: StorageRoleFailure) -> Option<BackendSessionFailure> {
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
    (!retryable(&failure)).then_some(failure)
}
