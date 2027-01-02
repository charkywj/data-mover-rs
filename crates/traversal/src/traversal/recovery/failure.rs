//! The same typed reconnect errors end ordinary and consumer-completed recovery.
use crate::model::{
    BackendSessionFailure, EntryOperationFailure, FailureClass, Operation, Transience,
};
use crate::storage::{BackendConnectError, StorageRoleFailure};
use crate::traversal::scan::retryable_probe;
use crate::traversal::{ScanSetupError, TraversalTerminalFailure};

#[derive(Debug, thiserror::Error)]
#[error("{reason}")]
struct ConnectRefusal {
    reason: &'static str,
    #[source]
    error: BackendConnectError,
}

pub(super) fn permanent_connect_failure(
    error: BackendConnectError,
) -> Option<BackendSessionFailure> {
    if let Some(cause) = error.session_failure() {
        return (!retryable_probe(cause.class(), cause.transience())).then(|| cause.clone());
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
        BackendSessionFailure::new(
            Operation::Connect,
            class,
            Transience::Permanent,
            ConnectRefusal { reason, error },
        )
        .unwrap_or_else(|_| unreachable!("static reconnect diagnostic")),
    )
}

#[derive(Debug, thiserror::Error)]
#[error("replacement connection cannot provide traversal roles")]
struct ProbeSetup(#[source] ScanSetupError);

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
        BackendSessionFailure::new(
            Operation::Connect,
            class,
            Transience::Permanent,
            ProbeSetup(error),
        )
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
    (!retryable_probe(failure.class(), failure.transience())).then_some(failure)
}

#[cfg(test)]
mod tests {
    use std::error::Error;

    use super::*;
    use crate::model::BackendKind;
    use crate::storage::{Capability, CapabilityUnavailable};

    #[test]
    fn unclassified_connection_errors_keep_a_redacted_typed_source() {
        for (cause, class) in [
            (
                BackendConnectError::new(BackendKind::Cifs, "private"),
                FailureClass::Protocol,
            ),
            (
                BackendConnectError::not_compiled(BackendKind::Cifs),
                FailureClass::Unsupported,
            ),
        ] {
            let failure = permanent_connect_failure(cause.clone());
            assert!(matches!(failure, Some(e)
                if e.class() == class && !e.diagnostic().contains("private")
                && e.source().and_then(|source| source.downcast_ref::<BackendConnectError>()) == Some(&cause)));
        }
    }

    #[test]
    fn replacement_setup_keeps_the_missing_role_in_the_error_chain() {
        let missing = CapabilityUnavailable::missing_role(Capability::Namespace);
        let failure = setup_failure(ScanSetupError::Capability(missing));
        assert!(matches!(failure, TraversalTerminalFailure::Session(e)
            if e.class() == FailureClass::Unsupported
            && e.source().is_some_and(|s| s.is::<ScanSetupError>())));
    }
}
