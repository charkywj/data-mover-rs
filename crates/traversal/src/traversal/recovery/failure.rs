//! The same typed reconnect errors end ordinary and consumer-completed recovery.
use crate::model::{BackendSessionFailure, FailureClass, Operation, Transience};
use crate::storage::{BackendConnectError, StorageRoleFailure};
use crate::traversal::scan::{non_retryable_probe_failure, retryable_probe};
use crate::traversal::{ScanFailureSignal, ScanSetupError, TraversalTerminalFailure};

#[derive(Debug, thiserror::Error)]
#[error("{reason}")]
struct ConnectRefusal {
    reason: &'static str,
    #[source]
    error: BackendConnectError,
}

pub(super) fn non_retryable_connect_failure(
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

pub(super) fn scan_refusal(
    signal: &ScanFailureSignal,
    source: Option<StorageRoleFailure>,
) -> Option<TraversalTerminalFailure> {
    signal
        .mixed_refusal()
        .and_then(non_retryable_probe_failure)
        .or_else(|| source.and_then(non_retryable_probe_failure))
        .map(TraversalTerminalFailure::Session)
}

#[cfg(test)]
mod tests {
    use std::error::Error;

    use super::*;
    use crate::storage::{Capability, CapabilityUnavailable};

    #[test]
    fn replacement_setup_keeps_the_missing_role_in_the_error_chain() {
        let missing = CapabilityUnavailable::missing_role(Capability::Namespace);
        let failure = setup_failure(ScanSetupError::Capability(missing));
        assert!(matches!(failure, TraversalTerminalFailure::Session(e)
            if e.class() == FailureClass::Unsupported
            && e.source().is_some_and(<dyn Error>::is::<ScanSetupError>)));
    }
}
