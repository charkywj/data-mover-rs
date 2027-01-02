//! Private CIFS connection, policy negotiation, and role composition.

use std::error::Error;
use std::io::{Error as IoError, ErrorKind};
use std::num::NonZeroUsize;

use super::protocol::CifsRootError;
use crate::model::{
    BackendIdentity, BackendKind, BackendSessionFailure, FailureClass, Operation, Transience,
};
use crate::storage::{
    BackendConnectError, CifsBackendConfig, CifsGuestPolicy, CifsSigningPolicy, Storage, endpoint,
};
use crate::transfer_concurrency::TransferConcurrency;

/// NTLM requires a nonempty name even when the caller opts into server guest mapping.
const ANONYMOUS_PLACEHOLDER_USER: &str = "anonymous";

pub async fn connect_backend(config: CifsBackendConfig) -> Result<Storage, BackendConnectError> {
    // Derive identity before network I/O so malformed endpoints fail fast.
    let identity = endpoint::smb(&config.server, &config.share, config.root.as_deref())
        .map_err(|error| BackendConnectError::new(BackendKind::Cifs, error))?;
    let signing = match config.signing_policy {
        CifsSigningPolicy::Required => smb_domain::SigningPolicy::Required,
        CifsSigningPolicy::WhenRequired => smb_domain::SigningPolicy::WhenRequired,
    };
    let guest = match config.guest_policy {
        CifsGuestPolicy::Deny => smb_domain::GuestPolicy::Deny,
        CifsGuestPolicy::AllowUnsigned => smb_domain::GuestPolicy::AllowUnsigned,
    };
    let username =
        if config.username.is_empty() && config.guest_policy == CifsGuestPolicy::AllowUnsigned {
            ANONYMOUS_PLACEHOLDER_USER.to_owned()
        } else {
            config.username
        };
    let client = smb_domain::Client::with_policies(signing, guest);
    let target = smb_domain::ShareTarget::new(&config.server, &config.share)
        .map_err(|error| BackendConnectError::new(BackendKind::Cifs, error))?;
    let share = client
        .connect_share(
            &target,
            smb_domain::Credentials::ntlm(username, config.password),
        )
        .await
        .map_err(smb_connect_error)?;
    if config.ensure_dir
        && let Some(root) = config.root.as_deref()
    {
        super::ensure_root(&share, root)
            .await
            .map_err(root_connect_error)?;
    }
    create_cifs_role_storage(share, config.root, identity)
        .await
        .map_err(|error| BackendConnectError::new(BackendKind::Cifs, error))
}

#[derive(Debug, thiserror::Error)]
#[error("CIFS connection failed")]
struct SmbConnectError<E>(#[source] E);

fn smb_connect_error(error: smb_domain::Error) -> BackendConnectError {
    // The SDK's connection-loss list omits local routing failures. Inspect
    // only raw socket errors, never an uncertain mutation or server status.
    let io = match &error {
        smb_domain::Error::IoError(io) => Some(io),
        smb_domain::Error::TransportError(t) => {
            t.source().and_then(|e| e.downcast_ref::<IoError>())
        }
        _ => None,
    };
    let classification = match io.map(IoError::kind) {
        Some(
            ErrorKind::NetworkUnreachable
            | ErrorKind::HostUnreachable
            | ErrorKind::NetworkDown
            | ErrorKind::AddrNotAvailable,
        ) if !error.outcome_unknown() => (FailureClass::Connectivity, Transience::Transient),
        Some(ErrorKind::PermissionDenied) => {
            (FailureClass::PermissionDenied, Transience::Permanent)
        }
        _ => super::source::smb_error_class(&error, Operation::Connect),
    };
    connection_failure(classification.0, classification.1, error)
}

fn connection_failure(
    class: FailureClass,
    transience: Transience,
    cause: impl std::error::Error + Send + Sync + 'static,
) -> BackendConnectError {
    let failure = BackendSessionFailure::new(
        Operation::Connect,
        class,
        transience,
        SmbConnectError(cause),
    )
    .unwrap_or_else(|_| unreachable!("static CIFS connection diagnostic"));
    BackendConnectError::from_roles(BackendKind::Cifs, &failure)
}

fn root_connect_error(error: CifsRootError) -> BackendConnectError {
    match error {
        CifsRootError::Protocol(cause) => smb_connect_error(cause),
        CifsRootError::NotADirectory(_) => {
            connection_failure(FailureClass::Conflict, Transience::Permanent, error)
        }
    }
}

/// Bind the validated root and probe whether this session can use file identities.
async fn create_cifs_role_storage(
    share: smb_domain::Share,
    root: Option<String>,
    identity: BackendIdentity,
) -> std::result::Result<Storage, Box<dyn std::error::Error>> {
    // The root's first entry, listed and opened once, decides whether this session may use file
    // ids as identity; see `protocol::probe_identity_mode`. Never fails the connect.
    let use_file_ids = super::probe_identity_mode(&share, root.as_deref()).await;
    let concurrency =
        TransferConcurrency::from_env(BackendKind::Cifs, TransferConcurrency::defaults(8, 8))?;
    super::connect(
        share,
        root,
        identity,
        NonZeroUsize::new(concurrency.read()).ok_or("invalid CIFS read depth")?,
        NonZeroUsize::new(concurrency.write()).ok_or("invalid CIFS write depth")?,
        use_file_ids,
    )
}

#[cfg(test)]
mod connect_failure_tests {
    use super::*;

    #[test]
    fn account_refusals_not_enumerated_by_the_sdk_preserve_their_status() {
        for status in [0xc000_0071, 0xc000_0072, 0xc000_0193, 0xc000_0224] {
            let error = smb_connect_error(smb_domain::Error::UnexpectedMessageStatus(status));
            assert!(matches!(error.session_failure(), Some(e)
                if e.class() == FailureClass::Authentication && e.transience() == Transience::Permanent
                && matches!(e.source().and_then(|s| s.downcast_ref::<smb_domain::Error>()),
                    Some(smb_domain::Error::UnexpectedMessageStatus(code)) if *code == status)));
        }
    }

    #[test]
    fn socket_route_failures_during_share_setup_are_retryable() {
        for kind in [
            ErrorKind::NetworkUnreachable,
            ErrorKind::HostUnreachable,
            ErrorKind::NetworkDown,
            ErrorKind::AddrNotAvailable,
        ] {
            let error = smb_domain::Error::TransportError(IoError::from(kind).into());
            let error = smb_connect_error(error);
            assert!(matches!(error.session_failure(), Some(e)
                if e.class() == FailureClass::Connectivity && e.transience() == Transience::Transient));
        }
        let error = smb_connect_error(smb_domain::Error::IoError(IoError::from(
            ErrorKind::InvalidData,
        )));
        assert!(matches!(error.session_failure(), Some(e) if e.class() == FailureClass::Protocol));
    }

    #[test]
    fn root_type_conflict_is_not_an_unclassified_protocol_error() {
        let error = root_connect_error(CifsRootError::NotADirectory("private".into()));
        assert!(!error.to_string().contains("private"));
        assert!(matches!(error.session_failure(), Some(e)
            if e.operation() == Operation::Connect && e.class() == FailureClass::Conflict
            && e.transience() == Transience::Permanent
            && e.source().is_some_and(|s| s.is::<CifsRootError>())));
    }

    #[test]
    fn root_setup_preserves_permission_and_transport_failures() {
        for (error, class) in [
            (
                smb_domain::Error::UnexpectedMessageStatus(0xc000_0022),
                FailureClass::PermissionDenied,
            ),
            (
                smb_domain::Error::IoError(IoError::from(ErrorKind::ConnectionReset)),
                FailureClass::Connectivity,
            ),
        ] {
            let error = root_connect_error(CifsRootError::Protocol(error));
            assert!(matches!(error.session_failure(), Some(e)
                if e.operation() == Operation::Connect && e.class() == class
                && e.source().is_some_and(|s| s.is::<smb_domain::Error>())));
        }
    }

    #[test]
    fn share_setup_preserves_transport_and_authentication_causes() {
        for (error, class, transience) in [
            (
                smb_domain::Error::IoError(IoError::from(ErrorKind::ConnectionReset)),
                FailureClass::Connectivity,
                Transience::Transient,
            ),
            (
                smb_domain::Error::UnexpectedMessageStatus(0xc000_006d),
                FailureClass::Authentication,
                Transience::Permanent,
            ),
        ] {
            let failure = smb_connect_error(error);
            assert!(matches!(failure.session_failure(), Some(e)
                if e.operation() == Operation::Connect && e.class() == class
                && e.transience() == transience
                && e.source().is_some_and(|s| s.is::<smb_domain::Error>())));
        }
    }
}
