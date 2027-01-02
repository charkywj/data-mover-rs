use std::error::Error as StdError;
use std::io::{Error as IoError, ErrorKind};
use std::ops::Range;
use std::sync::Arc;
use std::sync::atomic::{AtomicU32, Ordering};

use async_trait::async_trait;
use bytes::{BufMut, Bytes, BytesMut};

use smb_domain::Error as SmbError;
use smb_domain::error::NetworkFailure as SmbNetworkFailure;

use crate::model::{
    BackendIdentity, BackendSessionFailure, EntryKind, EntryOperationFailure, FailureClass,
    IdentityStrength, Operation, SourceIdentity, StoragePath, Transience,
};
use crate::storage::{ByteStream, ReadRequest, ReadSource, SourceDescriptor, StorageRoleFailure};

#[derive(Clone)]
pub(super) struct CifsSourceFacts {
    pub(super) kind: EntryKind,
    pub(super) size: u64,
    /// Path-scoped identity payload (`len + written + changed`), used when no file id is
    /// available and always recorded as the content version.
    pub(super) identity: Bytes,
    /// Server-assigned 64-bit file identifier, stable across renames within the volume.
    /// `None` when the server offers none (FAT, a rejected info class, no `QFid` answer).
    pub(super) file_id: Option<u64>,
    pub(super) maximum_read_chunk: u32,
}

/// Encodes a file identifier the way the legacy `NASEntry.file_handle` did: 16 big-endian
/// bytes, so base tables built from older scans keep joining on the same string.
pub(super) fn file_handle_bytes(file_id: u64) -> Bytes {
    Bytes::copy_from_slice(&u128::from(file_id).to_be_bytes())
}

#[async_trait]
pub(super) trait CifsReadCursor: Send + Sync {
    fn maximum_read_chunk(&self) -> u32;
    async fn read_at(&self, offset: u64, count: u32) -> smb_domain::Result<Bytes>;
    async fn close(self: Box<Self>) -> smb_domain::Result<()>;
}

#[async_trait]
pub(super) trait CifsSourceProtocol: Send + Sync {
    async fn describe(&self, path: &StoragePath) -> smb_domain::Result<CifsSourceFacts>;
    async fn open(
        &self,
        path: &StoragePath,
    ) -> smb_domain::Result<(Box<dyn CifsReadCursor>, CifsSourceFacts)>;
}

/// `STATUS_NOT_A_DIRECTORY`: a directory open hit a file.
const STATUS_NOT_A_DIRECTORY: u32 = 0xC000_0103;
/// `STATUS_CANNOT_DELETE`: the read-only attribute (permanent) or a mapped / in-use file
/// (clears on its own). The server does not distinguish them, so the transience is `Unknown`
/// rather than a guess that would either foreclose or force a retry.
const STATUS_CANNOT_DELETE: u32 = 0xC000_0121;

pub(super) struct CifsReadSource {
    protocol: Arc<dyn CifsSourceProtocol>,
    identity: BackendIdentity,
    maximum_read_chunk: AtomicU32,
    read_inflight: usize,
}

impl CifsReadSource {
    pub(super) fn new<P>(protocol: Arc<P>, identity: BackendIdentity) -> Self
    where
        P: CifsSourceProtocol + 'static,
    {
        Self {
            protocol,
            identity,
            maximum_read_chunk: AtomicU32::new(u32::MAX),
            read_inflight: 8,
        }
    }

    pub(super) fn with_read_inflight(mut self, depth: std::num::NonZeroUsize) -> Self {
        self.read_inflight = depth.get();
        self
    }

    async fn descriptor(&self, path: &StoragePath) -> Result<SourceDescriptor, StorageRoleFailure> {
        let facts = self
            .protocol
            .describe(path)
            .await
            .map_err(|error| classify_owned(path, Operation::Observe, error))?;
        self.maximum_read_chunk
            .store(facts.maximum_read_chunk.max(1), Ordering::Relaxed);
        descriptor_from_facts(&self.identity, path, &facts, Operation::Observe)
    }

    async fn open_state(&self, mut request: ReadRequest) -> Result<ReadState, StorageRoleFailure> {
        let (cursor, opened_facts) = self
            .protocol
            .open(&request.path)
            .await
            .map_err(|error| classify_owned(&request.path, Operation::Read, error))?;
        let opened = match descriptor_from_facts(
            &self.identity,
            &request.path,
            &opened_facts,
            Operation::Read,
        ) {
            Ok(value) => value,
            Err(error) => {
                let _ = cursor.close().await;
                return Err(error);
            }
        };
        let range = match checked_range(&request, opened_facts.size) {
            Ok(range) if opened.kind == EntryKind::File => range,
            _ => {
                let _ = cursor.close().await;
                return Err(entry_failure(
                    &request.path,
                    Operation::Read,
                    FailureClass::InvalidInput,
                ));
            }
        };
        if request
            .expected_source
            .as_ref()
            .is_some_and(|expected| expected != &opened.source_identity)
        {
            let _ = cursor.close().await;
            return Err(entry_failure(
                &request.path,
                Operation::Read,
                FailureClass::Conflict,
            ));
        }
        request.read_inflight = request.read_inflight.min(self.read_inflight);
        Ok(ReadState::new(request, cursor, range))
    }
}

#[async_trait]
impl ReadSource for CifsReadSource {
    fn read_concurrency(&self) -> usize {
        self.read_inflight
    }
    fn supports_read_budget(&self) -> bool {
        true
    }
    fn maximum_read_chunk_bytes(&self) -> usize {
        usize::try_from(self.maximum_read_chunk.load(Ordering::Relaxed)).unwrap_or(usize::MAX)
    }

    async fn describe(&self, path: &StoragePath) -> Result<SourceDescriptor, StorageRoleFailure> {
        self.descriptor(path).await
    }

    fn supports_positioned_read(&self) -> bool {
        true
    }

    async fn read_positioned(
        &self,
        request: ReadRequest,
    ) -> Result<crate::storage::PositionedByteStream, StorageRoleFailure> {
        request.require_current()?;
        if request.cancel.is_cancelled() {
            return Err(entry_failure(
                &request.path,
                Operation::Read,
                FailureClass::Cancelled,
            ));
        }
        if request.maximum_chunk_bytes == 0 || request.read_inflight == 0 {
            return Err(entry_failure(
                &request.path,
                Operation::Read,
                FailureClass::InvalidInput,
            ));
        }
        Ok(super::read_pipeline::positioned_stream(
            self.open_state(request).await?,
        ))
    }

    async fn read(&self, request: ReadRequest) -> Result<ByteStream, StorageRoleFailure> {
        request.require_current()?;
        if request.cancel.is_cancelled() {
            return Err(entry_failure(
                &request.path,
                Operation::Read,
                FailureClass::Cancelled,
            ));
        }
        if request.maximum_chunk_bytes == 0 || request.read_inflight == 0 {
            return Err(entry_failure(
                &request.path,
                Operation::Read,
                FailureClass::InvalidInput,
            ));
        }
        let state = self.open_state(request).await?;
        Ok(super::read_pipeline::stream(state))
    }
}

pub(super) struct ReadState {
    pub(super) cursor: Box<dyn CifsReadCursor>,
    pub(super) request: ReadRequest,
    pub(super) range: Range<u64>,
}

impl ReadState {
    fn new(request: ReadRequest, cursor: Box<dyn CifsReadCursor>, range: Range<u64>) -> Self {
        Self {
            cursor,
            request,
            range,
        }
    }
}

fn checked_range(request: &ReadRequest, size: u64) -> Result<Range<u64>, StorageRoleFailure> {
    let range = request.range.clone().unwrap_or(0..size);
    if range.end < range.start || range.end > size {
        return Err(entry_failure(
            &request.path,
            Operation::Read,
            FailureClass::InvalidInput,
        ));
    }
    Ok(range)
}

pub(super) fn descriptor_from_facts(
    identity: &BackendIdentity,
    path: &StoragePath,
    facts: &CifsSourceFacts,
    operation: Operation,
) -> Result<SourceDescriptor, StorageRoleFailure> {
    // With a file id the identity is the file id alone — the same role the NFS file handle
    // plays — so it survives renames and edits; the content version below is what detects
    // modification. Without one, fall back to the path-scoped payload as before.
    let source_identity = if let Some(file_id) = facts.file_id {
        SourceIdentity::new(
            identity.clone(),
            IdentityStrength::StableWithinBackend,
            file_handle_bytes(file_id),
        )
    } else {
        let mut identity_bytes =
            BytesMut::with_capacity(path.as_str().len() + facts.identity.len() + 8);
        identity_bytes.put_u32(u32::try_from(path.as_str().len()).unwrap_or(u32::MAX));
        identity_bytes.extend_from_slice(path.as_str().as_bytes());
        identity_bytes.extend_from_slice(&facts.identity);
        SourceIdentity::new(
            identity.clone(),
            IdentityStrength::PathScoped,
            identity_bytes.freeze(),
        )
    }
    .map_err(|_| entry_failure(path, operation, FailureClass::Protocol))?;
    let mut descriptor =
        SourceDescriptor::new(path.clone(), facts.kind, Some(facts.size), source_identity);
    descriptor.content_version = Some(facts.identity.clone());
    Ok(descriptor)
}

#[derive(Debug, thiserror::Error)]
#[error("{message}")]
struct SmbDiagnostic {
    message: String,
    source: SmbError,
}

fn smb_message(operation: Operation, error: &SmbError) -> String {
    // The facade's display carries the status or transport reason and never credentials.
    format!("CIFS {operation:?} failed: {error}").replace('\0', "\\0")
}

pub(super) fn classify_owned(
    path: &StoragePath,
    operation: Operation,
    error: SmbError,
) -> StorageRoleFailure {
    let (class, transience) = smb_error_class(&error, operation);
    let diagnostic = SmbDiagnostic {
        message: smb_message(operation, &error),
        source: error,
    };
    classified_failure(path, operation, class, transience, diagnostic)
}

pub(super) fn classify(
    path: &StoragePath,
    operation: Operation,
    error: &smb_domain::Error,
) -> StorageRoleFailure {
    let diagnostic = smb_message(operation, error);
    let (class, transience) = smb_error_class(error, operation);
    classified_failure(path, operation, class, transience, diagnostic)
}

fn is_traverse_observe_or_read(operation: Operation) -> bool {
    matches!(
        operation,
        Operation::Traverse | Operation::Observe | Operation::Read
    )
}

// The SDK's connection-loss list omits socket routing errors. Restrict
// this fallback to reads and connection setup with a known outcome.
fn socket_failure(error: &SmbError, operation: Operation) -> Option<(FailureClass, Transience)> {
    let known_connect = operation == Operation::Connect && !error.outcome_unknown();
    if !known_connect && !is_traverse_observe_or_read(operation) {
        return None;
    }
    let io = match error {
        SmbError::IoError(io) => io,
        SmbError::TransportError(t) => t.source()?.downcast_ref::<IoError>()?,
        _ => return None,
    };
    match io.kind() {
        ErrorKind::NetworkUnreachable
        | ErrorKind::HostUnreachable
        | ErrorKind::NetworkDown
        | ErrorKind::AddrNotAvailable => Some((FailureClass::Connectivity, Transience::Transient)),
        ErrorKind::PermissionDenied => {
            Some((FailureClass::PermissionDenied, Transience::Permanent))
        }
        _ => None,
    }
}

pub(super) fn smb_error_class(
    error: &SmbError,
    operation: Operation,
) -> (FailureClass, Transience) {
    if let Some(cause) = socket_failure(error, operation) {
        return cause;
    }
    if let Some(class) = network_class(error, operation) {
        return (class, Transience::Transient);
    }
    match error {
        smb_domain::Error::ReceivedErrorMessage(status, _)
        | smb_domain::Error::UnexpectedMessageStatus(status) => classify_status(*status),
        smb_domain::Error::NotFound(_) => (FailureClass::NotFound, Transience::Permanent),
        smb_domain::Error::MissingPermissions(_) => {
            (FailureClass::PermissionDenied, Transience::Permanent)
        }
        smb_domain::Error::InvalidArgument(_) => {
            (FailureClass::InvalidInput, Transience::Permanent)
        }
        smb_domain::Error::UnsupportedOperation(_) => {
            (FailureClass::Unsupported, Transience::Permanent)
        }
        smb_domain::Error::Cancelled(_) => (FailureClass::Cancelled, Transience::Transient),
        SmbError::RuntimeTerminated => (FailureClass::Internal, Transience::Unknown),
        _ => (FailureClass::Protocol, Transience::Unknown),
    }
}

pub(super) fn classified_failure(
    path: &StoragePath,
    operation: Operation,
    class: FailureClass,
    transience: Transience,
    diagnostic: impl Into<Box<dyn StdError + Send + Sync>>,
) -> StorageRoleFailure {
    if matches!(
        class,
        FailureClass::Connectivity | FailureClass::Timeout | FailureClass::Authentication
    ) {
        return session_failure(operation, class, transience, diagnostic);
    }
    StorageRoleFailure::Entry(
        EntryOperationFailure::new(path.clone(), operation, class, transience, diagnostic)
            .unwrap_or_else(|_| unreachable!("prefixed, NUL-free diagnostic is valid")),
    )
}

fn network_class(error: &smb_domain::Error, operation: Operation) -> Option<FailureClass> {
    if error.outcome_unknown() && !is_traverse_observe_or_read(operation) {
        return None;
    }
    error.network_failure().map(network_failure_class)
}

pub(super) fn network_failure_class(failure: SmbNetworkFailure) -> FailureClass {
    match failure {
        SmbNetworkFailure::TimedOut => FailureClass::Timeout,
        SmbNetworkFailure::ConnectionLost | SmbNetworkFailure::SessionInvalidated => {
            FailureClass::Connectivity
        }
    }
}

fn session_failure(
    operation: Operation,
    class: FailureClass,
    transience: Transience,
    diagnostic: impl Into<Box<dyn StdError + Send + Sync>>,
) -> StorageRoleFailure {
    StorageRoleFailure::Session(
        BackendSessionFailure::new(operation, class, transience, diagnostic)
            .unwrap_or_else(|_| unreachable!("prefixed, NUL-free diagnostic")),
    )
}

/// Whether the entry was already gone.
pub(super) fn is_not_found(error: &smb_domain::Error) -> bool {
    use smb_domain::protocol::Status;
    matches!(
        error,
        smb_domain::Error::ReceivedErrorMessage(status, _)
            | smb_domain::Error::UnexpectedMessageStatus(status)
            if matches!(
                Status::try_from(*status),
                Ok(Status::ObjectNameNotFound | Status::ObjectPathNotFound)
            )
    )
}

/// Whether removing a directory failed because it still has children.
pub(super) fn is_directory_not_empty(error: &smb_domain::Error) -> bool {
    use smb_domain::protocol::Status;
    matches!(
        error,
        smb_domain::Error::ReceivedErrorMessage(status, _)
            | smb_domain::Error::UnexpectedMessageStatus(status)
            if matches!(Status::try_from(*status), Ok(Status::DirectoryNotEmpty))
    )
}

// MS-ERREF account and password refusals that are not variants of the
// pinned SDK's Status. Both handshake and verification can receive them.
const STATUS_NO_SUCH_USER: u32 = 0xC000_0064;
const STATUS_PASSWORD_RESTRICTION: u32 = 0xC000_006C;
const STATUS_ACCOUNT_RESTRICTION: u32 = 0xC000_006E;
const STATUS_INVALID_LOGON_HOURS: u32 = 0xC000_006F;
const STATUS_INVALID_WORKSTATION: u32 = 0xC000_0070;
const STATUS_PASSWORD_EXPIRED: u32 = 0xC000_0071;
const STATUS_ACCOUNT_DISABLED: u32 = 0xC000_0072;
const STATUS_LOGON_NOT_GRANTED: u32 = 0xC000_0155;
const STATUS_LOGON_TYPE_NOT_GRANTED: u32 = 0xC000_015B;
const STATUS_ACCOUNT_EXPIRED: u32 = 0xC000_0193;
const STATUS_PASSWORD_MUST_CHANGE: u32 = 0xC000_0224;

fn is_unmodeled_account_refusal(status: u32) -> bool {
    matches!(
        status,
        STATUS_NO_SUCH_USER
            | STATUS_PASSWORD_RESTRICTION
            | STATUS_ACCOUNT_RESTRICTION
            | STATUS_INVALID_LOGON_HOURS
            | STATUS_INVALID_WORKSTATION
            | STATUS_PASSWORD_EXPIRED
            | STATUS_ACCOUNT_DISABLED
            | STATUS_LOGON_NOT_GRANTED
            | STATUS_LOGON_TYPE_NOT_GRANTED
            | STATUS_ACCOUNT_EXPIRED
            | STATUS_PASSWORD_MUST_CHANGE
    )
}

fn classify_status(status: u32) -> (FailureClass, Transience) {
    use smb_domain::protocol::Status;

    // Statuses the pinned smb-rs `Status` enum does not model yet.
    match status {
        _ if is_unmodeled_account_refusal(status) => {
            return (FailureClass::Authentication, Transience::Permanent);
        }
        super::protocol::STATUS_PRIVILEGE_NOT_HELD => {
            return (FailureClass::PermissionDenied, Transience::Permanent);
        }
        STATUS_NOT_A_DIRECTORY => return (FailureClass::Conflict, Transience::Permanent),
        STATUS_CANNOT_DELETE => return (FailureClass::PermissionDenied, Transience::Unknown),
        _ => {}
    }
    match Status::try_from(status) {
        Ok(Status::ObjectNameNotFound | Status::ObjectPathNotFound) => {
            (FailureClass::NotFound, Transience::Permanent)
        }
        Ok(Status::AccessDenied) => (FailureClass::PermissionDenied, Transience::Permanent),
        Ok(Status::WrongPassword | Status::LogonFailure | Status::UserAccountLockedOut) => {
            (FailureClass::Authentication, Transience::Permanent)
        }
        Ok(Status::ObjectNameCollision | Status::DirectoryNotEmpty) => {
            (FailureClass::Conflict, Transience::Permanent)
        }
        Ok(Status::SharingViolation | Status::DeletePending) => {
            (FailureClass::Conflict, Transience::Transient)
        }
        Ok(Status::DiskFull) => (FailureClass::Capacity, Transience::Permanent),
        Ok(Status::InvalidParameter | Status::ObjectNameInvalid) => {
            (FailureClass::InvalidInput, Transience::Permanent)
        }
        Ok(Status::NotImplemented | Status::NotSupported | Status::DeviceFeatureNotSupported) => {
            (FailureClass::Unsupported, Transience::Permanent)
        }
        Ok(Status::Cancelled) => (FailureClass::Cancelled, Transience::Transient),
        Ok(Status::IoTimeout) => (FailureClass::Timeout, Transience::Transient),
        Ok(Status::NetworkNameDeleted | Status::NetworkSessionExpired) => {
            (FailureClass::Connectivity, Transience::Transient)
        }
        _ => (FailureClass::Protocol, Transience::Unknown),
    }
}

pub(super) fn entry_failure(
    path: &StoragePath,
    operation: Operation,
    class: FailureClass,
) -> StorageRoleFailure {
    entry_failure_with_transience(
        path,
        operation,
        class,
        if class == FailureClass::Cancelled {
            Transience::Transient
        } else {
            Transience::Permanent
        },
        "CIFS entry operation failed",
    )
}

pub(super) fn entry_failure_with_transience(
    path: &StoragePath,
    operation: Operation,
    class: FailureClass,
    transience: Transience,
    diagnostic: &str,
) -> StorageRoleFailure {
    StorageRoleFailure::Entry(
        EntryOperationFailure::new(path.clone(), operation, class, transience, diagnostic)
            .unwrap_or_else(|_| unreachable!("prefixed, NUL-free diagnostic is valid")),
    )
}

/// Approximates POSIX permission bits from the SMB attributes a listing carries.
///
/// SMB exposes no POSIX mode: on a server-side UNIX volume the real mode comes from
/// name-mapping and umask, which the client cannot observe. `FILE_ATTRIBUTE_READONLY` is the
/// only permission-shaped bit a `QUERY_DIRECTORY` record carries, so enumeration output
/// reports this approximation and metadata application keeps reporting ownership as
/// unsupported.
pub(super) const fn smb_attributes_to_mode(is_dir: bool, readonly: bool) -> u32 {
    if is_dir {
        if readonly { 0o555 } else { 0o755 }
    } else if readonly {
        0o444
    } else {
        0o644
    }
}

#[cfg(any(test, feature = "test-support"))]
mod classification_tests {
    use super::*;

    #[test]
    fn an_existing_destination_is_a_permanent_conflict() {
        assert_eq!(
            classify_status(smb_domain::protocol::Status::ObjectNameCollision as u32),
            (FailureClass::Conflict, Transience::Permanent)
        );
    }

    #[test]
    fn an_in_use_destination_remains_a_transient_conflict() {
        assert_eq!(
            classify_status(smb_domain::protocol::Status::SharingViolation as u32),
            (FailureClass::Conflict, Transience::Transient)
        );
    }
}

#[cfg(any(test, feature = "test-support"))]
mod mode_tests {
    use super::smb_attributes_to_mode;

    #[test]
    fn read_only_attribute_clears_the_write_bits_for_files_and_directories() {
        assert_eq!(smb_attributes_to_mode(false, false), 0o644);
        assert_eq!(smb_attributes_to_mode(false, true), 0o444);
        assert_eq!(smb_attributes_to_mode(true, false), 0o755);
        assert_eq!(smb_attributes_to_mode(true, true), 0o555);
    }
}

#[cfg(test)]
mod network_classification_tests {
    use std::io::{Error as IoError, ErrorKind};
    use std::time::Duration;

    use smb_domain::error::{NetworkFailure, TimedOutTask};
    use smb_domain::protocol::Status;

    use super::*;
    #[test]
    fn read_verification_keeps_the_smb_status_in_the_error_chain() {
        let error = SmbError::UnexpectedMessageStatus(0xc000_0061);
        let failure = classify_owned(&StoragePath::root(), Operation::Observe, error);
        let StorageRoleFailure::Entry(entry) = failure else {
            panic!("verification denied at the entry");
        };
        assert_eq!(entry.class(), FailureClass::PermissionDenied);
        let source = entry.source();
        assert!(matches!(
            source.and_then(<dyn StdError>::downcast_ref::<SmbError>),
            Some(SmbError::UnexpectedMessageStatus(0xc000_0061))
        ));
    }

    #[test]
    fn route_errors_during_verification_keep_their_connection_class() {
        for error in [
            SmbError::IoError(IoError::from(ErrorKind::HostUnreachable)),
            SmbError::TransportError(IoError::from(ErrorKind::NetworkUnreachable).into()),
        ] {
            for operation in [
                Operation::Connect,
                Operation::Traverse,
                Operation::Observe,
                Operation::Read,
            ] {
                assert_eq!(
                    smb_error_class(&error, operation),
                    (FailureClass::Connectivity, Transience::Transient)
                );
            }
            assert_eq!(
                smb_error_class(&error, Operation::Write),
                (FailureClass::Protocol, Transience::Unknown)
            );
        }
    }

    #[test]
    fn server_io_timeout_is_not_a_confirmed_disconnect() {
        assert_eq!(
            classify_status(Status::IoTimeout as u32),
            (FailureClass::Timeout, Transience::Transient)
        );
        let error = smb_domain::Error::UnexpectedMessageStatus(Status::IoTimeout as u32);
        assert!(
            matches!(classify(&StoragePath::root(), Operation::Traverse, &error),
            StorageRoleFailure::Session(failure) if failure.class() == FailureClass::Timeout)
        );
    }

    #[test]
    fn non_network_transport_faults_do_not_become_connection_loss() {
        for (kind, class, transience) in [
            (
                ErrorKind::InvalidData,
                FailureClass::Protocol,
                Transience::Unknown,
            ),
            (
                ErrorKind::PermissionDenied,
                FailureClass::PermissionDenied,
                Transience::Permanent,
            ),
        ] {
            let error = smb_domain::Error::TransportError(IoError::from(kind).into());
            assert!(matches!(
                classify(&StoragePath::root(), Operation::Traverse, &error),
                StorageRoleFailure::Entry(failure)
                    if failure.class() == class && failure.transience() == transience
            ));
        }
    }

    #[test]
    fn uncertain_mutations_keep_protocol_uncertainty_but_observations_keep_network_cause() {
        let error = smb_domain::Error::NetworkOutcomeUnknown(NetworkFailure::ConnectionLost);
        assert!(
            matches!(classify(&StoragePath::root(), Operation::Observe, &error),
            StorageRoleFailure::Session(failure) if failure.class() == FailureClass::Connectivity)
        );
        assert!(
            matches!(classify(&StoragePath::root(), Operation::Metadata, &error),
            StorageRoleFailure::Entry(failure) if failure.class() == FailureClass::Protocol && failure.transience()==Transience::Unknown)
        );
    }

    #[test]
    fn typed_smb_timeout_and_disconnect_never_fall_back_to_protocol() {
        let path = StoragePath::root();
        let timeout = smb_domain::Error::OperationTimeout(
            TimedOutTask::ReceiveNextMessage,
            Duration::from_secs(5),
        );
        assert!(
            matches!(classify(&path,Operation::Traverse,&timeout),StorageRoleFailure::Session(failure) if failure.class()==FailureClass::Timeout)
        );
        let reset = smb_domain::Error::IoError(IoError::from(ErrorKind::ConnectionReset));
        assert!(
            matches!(classify(&path,Operation::Traverse,&reset),StorageRoleFailure::Session(failure) if failure.class()==FailureClass::Connectivity)
        );
        assert!(
            matches!(classify(&path, Operation::Traverse, &SmbError::RuntimeTerminated),
            StorageRoleFailure::Entry(failure) if failure.class() == FailureClass::Internal)
        );
        let malformed = smb_domain::Error::InvalidMessage("redacted".into());
        assert!(
            matches!(classify(&path,Operation::Traverse,&malformed),StorageRoleFailure::Entry(failure) if failure.class()==FailureClass::Protocol)
        );
    }
}
