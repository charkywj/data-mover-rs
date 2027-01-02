//! Shared scan operation budgets and first-failure notification for every remote backend.
//! 远程扫描的操作时限与旁路失败信号；不对消费者等待或整轮扫描计时。

use std::{
    future::Future,
    num::NonZeroUsize,
    pin::Pin,
    sync::{Arc, OnceLock},
    time::Duration,
};

use async_trait::async_trait;
use futures::StreamExt;
use tokio::{
    sync::{Mutex, Semaphore},
    time::{Instant, timeout},
};
use tokio_util::sync::CancellationToken;

use crate::{
    model::{
        BackendKind, BackendSessionFailure, EntryOperationFailure, FailureClass,
        MetadataCapabilities, MetadataObservations, ObservationPlan, Operation, RenameContext,
        SourceIdentity, SourceVersion, StoragePath, SymlinkTarget, Transience,
    },
    storage::{
        BackendCapabilities, CapabilityAvailability, CapabilityUnavailable,
        CopiedMetadataObservation, ListRequest, ListingPage, ListingStream, Metadata,
        MetadataMutation, Namespace, NamespaceCapabilities, SourceDescriptor, Storage,
        StorageBuildError, StorageBuilder, StorageRoleFailure, UnsupportedReason,
    },
    traversal::{ObservationFailure, StorageTraversalSource, TraversalTerminalFailure},
};

mod budget;
mod probe;
pub(super) use budget::RecoveryBudget;
pub(super) use probe::non_retryable_probe_failure;

/// The evidence that stopped remote scanning; a timeout does not prove disconnection.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum RemoteScanFailureKind {
    ConnectionLost,
    OperationTimedOut,
}

#[derive(Clone, Debug, Eq, PartialEq)]
enum ScanRead {
    Listing {
        // Raw page ordinal confirms progress; checkpoint resume still replays entries.
        page: usize,
        root: Option<bool>,
        page_hint: NonZeroUsize,
    },
    Stat {
        fresh: bool,
    },
    ReadLink,
    InlineMetadata(ObservationPlan),
    Metadata(ObservationPlan),
    BoundMetadata(ObservationPlan, SourceIdentity),
    CopyMetadata(ObservationPlan, SourceIdentity),
    VersionMetadata(ObservationPlan, SourceVersion, SourceIdentity),
}

impl ScanRead {
    fn listing(request: &ListRequest, root: Option<bool>) -> Self {
        Self::Listing {
            page: 0,
            root,
            page_hint: request.page_hint,
        }
    }
    fn advance_page(&mut self) {
        if let Self::Listing { page, .. } = self {
            *page = page.saturating_add(1);
        }
    }

    fn operation(&self) -> Operation {
        match self {
            Self::Listing { .. } => Operation::Traverse,
            _ => Operation::Observe,
        }
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub(super) struct RecoveryTarget {
    read: ScanRead,
    path: StoragePath,
    inline_descriptor: Option<Arc<SourceDescriptor>>,
}

impl RecoveryTarget {
    fn matches(&self, read: &ScanRead, path: &StoragePath, eof: bool) -> bool {
        if self.path != *path {
            return false;
        }
        if self.read == *read {
            return true;
        }
        matches!((&self.read, read),
            (ScanRead::Listing { page: target, root: a, page_hint: x },
             ScanRead::Listing { page, root: b, page_hint: y })
                if eof && page < target && a == b && x == y)
    }
}

struct RecoveryRead {
    target: RecoveryTarget,
    budget: RecoveryBudget,
}

struct DetectedFailure {
    failure: RemoteScanFailure,
    detected_at: Instant,
    target: Option<RecoveryTarget>,
}

/// 稳定类别供上层匹配；显示文本不含 URL、凭据或后端原始诊断。
#[derive(Clone, Debug, thiserror::Error)]
#[error(
    "Storage {backend:?} scan {operation:?} failed at {path}: {kind:?} (operation limit {operation_timeout:?})"
)]
pub struct RemoteScanFailure {
    pub backend: BackendKind,
    pub operation: Operation,
    pub path: StoragePath,
    pub kind: RemoteScanFailureKind,
    pub operation_timeout: Duration,
    #[source]
    pub source: Option<StorageRoleFailure>,
}
impl RemoteScanFailure {
    pub(super) fn non_retryable_source(&self) -> Option<StorageRoleFailure> {
        let source = self.source.as_ref()?;
        let (class, transience) = role_failure_class(source);
        (!retryable_probe(class, transience)).then(|| source.clone())
    }

    /// Stable error code for applications and persisted task diagnostics.
    #[must_use]
    pub const fn code(&self) -> &'static str {
        match self.kind {
            RemoteScanFailureKind::ConnectionLost => "storage_connection_lost",
            RemoteScanFailureKind::OperationTimedOut => "storage_operation_timeout",
        }
    }
}

struct MixedFailure {
    reason: StorageRoleFailure,
    diagnostics: Vec<ObservationFailure>,
}

// Inline observation can report several mixed results while preparing
// one page. Retain at most one cause per priority, in either arrival order.
#[derive(Default)]
struct MixedFailures {
    active: OnceLock<RecoveryBudget>,
    refusal: OnceLock<MixedFailure>,
    retryable: OnceLock<MixedFailure>,
}

impl MixedFailures {
    fn record(
        &self,
        class: FailureClass,
        transience: Transience,
        make: impl FnOnce() -> MixedFailure,
    ) {
        if retryable_probe(class, transience) {
            self.retryable.get_or_init(make);
        } else {
            self.refusal.get_or_init(make);
            self.notify_budget();
        }
    }

    fn notify_budget(&self) {
        if let Some(budget) = self.active.get()
            && let Some(refusal) = self.refusal.get()
            && let Some(cause) = non_retryable_probe_failure(refusal.reason.clone())
        {
            budget.refuse(TraversalTerminalFailure::Session(cause));
        }
    }

    fn strongest(&self) -> Option<&MixedFailure> {
        self.refusal.get().or_else(|| self.retryable.get())
    }
}

/// First remote failure notification, independent of buffered traversal entries.
#[derive(Clone)]
pub struct ScanFailureSignal {
    backend: BackendKind,
    pub(super) native_limit: Option<Arc<Semaphore>>,
    limit: Option<Duration>,
    failed: CancellationToken,
    failure: Arc<OnceLock<DetectedFailure>>,
    // The preferred cause can be the first fault itself if it is permanent.
    mixed: Arc<MixedFailures>,
    successful_listing: Arc<OnceLock<Instant>>,
    recovery_target: Arc<OnceLock<RecoveryRead>>,
    recovered_at: Arc<OnceLock<Instant>>,
}
impl ScanFailureSignal {
    pub(crate) fn new(backend: BackendKind, limit: Option<Duration>) -> Self {
        Self {
            backend,
            limit,
            native_limit: None,
            failed: CancellationToken::new(),
            failure: Arc::default(),
            mixed: Arc::default(),
            successful_listing: Arc::default(),
            recovery_target: Arc::default(),
            recovered_at: Arc::default(),
        }
    }
    /// Builds traversal over the connected roles with bounded remote operations.
    ///
    /// # Errors
    /// Rejects a zero deadline or storage without the namespace and metadata roles.
    pub fn source(
        storage: &Storage,
        limit: Option<Duration>,
    ) -> std::result::Result<(StorageTraversalSource, Self), ScanSetupError> {
        if limit.is_some_and(|value| value.is_zero()) {
            return Err(ScanSetupError::InvalidDeadline);
        }
        Self::guarded_source(storage, Self::new(storage.kind(), limit))
    }

    pub(super) fn guarded_source(
        storage: &Storage,
        guard: Self,
    ) -> Result<(StorageTraversalSource, Self), ScanSetupError> {
        // 只借用遍历需要的角色；不改变原始 Storage 的拷贝、删除或发布行为。
        let unsupported = CapabilityAvailability::Unsupported(
            UnsupportedReason::new("scan-only storage role")
                .unwrap_or_else(|_| unreachable!("static role diagnostic")),
        );
        let roles = StorageBuilder::new(
            storage.identity().clone(),
            BackendCapabilities::new(
                unsupported.clone(),
                unsupported,
                CapabilityAvailability::Supported,
                CapabilityAvailability::Supported,
            ),
        )
        .namespace(Arc::new(GuardedNamespace {
            inner: storage.namespace()?,
            guard: guard.clone(),
        }))
        .metadata(Arc::new(GuardedMetadata {
            inner: storage.metadata()?,
            guard: guard.clone(),
        }))
        .build()?;
        Ok((StorageTraversalSource::new(&roles)?, guard))
    }
    /// Returns the first failure, preserving its original classification.
    #[must_use]
    pub fn failure(&self) -> Option<RemoteScanFailure> {
        self.failure.get().map(|detected| detected.failure.clone())
    }
    /// Completes as soon as a remote operation has failed or exceeded its budget.
    pub async fn failed(&self) {
        self.failed.cancelled().await;
    }
    pub(super) fn publish_failure(&self, failure: RemoteScanFailure) {
        self.failure.get_or_init(|| DetectedFailure {
            failure,
            detected_at: Instant::now(),
            target: None,
        });
        self.failed.cancel();
    }
    #[cfg(test)]
    pub(super) fn successful_listing_at(&self) -> Option<Instant> {
        self.successful_listing.get().copied()
    }
    pub(super) fn failure_detected_at(&self) -> Option<Instant> {
        self.failure.get().map(|detected| detected.detected_at)
    }
    pub(super) fn failure_target(&self) -> Option<RecoveryTarget> {
        self.failure
            .get()
            .and_then(|detected| detected.target.clone())
    }
    pub(super) fn watch_recovery(&self, target: RecoveryTarget, budget: RecoveryBudget) {
        let _ = self.recovery_target.set(RecoveryRead { target, budget });
    }
    pub(super) fn recovered_at(&self) -> Option<Instant> {
        self.recovered_at.get().copied()
    }
    fn record_success(&self, read: &ScanRead, path: &StoragePath, eof: bool) {
        if self.failure.get().is_none()
            && self.recovery_target.get().is_some_and(|recovery| {
                !recovery.budget.is_exhausted() && recovery.target.matches(read, path, eof)
            })
        {
            self.recovered_at.get_or_init(Instant::now);
        }
    }
    fn record(
        &self,
        read: &ScanRead,
        path: &StoragePath,
        kind: RemoteScanFailureKind,
        source: Option<StorageRoleFailure>,
        inline_descriptor: Option<&SourceDescriptor>,
    ) {
        self.failure.get_or_init(|| DetectedFailure {
            detected_at: Instant::now(),
            target: Some(RecoveryTarget {
                read: read.clone(),
                path: path.clone(),
                inline_descriptor: inline_descriptor.map(|descriptor| Arc::new(descriptor.clone())),
            }),
            failure: RemoteScanFailure {
                backend: self.backend,
                operation: read.operation(),
                path: path.clone(),
                kind,
                operation_timeout: self.limit.unwrap_or_default(),
                source,
            },
        });
        self.failed.cancel();
    }
    fn normalize_error(
        &self,
        read: &ScanRead,
        path: &StoragePath,
        error: StorageRoleFailure,
        inline_descriptor: Option<&SourceDescriptor>,
    ) -> StorageRoleFailure {
        let (class, transience) = role_failure_class(&error);
        let kind = network_kind(class);
        // Siblings can finish in either order. A fatal session error survives
        // a reset on another child, even if the worker reports the reset first.
        let session_failure =
            matches!(error, StorageRoleFailure::Session(_)) && class != FailureClass::Cancelled;
        if (kind.is_some() || session_failure) && !retryable_probe(class, transience) {
            self.mixed.record(class, transience, || MixedFailure {
                reason: error.clone(),
                diagnostics: Vec::new(),
            });
        }
        let Some(kind) = kind else {
            return error;
        };
        self.record(read, path, kind, Some(error), inline_descriptor);
        stopped_failure(read.operation(), kind)
    }

    fn checked_page(
        &self,
        read: &ScanRead,
        path: &StoragePath,
        page: Option<ListingPage>,
    ) -> Result<Option<ListingPage>, StorageRoleFailure> {
        if let Some(listing) = &page
            && let (Some(failure), preferred_failure) = listing_failures(listing)
        {
            if let Some(refusal) = preferred_failure {
                self.mixed
                    .record(refusal.class(), refusal.transience(), || MixedFailure {
                        reason: StorageRoleFailure::Entry(refusal.clone()),
                        diagnostics: Vec::new(),
                    });
            }
            return Err(self.normalize_error(
                read,
                path,
                StorageRoleFailure::Entry(failure.clone()),
                None,
            ));
        }
        self.successful_listing.get_or_init(Instant::now);
        self.record_success(read, path, page.is_none());
        Ok(page)
    }

    // A second in-flight read can refuse replay after the first fault
    // started a probe. Register before rechecking so neither order loses it.
    pub(super) fn bind_budget(&self, budget: &RecoveryBudget) {
        let _ = self.mixed.active.set(budget.clone());
        self.mixed.notify_budget();
    }

    pub(super) fn mixed_refusal(&self) -> Option<StorageRoleFailure> {
        // Without a network fault the original operation owns its error.
        self.failure.get()?;
        self.mixed.refusal.get().map(|mixed| mixed.reason.clone())
    }

    pub(super) fn mixed_failure(&self) -> Option<(StorageRoleFailure, Vec<ObservationFailure>)> {
        self.mixed
            .strongest()
            .map(|mixed| (mixed.reason.clone(), mixed.diagnostics.clone()))
    }

    fn checked_metadata(
        &self,
        read: &ScanRead,
        path: &StoragePath,
        observations: MetadataObservations,
        inline_descriptor: Option<&SourceDescriptor>,
    ) -> Result<MetadataObservations, StorageRoleFailure> {
        let (network, preferred_failure) =
            scan_failures(observations.failures(), |f| (f.class, f.transience));
        if let Some(failure) = network {
            if let Some(preferred) = preferred_failure {
                self.mixed
                    .record(preferred.class, preferred.transience, || {
                        let version = match read {
                            ScanRead::VersionMetadata(_, version, _) => version.clone(),
                            _ => inline_descriptor
                                .map(|d| d.version().clone())
                                .unwrap_or_default(),
                        };
                        let diagnostics = observations
                            .failures()
                            .filter(|f| network_kind(f.class).is_none())
                            .map(|f| ObservationFailure {
                                path: path.clone(),
                                version: version.clone(),
                                family: f.family,
                                class: f.class,
                                transience: f.transience,
                            })
                            .collect();
                        let reason = BackendSessionFailure::new(
                            Operation::Observe,
                            preferred.class,
                            preferred.transience,
                            "metadata observation failed during remote scan",
                        )
                        .unwrap_or_else(|_| unreachable!("static observation diagnostic"));
                        MixedFailure {
                            reason: StorageRoleFailure::Session(reason),
                            diagnostics,
                        }
                    });
            }
            let source = BackendSessionFailure::new(
                Operation::Observe,
                failure.class,
                failure.transience,
                "backend returned a failed scan metadata observation",
            )
            .unwrap_or_else(|_| unreachable!("static observation diagnostic"));
            return Err(self.normalize_error(
                read,
                path,
                StorageRoleFailure::Session(source),
                inline_descriptor,
            ));
        }
        Ok(observations)
    }

    pub(super) async fn retained_read<T: Send + 'static>(
        &self,
        work: impl Future<Output = T> + Send + 'static,
    ) -> Option<T> {
        // A detached backend read still owns its slot until native cleanup completes.
        // Waiting for admission must not start a read after the deadline.
        let permit = match &self.native_limit {
            Some(limit) => Some(limit.clone().acquire_owned().await.ok()?),
            None => None,
        };
        let mut work = RetainedOperation::new(async move {
            let _permit = permit;
            work.await
        });
        // The recovery deadline bounds admission. Only native I/O consumes
        // the per-operation timeout, so healthy queued work cannot fake a fault.
        match self.limit {
            Some(limit) => timeout(limit, work.wait()).await.ok(),
            None => Some(work.wait().await),
        }
    }

    async fn operation<T: Send + 'static>(
        &self,
        read: &ScanRead,
        path: &StoragePath,
        work: impl Future<Output = Result<T, StorageRoleFailure>> + Send + 'static,
    ) -> Result<T, StorageRoleFailure> {
        if let Some(failure) = self.failure.get() {
            return Err(stopped_failure(read.operation(), failure.failure.kind));
        }
        let recovery = self
            .recovery_target
            .get()
            .filter(|recovery| recovery.target.matches(read, path, false));
        let native = self.retained_read(work);
        let result = if let Some(recovery) = recovery {
            tokio::select! {
                biased;
                () = recovery.budget.exhausted() => None,
                result = native => result,
            }
        } else {
            native.await
        };
        if let Some(result) = result {
            result.map_err(|error| self.normalize_error(read, path, error, None))
        } else {
            self.record(
                read,
                path,
                RemoteScanFailureKind::OperationTimedOut,
                None,
                None,
            );
            Err(stopped_failure(
                read.operation(),
                RemoteScanFailureKind::OperationTimedOut,
            ))
        }
    }
}

/// Poll normally in the caller. If its wait ends early, retain the native call
/// until its own deadline/cleanup completes; the first-failure gate bounds admission.
pub(super) struct RetainedOperation<F: Future + Send + 'static> {
    pending: Option<Pin<Box<F>>>,
}
impl<F: Future + Send + 'static> RetainedOperation<F> {
    pub(super) fn new(work: F) -> Self {
        Self {
            pending: Some(Box::pin(work)),
        }
    }
    pub(super) async fn wait(&mut self) -> F::Output {
        let pending = self
            .pending
            .as_mut()
            .unwrap_or_else(|| unreachable!("owned operation is awaited once"));
        let result = pending.await;
        self.pending.take();
        result
    }
}
impl<F: Future + Send + 'static> Drop for RetainedOperation<F> {
    fn drop(&mut self) {
        if let Some(pending) = self.pending.take() {
            drop(tokio::spawn(async move {
                let _ = pending.await;
            }));
        }
    }
}

pub(super) fn listing_failures(
    page: &ListingPage,
) -> (
    Option<&EntryOperationFailure>,
    Option<&EntryOperationFailure>,
) {
    scan_failures(
        page.failures
            .iter()
            .filter(|child| !child.is_vanished())
            .map(|child| &child.failure),
        |f| (f.class(), f.transience()),
    )
}

/// The first transport fault starts the window and drives its notification.
/// Separately retain the strongest reason why replay would be unsafe.
fn scan_failures<T: Copy>(
    failures: impl Iterator<Item = T>,
    classify: impl Fn(&T) -> (FailureClass, Transience),
) -> (Option<T>, Option<T>) {
    let mut first = None;
    let mut refused = None;
    let mut permanent_network = None;
    let mut throttled = None;
    for failure in failures {
        let (class, transience) = classify(&failure);
        let retryable = retryable_probe(class, transience);
        if network_kind(class).is_some() {
            first.get_or_insert(failure);
            if !retryable {
                permanent_network.get_or_insert(failure);
            }
        } else if retryable {
            throttled.get_or_insert(failure);
        } else {
            refused.get_or_insert(failure);
        }
    }
    (first, refused.or(permanent_network).or(throttled))
}

pub(super) fn role_failure_class(error: &StorageRoleFailure) -> (FailureClass, Transience) {
    match error {
        StorageRoleFailure::Session(failure) => (failure.class(), failure.transience()),
        StorageRoleFailure::Entry(failure) => (failure.class(), failure.transience()),
    }
}

pub(super) fn retryable_probe(class: FailureClass, transience: Transience) -> bool {
    (network_kind(class).is_some() || class == FailureClass::Throttled)
        && transience != Transience::Permanent
}

pub(super) fn network_kind(class: FailureClass) -> Option<RemoteScanFailureKind> {
    match class {
        FailureClass::Connectivity => Some(RemoteScanFailureKind::ConnectionLost),
        FailureClass::Timeout => Some(RemoteScanFailureKind::OperationTimedOut),
        _ => None,
    }
}

fn stopped_failure(operation: Operation, kind: RemoteScanFailureKind) -> StorageRoleFailure {
    let class = match kind {
        RemoteScanFailureKind::ConnectionLost => FailureClass::Connectivity,
        RemoteScanFailureKind::OperationTimedOut => FailureClass::Timeout,
    };
    StorageRoleFailure::Session(
        BackendSessionFailure::new(
            operation,
            class,
            Transience::Transient,
            "remote scan stopped after its first failure",
        )
        .unwrap_or_else(|_| unreachable!("static remote scan diagnostic")),
    )
}

struct GuardedNamespace {
    inner: Arc<dyn Namespace>,
    guard: ScanFailureSignal,
}
impl GuardedNamespace {
    fn listing(&self, request: ListRequest, root: Option<bool>) -> ListingStream {
        let path = request.path.clone();
        let mut read = ScanRead::listing(&request, root);
        let inner = self.inner.clone();
        let guard = self.guard.clone();
        ListingStream::from_producer(path.clone(), move |sink| async move {
            let pages = Arc::new(Mutex::new(match root {
                Some(root) => inner.list_for_traversal(request, root),
                None => inner.list(request),
            }));
            loop {
                // 计时仅覆盖取下一页；send 等待消费者时不计时。
                let next_page = pages.clone();
                let next = guard
                    .operation(&read, &path, async move {
                        next_page.lock().await.next().await.transpose()
                    })
                    .await;
                match next {
                    Ok(page) => match guard.checked_page(&read, &path, page) {
                        Ok(Some(page)) => {
                            read.advance_page();
                            if sink.send(page).await.is_err() {
                                break;
                            }
                        }
                        Ok(None) => break,
                        Err(error) => {
                            sink.fail(error).await;
                            break;
                        }
                    },
                    Err(error) => {
                        sink.fail(error).await;
                        break;
                    }
                }
            }
        })
    }
}
#[async_trait]
impl Namespace for GuardedNamespace {
    async fn stat(
        &self,
        path: &StoragePath,
        fresh: bool,
    ) -> std::result::Result<SourceDescriptor, StorageRoleFailure> {
        let inner = self.inner.clone();
        let owned_path = path.clone();
        let read = ScanRead::Stat { fresh };
        let value = self
            .guard
            .operation(
                &read,
                path,
                async move { inner.stat(&owned_path, fresh).await },
            )
            .await?;
        self.guard.record_success(&read, path, false);
        Ok(value)
    }
    fn list(&self, request: ListRequest) -> ListingStream {
        self.listing(request, None)
    }
    fn list_for_traversal(&self, request: ListRequest, root: bool) -> ListingStream {
        self.listing(request, Some(root))
    }
    fn listing_resume_key(&self) -> &[u8] {
        self.inner.listing_resume_key()
    }
    fn rename_context(&self) -> Option<&RenameContext> {
        self.inner.rename_context()
    }
    fn capabilities(&self) -> NamespaceCapabilities {
        self.inner.capabilities()
    }
    fn parked_listing_limit(&self) -> Option<NonZeroUsize> {
        self.inner.parked_listing_limit()
    }
    async fn read_link(
        &self,
        path: &StoragePath,
    ) -> std::result::Result<SymlinkTarget, StorageRoleFailure> {
        let inner = self.inner.clone();
        let owned_path = path.clone();
        let value = self
            .guard
            .operation(&ScanRead::ReadLink, path, async move {
                inner.read_link(&owned_path).await
            })
            .await?;
        self.guard.record_success(&ScanRead::ReadLink, path, false);
        Ok(value)
    }
}
struct GuardedMetadata {
    inner: Arc<dyn Metadata>,
    guard: ScanFailureSignal,
}
#[async_trait]
impl Metadata for GuardedMetadata {
    async fn apply(
        &self,
        path: &StoragePath,
        mutation: MetadataMutation,
        cancel: CancellationToken,
    ) -> std::result::Result<(), StorageRoleFailure> {
        self.inner.apply(path, mutation, cancel).await
    }
    fn observation_capabilities(&self) -> MetadataCapabilities {
        self.inner.observation_capabilities()
    }
    fn observe_listed(
        &self,
        descriptor: &SourceDescriptor,
        plan: ObservationPlan,
    ) -> Option<std::result::Result<MetadataObservations, StorageRoleFailure>> {
        let read = ScanRead::InlineMetadata(plan);
        self.inner.observe_listed(descriptor, plan).map(|result| {
            result
                .map_err(|error| {
                    self.guard
                        .normalize_error(&read, &descriptor.path, error, Some(descriptor))
                })
                .and_then(|value| {
                    self.guard
                        .checked_metadata(&read, &descriptor.path, value, Some(descriptor))
                })
        })
    }
    async fn observe(
        &self,
        path: &StoragePath,
        plan: ObservationPlan,
    ) -> std::result::Result<MetadataObservations, StorageRoleFailure> {
        let read = ScanRead::Metadata(plan);
        let inner = self.inner.clone();
        let owned_path = path.clone();
        let value = self
            .guard
            .operation(&read, path, async move {
                inner.observe(&owned_path, plan).await
            })
            .await?;
        let value = self.guard.checked_metadata(&read, path, value, None)?;
        self.guard.record_success(&read, path, false);
        Ok(value)
    }
    async fn observe_bound(
        &self,
        path: &StoragePath,
        expected: &SourceIdentity,
        plan: ObservationPlan,
    ) -> std::result::Result<MetadataObservations, StorageRoleFailure> {
        let read = ScanRead::BoundMetadata(plan, expected.clone());
        let inner = self.inner.clone();
        let owned_path = path.clone();
        let expected = expected.clone();
        let value = self
            .guard
            .operation(&read, path, async move {
                inner.observe_bound(&owned_path, &expected, plan).await
            })
            .await?;
        let value = self.guard.checked_metadata(&read, path, value, None)?;
        self.guard.record_success(&read, path, false);
        Ok(value)
    }
    fn copied_metadata_observation_plan(&self) -> Option<ObservationPlan> {
        self.inner.copied_metadata_observation_plan()
    }
    async fn observe_copy_bound(
        &self,
        path: &StoragePath,
        expected: &SourceIdentity,
        plan: ObservationPlan,
    ) -> Result<CopiedMetadataObservation, StorageRoleFailure> {
        let read = ScanRead::CopyMetadata(plan, expected.clone());
        let inner = self.inner.clone();
        let owned_path = path.clone();
        let expected = expected.clone();
        let value = self
            .guard
            .operation(&read, path, async move {
                inner.observe_copy_bound(&owned_path, &expected, plan).await
            })
            .await?;
        let mut value = value;
        value.observations = self
            .guard
            .checked_metadata(&read, path, value.observations, None)?;
        self.guard.record_success(&read, path, false);
        Ok(value)
    }
    async fn observe_copy_bound_version(
        &self,
        path: &StoragePath,
        expected: &SourceIdentity,
        version: &SourceVersion,
        plan: ObservationPlan,
    ) -> Result<CopiedMetadataObservation, StorageRoleFailure> {
        let read = ScanRead::VersionMetadata(plan, version.clone(), expected.clone());
        let inner = self.inner.clone();
        let owned_path = path.clone();
        let expected = expected.clone();
        let version = version.clone();
        let value = self
            .guard
            .operation(&read, path, async move {
                inner
                    .observe_copy_bound_version(&owned_path, &expected, &version, plan)
                    .await
            })
            .await?;
        let mut value = value;
        value.observations = self
            .guard
            .checked_metadata(&read, path, value.observations, None)?;
        self.guard.record_success(&read, path, false);
        Ok(value)
    }
}

/// Setup failures are distinct from a remote operation failing after traversal started.
#[derive(Debug, thiserror::Error)]
pub enum ScanSetupError {
    #[error(transparent)]
    Configuration(#[from] super::TraversalConfigurationError),
    #[error("scan operation timeout must be positive")]
    InvalidDeadline,
    #[error(transparent)]
    Capability(#[from] CapabilityUnavailable),
    #[error(transparent)]
    Roles(#[from] StorageBuildError),
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
#[path = "../scan_tests.rs"]
mod tests;
