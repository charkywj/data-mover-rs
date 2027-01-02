//! Verify the original failed read before rebuilding a potentially large checkpoint prefix.
use std::sync::Arc;

use futures::StreamExt;
use tokio::sync::Mutex;
use tokio_util::sync::CancellationToken;

use super::{
    GuardedMetadata, GuardedNamespace, RecoveryTarget, ScanFailureSignal, ScanRead, retryable_probe,
};
use crate::model::{
    BackendSessionFailure, EntryOperationFailure, FailureClass, MetadataCapabilities,
    MetadataFamily, ObservationMode, ObservationPlan, ObservationSupport, SourceVersion,
};
use crate::storage::{
    ListRequest, ListingStream, Metadata, Namespace, Storage, StorageRoleFailure,
};
use crate::traversal::RemoteScanFailureKind;

struct CancelListing(CancellationToken);
impl Drop for CancelListing {
    fn drop(&mut self) {
        self.0.cancel();
    }
}

impl RecoveryTarget {
    // The failed plan came from a different role. Keep the identity/version binding
    // for every remaining call. If none applies, still verify the same path remotely.
    pub(in crate::traversal) fn apply_capabilities(&mut self, caps: MetadataCapabilities) {
        let inline = matches!(self.read, ScanRead::InlineMetadata(_));
        let (ScanRead::InlineMetadata(plan)
        | ScanRead::Metadata(plan)
        | ScanRead::BoundMetadata(plan, _)
        | ScanRead::CopyMetadata(plan, _)
        | ScanRead::VersionMetadata(plan, _, _)) = &mut self.read
        else {
            return;
        };
        for family in MetadataFamily::ALL {
            // Admission has already rejected an unsupported Required family.
            if matches!(
                caps.support(family),
                ObservationSupport::Unsupported | ObservationSupport::NotApplicable
            ) {
                *plan = plan.with(family, ObservationMode::Omit);
            }
        }
        if *plan == ObservationPlan::default() || (!inline && !plan.permits_io()) {
            self.read = ScanRead::Stat { fresh: true };
        }
    }

    pub(in crate::traversal) async fn probe(
        &self,
        storage: &Storage,
        guard: &ScanFailureSignal,
        cancel: CancellationToken,
    ) -> Result<bool, StorageRoleFailure> {
        let (Ok(namespace), Ok(metadata)) = (storage.namespace(), storage.metadata()) else {
            return Ok(false);
        };
        let namespace = GuardedNamespace {
            inner: namespace,
            guard: guard.clone(),
        };
        let metadata = GuardedMetadata {
            inner: metadata,
            guard: guard.clone(),
        };
        let result = self.read_probe(&namespace, &metadata, guard, cancel).await;
        match result {
            Ok(()) => {}
            Err(StorageRoleFailure::Entry(error)) if error.class() == FailureClass::NotFound => {}
            Err(StorageRoleFailure::Entry(error)) if error.class() == FailureClass::Conflict => {
                if !self.target_changed(&namespace).await? {
                    return Err(StorageRoleFailure::Entry(error));
                }
            }
            Err(error) => return Err(error),
        }
        guard.record_success(&self.read, &self.path, false);
        Ok(guard.recovered_at().is_some())
    }

    async fn read_probe(
        &self,
        namespace: &GuardedNamespace,
        metadata: &GuardedMetadata,
        guard: &ScanFailureSignal,
        cancel: CancellationToken,
    ) -> Result<(), StorageRoleFailure> {
        let path = &self.path;
        match &self.read {
            ScanRead::Stat { fresh } => namespace.stat(path, *fresh).await.map(|_| ()),
            ScanRead::ReadLink => namespace.read_link(path).await.map(|_| ()),
            ScanRead::Listing {
                page,
                root,
                page_hint,
            } => {
                let request = ListRequest::new(path.clone(), cancel).with_page_hint(*page_hint);
                self.listing_probe(namespace, guard, request, *root, *page)
                    .await
            }
            ScanRead::InlineMetadata(plan) => self.inline_probe(namespace, metadata, *plan).await,
            ScanRead::Metadata(plan) => metadata.observe(path, *plan).await.map(|_| ()),
            ScanRead::BoundMetadata(plan, identity) => metadata
                .observe_bound(path, identity, *plan)
                .await
                .map(|_| ()),
            ScanRead::CopyMetadata(plan, identity) => metadata
                .observe_copy_bound(path, identity, *plan)
                .await
                .map(|_| ()),
            ScanRead::VersionMetadata(plan, version, identity) => metadata
                .observe_copy_bound_version(path, identity, version, *plan)
                .await
                .map(|_| ()),
        }
    }

    async fn inline_probe(
        &self,
        namespace: &GuardedNamespace,
        metadata: &GuardedMetadata,
        plan: ObservationPlan,
    ) -> Result<(), StorageRoleFailure> {
        let descriptor = namespace.stat(&self.path, true).await?;
        let matches = self.inline_descriptor.as_ref().is_some_and(|original| {
            original.source_identity == descriptor.source_identity
                && original.version == descriptor.version
                && original.kind == descriptor.kind
                && original.listing == descriptor.listing
        });
        if !matches && self.inline_descriptor.is_some() {
            // The original read no longer applies. Replay observes this fresh
            // descriptor normally; no cached facts or entries are emitted here.
            return Ok(());
        }
        match metadata.observe_listed(&descriptor, plan) {
            Some(result) if matches => result.map(|_| ()),
            // None is a valid answer from an inline role. The fresh stat above
            // verified connectivity; replay will decide if more I/O is needed.
            None if matches => Ok(()),
            _ => Err(super::stopped_failure(
                self.read.operation(),
                RemoteScanFailureKind::ConnectionLost,
            )),
        }
    }

    async fn target_changed(
        &self,
        namespace: &GuardedNamespace,
    ) -> Result<bool, StorageRoleFailure> {
        let (ScanRead::BoundMetadata(_, identity)
        | ScanRead::CopyMetadata(_, identity)
        | ScanRead::VersionMetadata(_, SourceVersion::Current, identity)) = &self.read
        else {
            return Ok(false);
        };
        // Only a current binding can be invalidated by disappearance of the
        // current name. A held handle may still describe the removed object.
        match namespace.stat(&self.path, true).await {
            Ok(current) => Ok(current.source_identity != *identity),
            Err(StorageRoleFailure::Entry(e)) if e.class() == FailureClass::NotFound => Ok(true),
            Err(error) => Err(error),
        }
    }

    async fn listing_probe(
        &self,
        namespace: &GuardedNamespace,
        guard: &ScanFailureSignal,
        request: ListRequest,
        root: Option<bool>,
        target_page: usize,
    ) -> Result<(), StorageRoleFailure> {
        let _cancel = CancelListing(request.cancel.clone());
        let mut read = ScanRead::listing(&request, root);
        // Use the raw stream here: a second guarded producer could read N+1 before
        // the probe of page N is dropped and contaminate the retained fresh guard.
        let pages: ListingStream = match root {
            Some(root) => namespace.inner.list_for_traversal(request, root),
            None => namespace.inner.list(request),
        };
        let pages = Arc::new(Mutex::new(pages));
        for page in 0..=target_page {
            let next_page = pages.clone();
            let next = guard
                .operation(&read, &self.path, async move {
                    next_page.lock().await.next().await.transpose()
                })
                .await?;
            let next = guard.checked_page(&read, &self.path, next)?;
            if next.is_none() || page == target_page {
                return Ok(());
            }
            read.advance_page();
        }
        Ok(())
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
