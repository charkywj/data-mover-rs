//! Exercise ordinary and consumer-completed recovery with the same connected roles.
use super::*;
use crate::DslTraversalFilter;
use crate::model::{
    MetadataFamily, MetadataObservation, MetadataObservationParts, MetadataProvenance,
    MetadataRequirements, ObservationSupport, StorageTimestamp, TimePrecision, TimestampField,
    TimestampFields, TimestampMetadata,
};
use crate::traversal::recovery::tests::{permanent_item, waiting_recovery};
use crate::traversal::{
    RemoteScanFailure, TraversalCandidate, TraversalConfigurationError, TraversalDecision,
    TraversalFilter, TraversalOrder, TraversalReconnect, TraversalRecoveryCounters,
    TraversalRecoveryStatus, TraversalSession,
};

fn reconnect(storage: Storage) -> TraversalReconnect {
    Arc::new(move || {
        let next = storage.clone();
        Box::pin(async move { Ok(next) })
    })
}

fn supported() -> MetadataCapabilities {
    MetadataCapabilities::default().with(MetadataFamily::Timestamps, ObservationSupport::Supported)
}

fn modified_request() -> TraversalRequest {
    TraversalRequest::new(StoragePath::root())
        .filter(Arc::new(
            DslTraversalFilter::parse(Some("modified < 7d"), None).unwrap(),
        ))
        .observation_plan(ObservationPlan::default().with_timestamps(ObservationMode::InlineOnly))
}

// Subscribers can coalesce every update, including the last attempt before refusal.
async fn assert_refused_activity(
    mut updates: watch::Receiver<TraversalRecoveryState>,
    attempt: u64,
) {
    tokio::time::timeout(policy().recovery_window, async {
        while updates.changed().await.is_ok() {
            assert!(matches!(
                *updates.borrow_and_update(),
                TraversalRecoveryState::Recovering { .. }
            ));
        }
    })
    .await
    .unwrap();
    assert!(matches!(
        *updates.borrow(),
        TraversalRecoveryState::Recovering { attempt: last, .. } if last == attempt
    ));
}

async fn assert_field_refusal(
    session: TraversalSession,
    status: TraversalRecoveryStatus,
    field: TimestampField,
    attempts: u64,
) {
    assert_eq!(
        session.finish().await,
        Err(TraversalTerminalFailure::Configuration(
            TraversalConfigurationError::UnsupportedTimestampField(field)
        ))
    );
    // Even a subscriber joining after finish must be able to observe closure.
    assert_refused_activity(status.subscribe(), attempts).await;
    assert_eq!(
        status.counters(),
        TraversalRecoveryCounters {
            network_faults: 1,
            reconnect_attempts: attempts,
            successful_recoveries: 0,
        }
    );
    assert!(status.failure_signal().failure().is_none());
}

#[tokio::test(start_paused = true)]
async fn reconnect_refuses_missing_fields_before_probing_or_reporting_success() {
    for resume in [
        TraversalRecoveryResume::RestartRoot,
        TraversalRecoveryResume::Checkpoint,
    ] {
        for support in [
            ObservationSupport::Unknown,
            ObservationSupport::Unsupported,
            ObservationSupport::NotApplicable,
        ] {
            let (initial, _) =
                fixture_with_capabilities(vec![Err(network_failure())], None, supported());
            let caps = supported().with_timestamp_field(TimestampField::Modified, support);
            let (new, after) = fixture_with_capabilities(vec![], None, caps);
            let request = modified_request().order(TraversalOrder::Blocks);
            let (mut session, status) = recoverable_traversal(
                &initial,
                request,
                TraversalRecoveryPolicy { resume, ..policy() },
                reconnect(new),
            )
            .unwrap();
            let updates = status.subscribe();
            while let Some(item) = session.next_item(&mut Vec::new()).await {
                assert!(!matches!(item, TraversalItem::Resumed(_)));
            }
            assert_field_refusal(session, status, TimestampField::Modified, 1).await;
            assert_refused_activity(updates, 1).await;
            assert_eq!(after.listings.load(Ordering::Relaxed), 0);
            assert_eq!(after.stats.load(Ordering::Relaxed), 0);
        }
    }
}

#[tokio::test(start_paused = true)]
async fn controlled_reconnect_compares_effective_time_support() {
    let explicit =
        supported().with_timestamp_field(TimestampField::Modified, ObservationSupport::Supported);
    assert_equivalent_connections(supported(), explicit, modified_request()).await;
}

fn uniform_fields(support: ObservationSupport) -> MetadataCapabilities {
    TimestampField::ALL
        .into_iter()
        .fold(MetadataCapabilities::default(), |caps, field| {
            caps.with_timestamp_field(field, support)
        })
}

#[tokio::test(start_paused = true)]
async fn required_timestamps_reject_all_unsupported_fields_before_listing_without_a_filter() {
    let (initial, roles) = fixture_with_capabilities(
        vec![],
        None,
        uniform_fields(ObservationSupport::Unsupported),
    );
    let request = TraversalRequest::new(StoragePath::root())
        .observation_plan(ObservationPlan::default().with_timestamps(ObservationMode::Required));
    let (mut session, _) =
        recoverable_traversal(&initial, request, policy(), reconnect(initial.clone())).unwrap();
    assert!(session.next_item(&mut Vec::new()).await.is_none());
    assert_eq!(
        session.finish().await,
        Err(TraversalTerminalFailure::Configuration(
            TraversalConfigurationError::UnsupportedMetadata(MetadataFamily::Timestamps)
        ))
    );
    assert_eq!(roles.listings.load(Ordering::Relaxed), 0);
}

#[tokio::test(start_paused = true)]
async fn controlled_reconnect_accepts_uniform_negative_timestamp_declarations() {
    for support in [
        ObservationSupport::Unsupported,
        ObservationSupport::NotApplicable,
    ] {
        let family = MetadataCapabilities::default().with(MetadataFamily::Timestamps, support);
        let request = TraversalRequest::new(StoragePath::root());
        assert_equivalent_connections(family, uniform_fields(support), request).await;
    }
}

async fn assert_equivalent_connections(
    family: MetadataCapabilities,
    fields: MetadataCapabilities,
    request: TraversalRequest,
) {
    for (before, after) in [(family, fields), (fields, family)] {
        let (initial, _) = fixture_with_capabilities(vec![Err(network_failure())], None, before);
        let (new, roles) = fixture_with_capabilities(vec![], None, after);
        let mut request = request.clone();
        request.consumer_completion_budget = NonZeroUsize::new(1024 * 1024);
        let (mut session, status) =
            recoverable_traversal(&initial, request, policy(), reconnect(new)).unwrap();
        assert!(session.next_item(&mut Vec::new()).await.is_none());
        let result = session.finish().await;
        assert!(
            matches!(result, Ok(TraversalOutcome::Completed(_))),
            "{result:?}"
        );
        assert_eq!(roles.listings.load(Ordering::Relaxed), 1);
        assert_eq!(status.counters().successful_recoveries, 1);
        assert!(status.failure_signal().failure().is_none());
    }
}

#[derive(Debug)]
struct NeedsAccessAndModification;

impl TraversalFilter for NeedsAccessAndModification {
    fn required_metadata(&self) -> MetadataRequirements {
        MetadataRequirements::NONE
    }
    fn required_timestamp_fields(&self) -> TimestampFields {
        TimestampFields::MODIFIED.with(TimestampField::Accessed)
    }
    fn decide(&self, _: &TraversalCandidate<'_>) -> TraversalDecision {
        unreachable!("all listings fail before delivering a candidate")
    }
}

// A second reset must not let a later connection reuse the previous admission.
#[tokio::test(start_paused = true)]
async fn every_probe_checks_all_fields_before_reading_the_failed_page() {
    let (initial, _) = fixture_with_capabilities(vec![Err(network_failure())], None, supported());
    let (broken, first) =
        fixture_with_capabilities(vec![Err(network_failure())], None, supported());
    let caps =
        supported().with_timestamp_field(TimestampField::Accessed, ObservationSupport::Unknown);
    let (rejected, second) = fixture_with_capabilities(vec![Err(network_failure())], None, caps);
    let calls = AtomicUsize::new(0);
    let request = TraversalRequest::new(StoragePath::root())
        .filter(Arc::new(NeedsAccessAndModification))
        .observation_plan(ObservationPlan::default().with_timestamps(ObservationMode::Required));
    let (mut session, status) = recoverable_traversal(
        &initial,
        request,
        policy(),
        Arc::new(move || {
            let next = if calls.fetch_add(1, Ordering::Relaxed) == 0 {
                broken.clone()
            } else {
                rejected.clone()
            };
            Box::pin(async move { Ok(next) })
        }),
    )
    .unwrap();
    assert!(session.next_item(&mut Vec::new()).await.is_none());
    assert_field_refusal(session, status, TimestampField::Accessed, 2).await;
    assert_eq!(first.listings.load(Ordering::Relaxed), 1);
    assert_eq!(second.listings.load(Ordering::Relaxed), 0);
}

#[tokio::test(start_paused = true)]
async fn controlled_reconnect_still_rejects_changed_effective_capabilities() {
    let stale =
        supported().with_timestamp_field(TimestampField::Modified, ObservationSupport::Unknown);
    let degraded = MetadataCapabilities::default()
        .with_timestamp_field(TimestampField::Accessed, ObservationSupport::Supported)
        .with_timestamp_field(TimestampField::Created, ObservationSupport::Supported);
    let acl = supported().with(MetadataFamily::Acl, ObservationSupport::Supported);
    // A disconnected role can change its cached answers before reconnect returns.
    for (invalidated, replacement) in [
        (
            supported(),
            supported().with_timestamp_field(TimestampField::Accessed, ObservationSupport::Unknown),
        ),
        (
            supported(),
            supported()
                .with_timestamp_field(TimestampField::Modified, ObservationSupport::Unsupported),
        ),
        (supported(), acl),
        (stale, degraded),
        (stale, stale),
        (acl, acl),
    ] {
        let (initial, old) =
            fixture_with_capabilities(vec![Err(network_failure())], None, supported());
        let (new, roles) = fixture_with_capabilities(vec![], None, replacement);
        let mut request = modified_request();
        request.consumer_completion_budget = NonZeroUsize::new(1024 * 1024);
        let (mut session, status) = recoverable_traversal(
            &initial,
            request,
            policy(),
            Arc::new(move || {
                *old.capabilities.write() = invalidated;
                let next = new.clone();
                Box::pin(async move { Ok(next) })
            }),
        )
        .unwrap();
        assert!(session.next_item(&mut Vec::new()).await.is_none());
        let result = session.finish().await;
        assert!(
            matches!(&result, Err(TraversalTerminalFailure::Session(f)) if f.class()==FailureClass::Conflict),
            "{result:?}"
        );
        assert_eq!(roles.stats.load(Ordering::Relaxed), 0);
        assert_eq!(roles.listings.load(Ordering::Relaxed), 0);
        assert_eq!(status.counters().successful_recoveries, 0);
    }
}

#[tokio::test(start_paused = true)]
async fn ordinary_recovery_accepts_changes_outside_the_filter_and_preserves_reporting() {
    let (initial, _) = fixture_with_capabilities(vec![Err(network_failure())], None, supported());
    let caps =
        supported().with_timestamp_field(TimestampField::Accessed, ObservationSupport::Unknown);
    let (new, roles) = fixture_with_capabilities(vec![], None, caps);
    let (mut session, status) =
        recoverable_traversal(&initial, modified_request(), policy(), reconnect(new)).unwrap();
    assert!(matches!(
        session.next_item(&mut Vec::new()).await,
        Some(TraversalItem::Resumed(_))
    ));
    assert!(session.next_item(&mut Vec::new()).await.is_none());
    assert!(matches!(
        session.finish().await,
        Ok(TraversalOutcome::Completed(_))
    ));
    assert_eq!(roles.listings.load(Ordering::Relaxed), 2); // probe, then replay
    assert_eq!(status.counters().successful_recoveries, 1);
    assert!(status.failure_signal().failure().is_none());
}

#[tokio::test(start_paused = true)]
async fn metadata_probe_cannot_run_on_a_rejected_connection() {
    // "file" fails once and may already be queued by the original attempt
    // when its full observation succeeds. "other" fails every inline read.
    for name in ["file", "other"] {
        let (initial, before) =
            fixture_with_capabilities(vec![Ok(page(&[name]))], None, supported());
        before.fail_inline.store(true, Ordering::Relaxed);
        let (new, after) = fixture(vec![], None);
        let (mut session, status) =
            recoverable_traversal(&initial, modified_request(), policy(), reconnect(new)).unwrap();
        let mut entries = Vec::new();
        while let Some(item) = session.next_item(&mut Vec::new()).await {
            match item {
                TraversalItem::Resumed(_) => panic!("rejected connection was installed"),
                TraversalItem::Entry(entry) => entries.push(entry.path().as_str().to_owned()),
                _ => {}
            }
        }
        assert!(
            entries.is_empty() || (name == "file" && entries == ["file"]),
            "{entries:?}"
        );
        assert_field_refusal(session, status, TimestampField::Modified, 1).await;
        assert_eq!(after.stats.load(Ordering::Relaxed), 0);
        assert_eq!(after.listings.load(Ordering::Relaxed), 0);
    }
}

#[tokio::test(start_paused = true)]
async fn controlled_recovery_keeps_the_admission_across_repeated_disconnects() {
    let (initial, old) = fixture_with_capabilities(vec![Err(network_failure())], None, supported());
    let explicit =
        supported().with_timestamp_field(TimestampField::Modified, ObservationSupport::Supported);
    let (middle, intermediate) =
        fixture_with_capabilities(vec![Err(network_failure())], None, explicit);
    let (last, roles) = fixture_with_capabilities(vec![], None, supported());
    let mut request = modified_request();
    request.consumer_completion_budget = NonZeroUsize::new(1024 * 1024);
    let calls = AtomicUsize::new(0);
    let (mut session, status) = recoverable_traversal(
        &initial,
        request,
        policy(),
        Arc::new(move || {
            let next = if calls.fetch_add(1, Ordering::Relaxed) == 0 {
                *old.capabilities.write() = MetadataCapabilities::default();
                middle.clone()
            } else {
                *intermediate.capabilities.write() = MetadataCapabilities::default();
                last.clone()
            };
            Box::pin(async move { Ok(next) })
        }),
    )
    .unwrap();
    assert!(session.next_item(&mut Vec::new()).await.is_none());
    let result = session.finish().await;
    assert!(
        matches!(result, Ok(TraversalOutcome::Completed(_))),
        "{result:?}"
    );
    assert_eq!(roles.listings.load(Ordering::Relaxed), 1);
    assert_eq!(status.counters().reconnect_attempts, 2);
    assert_eq!(status.counters().successful_recoveries, 1);
    assert!(status.failure_signal().failure().is_none());
}

#[tokio::test(start_paused = true)]
async fn concurrent_and_late_failures_share_the_original_capability_conflict() {
    let changed =
        supported().with_timestamp_field(TimestampField::Accessed, ObservationSupport::Unknown);
    let (initial, old) = fixture_with_capabilities(vec![], None, supported());
    let (new, _) = fixture_with_capabilities(vec![], None, changed);
    let (listing, _, counters) = setup(&initial, new);
    let connection = listing.connection;
    let lease = connection.lease();
    let fault = RemoteScanFailure {
        backend: initial.kind(),
        operation: Operation::Traverse,
        path: StoragePath::root(),
        kind: RemoteScanFailureKind::ConnectionLost,
        operation_timeout: Duration::from_millis(500),
        source: Some(network_failure()),
    };
    *old.capabilities.write() = changed;
    let (first, second) = tokio::join!(
        connection.retry(&lease, fault.clone()),
        connection.retry(&lease, fault.clone()),
    );
    let late = connection.retry(&lease, fault).await;
    for result in [first, second, late] {
        assert!(
            matches!(result, Err(StorageRoleFailure::Session(f)) if f.class() == FailureClass::Conflict)
        );
    }
    assert_eq!(lease.generation(), connection.lease().generation());
    assert_eq!(
        counters.snapshot(),
        TraversalRecoveryCounters {
            network_faults: 1,
            reconnect_attempts: 1,
            successful_recoveries: 0,
        }
    );
}

#[derive(Debug)]
struct HasModified;

impl TraversalFilter for HasModified {
    fn required_metadata(&self) -> MetadataRequirements {
        MetadataRequirements::NONE
    }

    fn required_timestamp_fields(&self) -> TimestampFields {
        TimestampFields::MODIFIED
    }

    fn decide(&self, candidate: &TraversalCandidate<'_>) -> TraversalDecision {
        TraversalDecision {
            emit: candidate.modified.is_some(),
            ..TraversalDecision::unfiltered(candidate.kind)
        }
    }
}

fn has_modified_request(mode: ObservationMode) -> TraversalRequest {
    TraversalRequest::new(StoragePath::root())
        .filter(Arc::new(HasModified))
        .observation_plan(ObservationPlan::default().with_timestamps(mode))
}

fn with_modified() -> MetadataObservations {
    MetadataObservationParts {
        timestamps: MetadataObservation::Value {
            value: TimestampMetadata {
                accessed: None,
                modified: Some(StorageTimestamp::new(42, TimePrecision::Nanoseconds).unwrap()),
                created: None,
            },
            provenance: MetadataProvenance::AdditionalCall,
        },
        ..Default::default()
    }
    .build()
    .unwrap()
}

#[tokio::test(start_paused = true)]
async fn controlled_observation_keeps_admission_when_the_listing_role_loses_its_cache() {
    let empty = MetadataCapabilities::default()
        .with(MetadataFamily::Timestamps, ObservationSupport::Unsupported);
    let caps = empty.with_timestamp_field(TimestampField::Modified, ObservationSupport::Supported);
    for mode in [ObservationMode::BestEffort, ObservationMode::Required] {
        let (initial, old) = fixture_with_capabilities(vec![Ok(page(&["file"]))], None, caps);
        *old.on_list.write() = Some(empty);
        *old.observation.write() = Some(Err(network_failure()));
        let (new, after) = fixture_with_capabilities(vec![], None, caps);
        *after.observation.write() = Some(Ok(with_modified()));
        let mut request = has_modified_request(mode);
        request.consumer_completion_budget = NonZeroUsize::new(1024 * 1024);
        let (mut session, status) =
            recoverable_traversal(&initial, request, policy(), reconnect(new)).unwrap();
        let mut feedback = Vec::new();
        let mut files = Vec::new();
        while let Some(item) = session.next_item(&mut feedback).await {
            let TraversalItem::ConsumerEntry(work) = item else {
                panic!("unexpected {item:?}")
            };
            files.push(work.1.path().as_str().to_owned());
            feedback.push((work.0, true));
        }
        let Ok(TraversalOutcome::Completed(done)) = session.finish().await else {
            panic!("expected a successful observation after reconnect")
        };
        assert_eq!((done.totals.emitted, done.totals.filtered), (1, 0));
        assert_eq!(files, ["file"]);
        assert_eq!(status.counters().successful_recoveries, 1);
        assert_eq!(after.fresh_stats.load(Ordering::Relaxed), 2);
        assert!(status.failure_signal().failure().is_none());
    }
}

#[tokio::test(start_paused = true)]
async fn ordinary_recovery_refuses_a_downgrade_during_the_probe_before_reporting_success() {
    for resume in [
        TraversalRecoveryResume::RestartRoot,
        TraversalRecoveryResume::Checkpoint,
    ] {
        let (initial, _) =
            fixture_with_capabilities(vec![Err(network_failure())], None, supported());
        let (new, roles) = fixture_with_capabilities(vec![], None, supported());
        *roles.on_list.write() = Some(MetadataCapabilities::default());
        let (mut session, status) = recoverable_traversal(
            &initial,
            modified_request().order(TraversalOrder::Blocks),
            TraversalRecoveryPolicy { resume, ..policy() },
            reconnect(new),
        )
        .unwrap();
        let drain = async {
            while let Some(item) = session.next_item(&mut Vec::new()).await {
                assert!(!matches!(item, TraversalItem::Resumed(_)));
            }
        };
        tokio::join!(drain, assert_refused_activity(status.subscribe(), 1));
        assert_field_refusal(session, status, TimestampField::Modified, 1).await;
        assert_eq!(roles.listings.load(Ordering::Relaxed), 1);
    }
}

#[tokio::test(start_paused = true)]
async fn verified_admission_survives_backpressure_before_replay() {
    let (initial, _) = fixture_with_capabilities(vec![Err(network_failure())], None, supported());
    let (new, roles) = fixture_with_capabilities(vec![Ok(page(&["file"]))], None, supported());
    *roles.observation.write() = Some(Ok(with_modified()));
    let (source, signal) = ScanFailureSignal::source(&initial, None).unwrap();
    let (mut recovery, mut output, _) = waiting_recovery();
    recovery.request = has_modified_request(ObservationMode::BestEffort);
    recovery.policy = policy();
    recovery.failure = ScanFailureSignal::new(initial.kind(), None);
    recovery.reconnect = reconnect(new);
    // Hold the only output permit. No listing size or scheduling decision can let
    // Resumed through until the test has invalidated the role after verification.
    recovery.producer.send(permanent_item()).await.unwrap();
    let (tx, rx) = tokio::sync::oneshot::channel();
    recovery.producer.completion = Some(tx);
    let mut updates = recovery.state.subscribe();
    let counters = recovery.counters.clone();
    let task = tokio::spawn(recovery.run(source, signal));
    tokio::time::timeout(
        policy().recovery_window,
        updates
            .wait_for(|state| matches!(state, TraversalRecoveryState::Running { recoveries: 1 })),
    )
    .await
    .unwrap()
    .unwrap();
    assert_eq!(roles.listings.load(Ordering::Relaxed), 1);
    *roles.capabilities.write() = MetadataCapabilities::default()
        .with(MetadataFamily::Timestamps, ObservationSupport::Unsupported);

    assert!(matches!(
        output.recv().await,
        Some(TraversalItem::Failure(_))
    ));
    assert!(matches!(
        output.recv().await,
        Some(TraversalItem::Resumed(_))
    ));
    assert!(
        matches!(output.recv().await, Some(TraversalItem::Entry(file)) if file.path().as_str() == "file")
    );
    assert!(output.recv().await.is_none());
    task.await.unwrap();
    assert!(matches!(
        rx.await.unwrap(),
        Ok(TraversalOutcome::Completed(_))
    ));
    assert_eq!(counters.snapshot().successful_recoveries, 1);
}

async fn assert_replay_conflict(initial: Storage, new: Storage, mode: ObservationMode) {
    let mut request = has_modified_request(mode);
    request.consumer_completion_budget = NonZeroUsize::new(1024 * 1024);
    let (mut session, status) =
        recoverable_traversal(&initial, request, policy(), reconnect(new)).unwrap();
    assert!(session.next_item(&mut Vec::new()).await.is_none());
    let result = session.finish().await;
    assert!(
        matches!(&result, Err(TraversalTerminalFailure::Session(f)) if f.class() == FailureClass::Conflict),
        "{result:?}"
    );
    assert_eq!(status.counters().reconnect_attempts, 1);
    assert_eq!(status.counters().successful_recoveries, 0);
}

#[tokio::test(start_paused = true)]
async fn controlled_listing_rejects_downgrade_during_replay() {
    let explicit =
        supported().with_timestamp_field(TimestampField::Modified, ObservationSupport::Supported);
    for (before, after) in [(supported(), explicit), (explicit, supported())] {
        let (initial, _) = fixture_with_capabilities(vec![Err(network_failure())], None, before);
        let (new, roles) = fixture_with_capabilities(vec![Ok(page(&["file"]))], None, after);
        *roles.on_list.write() = Some(
            after.with_timestamp_field(TimestampField::Modified, ObservationSupport::Unsupported),
        );
        assert_replay_conflict(initial, new, ObservationMode::InlineOnly).await;
        assert_eq!(roles.listings.load(Ordering::Relaxed), 1);
    }
}

#[tokio::test(start_paused = true)]
async fn controlled_metadata_rejects_downgrade_during_replay_even_with_a_value() {
    let (initial, old) = fixture_with_capabilities(vec![Ok(page(&["file"]))], None, supported());
    *old.observation.write() = Some(Err(network_failure()));
    let (new, roles) = fixture_with_capabilities(vec![], None, supported());
    *roles.observation.write() = Some(Ok(with_modified()));
    *roles.on_observe.write() = Some(
        supported().with_timestamp_field(TimestampField::Modified, ObservationSupport::Unsupported),
    );
    assert_replay_conflict(initial, new, ObservationMode::BestEffort).await;
    assert!(roles.on_observe.read().is_none());
}

#[tokio::test(start_paused = true)]
async fn ordinary_probe_prunes_unavailable_acl_and_still_verifies_the_failed_path() {
    for remaining in [ObservationMode::InlineOnly, ObservationMode::BestEffort] {
        for support in [
            ObservationSupport::Unsupported,
            ObservationSupport::NotApplicable,
        ] {
            let before = supported().with(MetadataFamily::Acl, ObservationSupport::Supported);
            let (initial, old) = fixture_with_capabilities(vec![Ok(page(&["file"]))], None, before);
            *old.observation.write() = Some(Err(network_failure()));
            let (new, roles) = fixture_with_capabilities(
                vec![],
                None,
                supported().with(MetadataFamily::Acl, support),
            );
            *roles.observation.write() = Some(Ok(with_modified()));
            let plan = ObservationPlan::default()
                .with_acl(ObservationMode::BestEffort)
                .with_timestamps(remaining);
            let request = modified_request().observation_plan(plan);
            let (mut session, status) =
                recoverable_traversal(&initial, request, policy(), reconnect(new)).unwrap();
            while session.next_item(&mut Vec::new()).await.is_some() {}
            let result = session.finish().await;
            assert!(
                matches!(result, Ok(TraversalOutcome::Completed(_))),
                "{result:?}"
            );
            assert_eq!(status.counters().reconnect_attempts, 1);
            assert_eq!(status.counters().successful_recoveries, 1);
            assert_eq!(roles.listings.load(Ordering::Relaxed), 1);
            let file = Some(StoragePath::new("file").unwrap());
            if remaining == ObservationMode::InlineOnly {
                assert_eq!(*roles.fresh_path.read(), file);
                assert!(roles.observed_plan.read().is_none());
                assert_eq!(roles.fresh_stats.load(Ordering::Relaxed), 1);
            } else {
                assert_eq!(*roles.observed_path.read(), file);
                assert_eq!(
                    *roles.observed_plan.read(),
                    Some(ObservationPlan::default().with_timestamps(remaining))
                );
            }
        }
    }
}

#[tokio::test(start_paused = true)]
async fn unavailable_inline_acl_probes_the_original_path_without_the_old_plan() {
    for support in [
        ObservationSupport::Unsupported,
        ObservationSupport::NotApplicable,
    ] {
        let before = supported().with(MetadataFamily::Acl, ObservationSupport::Supported);
        let (initial, old) = fixture_with_capabilities(vec![Ok(page(&["file"]))], None, before);
        old.fail_inline.store(true, Ordering::Relaxed);
        let (new, roles) =
            fixture_with_capabilities(vec![], None, supported().with(MetadataFamily::Acl, support));
        // This role cannot answer observe_listed, which is a valid implementation.
        *roles.observation.write() = Some(Ok(MetadataObservations::default()));
        let request = TraversalRequest::new(StoragePath::root())
            .observation_plan(ObservationPlan::default().with_acl(ObservationMode::BestEffort));
        let (mut session, status) =
            recoverable_traversal(&initial, request, policy(), reconnect(new)).unwrap();
        while session.next_item(&mut Vec::new()).await.is_some() {}
        let result = session.finish().await;
        assert_eq!(status.counters().reconnect_attempts, 1);
        assert!(matches!(result, Ok(TraversalOutcome::Completed(_))));
        assert_eq!(status.counters().successful_recoveries, 1);
        assert_eq!(roles.fresh_stats.load(Ordering::Relaxed), 1);
        assert_eq!(
            *roles.fresh_path.read(),
            Some(StoragePath::new("file").unwrap())
        );
        assert!(roles.inline_plan.read().is_none());
        assert!(roles.observed_plan.read().is_none());
    }
}

#[tokio::test(start_paused = true)]
async fn permanent_probe_denial_is_not_retried_as_the_original_disconnect() {
    let denied = StorageRoleFailure::Entry(
        EntryOperationFailure::new(
            StoragePath::new("file").unwrap(),
            Operation::Observe,
            FailureClass::PermissionDenied,
            Transience::Permanent,
            "stat denied",
        )
        .unwrap(),
    );
    let auth = StorageRoleFailure::Session(
        BackendSessionFailure::new(
            Operation::Observe,
            FailureClass::Authentication,
            Transience::Permanent,
            "authentication failed",
        )
        .unwrap(),
    );
    for (failure, class) in [
        (denied, FailureClass::PermissionDenied),
        (auth, FailureClass::Authentication),
    ] {
        let before = supported().with(MetadataFamily::Acl, ObservationSupport::Supported);
        let (initial, old) = fixture_with_capabilities(vec![Ok(page(&["file"]))], None, before);
        *old.observation.write() = Some(Err(network_failure()));
        let after = supported().with(MetadataFamily::Acl, ObservationSupport::Unsupported);
        let (new, roles) = fixture_with_capabilities(vec![], None, after);
        *roles.fresh_error.write() = Some(failure);
        let request = modified_request().observation_plan(
            ObservationPlan::default()
                .with_acl(ObservationMode::BestEffort)
                .with_timestamps(ObservationMode::InlineOnly),
        );
        let (mut session, status) =
            recoverable_traversal(&initial, request, policy(), reconnect(new)).unwrap();
        while let Some(item) = session.next_item(&mut Vec::new()).await {
            assert!(!matches!(item, TraversalItem::Resumed(_)));
        }
        let result = session.finish().await;
        assert_eq!(status.counters().reconnect_attempts, 1);
        assert_eq!(status.counters().successful_recoveries, 0);
        assert!(
            matches!(result, Err(TraversalTerminalFailure::Session(ref e))
            if e.class() == class && e.operation() == Operation::Observe && e.transience()==Transience::Permanent),
            "{result:?}"
        );
        assert_eq!(roles.fresh_stats.load(Ordering::Relaxed), 1);
        assert_eq!(
            *roles.fresh_path.read(),
            Some(StoragePath::new("file").unwrap())
        );
        assert!(status.failure_signal().failure().is_none());
    }
}

#[tokio::test(start_paused = true)]
async fn probe_throttling_cannot_mask_a_permanent_metadata_denial() {
    let (initial, old) = fixture_with_capabilities(vec![Ok(page(&["file"]))], None, supported());
    *old.observation.write() = Some(Err(network_failure()));
    let (new, roles) = fixture_with_capabilities(vec![], None, supported());
    let mixed = MetadataObservationParts {
        acl: MetadataObservation::Failed {
            class: FailureClass::Throttled,
            transience: Transience::Transient,
        },
        xattrs: MetadataObservation::Failed {
            class: FailureClass::PermissionDenied,
            transience: Transience::Permanent,
        },
        tags: MetadataObservation::Failed {
            class: FailureClass::Connectivity,
            transience: Transience::Transient,
        },
        ..Default::default()
    };
    *roles.observation.write() = Some(Ok(mixed.build().unwrap()));
    let request = TraversalRequest::new(StoragePath::root()).observation_plan(
        ObservationPlan::default()
            .with_acl(ObservationMode::BestEffort)
            .with_xattrs(ObservationMode::BestEffort)
            .with_tags(ObservationMode::BestEffort),
    );
    let (mut session, status) =
        recoverable_traversal(&initial, request, policy(), reconnect(new)).unwrap();
    while let Some(item) = session.next_item(&mut Vec::new()).await {
        assert!(!matches!(item, TraversalItem::Resumed(_)));
    }
    let result = session.finish().await;
    assert!(
        matches!(result, Err(TraversalTerminalFailure::Session(ref e))
        if e.class() == FailureClass::PermissionDenied),
        "{result:?}"
    );
    assert_eq!(status.counters().reconnect_attempts, 1);
    assert_eq!(status.counters().successful_recoveries, 0);
    assert!(status.failure_signal().failure().is_none());
}
