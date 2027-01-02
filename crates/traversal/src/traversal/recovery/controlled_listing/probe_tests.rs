//! Replacement roles must verify the failed read before ordinary replay.
use super::*;

fn acl_replacement(support: ObservationSupport) -> (Storage, Arc<Fixture>, Storage, Arc<Fixture>) {
    let before = supported().with(MetadataFamily::Acl, ObservationSupport::Supported);
    let (initial, old) = fixture_with_capabilities(vec![Ok(page(&["file"]))], None, before);
    let after = supported().with(MetadataFamily::Acl, support);
    let (new, roles) = fixture_with_capabilities(vec![], None, after);
    (initial, old, new, roles)
}

fn probe_denials() -> [(StorageRoleFailure, FailureClass); 2] {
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
    [
        (denied, FailureClass::PermissionDenied),
        (auth, FailureClass::Authentication),
    ]
}

#[tokio::test(start_paused = true)]
async fn ordinary_probe_prunes_unavailable_acl_and_still_verifies_the_failed_path() {
    for remaining in [ObservationMode::InlineOnly, ObservationMode::BestEffort] {
        for support in [
            ObservationSupport::Unsupported,
            ObservationSupport::NotApplicable,
        ] {
            let (initial, old, new, roles) = acl_replacement(support);
            *old.observation.write() = Some(Err(network_failure()));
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
        let (initial, old, new, roles) = acl_replacement(support);
        old.fail_inline.store(true, Ordering::Relaxed);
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
    for (failure, class) in probe_denials() {
        let (initial, old, new, roles) = acl_replacement(ObservationSupport::Unsupported);
        *old.observation.write() = Some(Err(network_failure()));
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
