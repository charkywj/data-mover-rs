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
    [
        (denied, FailureClass::PermissionDenied),
        (authentication_failure(), FailureClass::Authentication),
    ]
}

async fn drain(
    mut session: TraversalSession,
) -> (u64, Result<TraversalOutcome, TraversalTerminalFailure>) {
    let mut resumed = 0;
    let mut completed = Vec::new();
    while let Some(item) = session.next_item(&mut completed).await {
        if matches!(item, TraversalItem::Resumed(_)) {
            resumed += 1;
        }
    }
    let result = session.finish().await;
    (resumed, result)
}

async fn check_probe(
    initial: &Storage,
    new: Storage,
    request: TraversalRequest,
    refusal: Option<(FailureClass, Operation)>,
) {
    let (session, status) =
        recoverable_traversal(initial, request, policy(), reconnect(new)).unwrap();
    let (resumed, result) = drain(session).await;
    if let Some((class, operation)) = refusal {
        assert!(
            matches!(result, Err(TraversalTerminalFailure::Session(ref e))
            if e.class() == class && e.operation() == operation && e.transience() == Transience::Permanent),
            "{result:?}"
        );
    } else {
        assert!(
            matches!(result, Ok(TraversalOutcome::Completed(_))),
            "{result:?}"
        );
    }
    assert_eq!(status.counters().reconnect_attempts, 1);
    assert_eq!(
        status.counters().successful_recoveries,
        u64::from(refusal.is_none())
    );
    assert_eq!(resumed, u64::from(refusal.is_none()));
    assert!(status.failure_signal().failure().is_none());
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
            check_probe(&initial, new, request, None).await;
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
async fn inline_acl_probe_accepts_no_inline_answer_and_respects_replacement_support() {
    for (support, mode) in [
        (ObservationSupport::Supported, ObservationMode::InlineOnly),
        (ObservationSupport::Supported, ObservationMode::BestEffort),
        (ObservationSupport::Unsupported, ObservationMode::BestEffort),
        (
            ObservationSupport::NotApplicable,
            ObservationMode::BestEffort,
        ),
    ] {
        let (initial, old, new, roles) = acl_replacement(support);
        old.fail_inline.store(true, Ordering::Relaxed);
        // This role cannot answer observe_listed, which is a valid implementation.
        *roles.observation.write() = Some(Ok(MetadataObservations::default()));
        let plan = ObservationPlan::default().with_acl(mode);
        let request = TraversalRequest::new(StoragePath::root()).observation_plan(plan);
        check_probe(&initial, new, request, None).await;
        assert_eq!(*old.inline_plan.read(), Some(plan));
        assert_eq!(roles.fresh_stats.load(Ordering::Relaxed), 1);
        assert_eq!(
            *roles.fresh_path.read(),
            Some(StoragePath::new("file").unwrap())
        );
        let expected_inline = (support == ObservationSupport::Supported).then_some(plan);
        assert_eq!(*roles.inline_plan.read(), expected_inline);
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
        check_probe(&initial, new, request, Some((class, Operation::Observe))).await;
        assert_eq!(roles.fresh_stats.load(Ordering::Relaxed), 1);
        assert_eq!(
            *roles.fresh_path.read(),
            Some(StoragePath::new("file").unwrap())
        );
    }
}

fn mixed_observation() -> MetadataObservations {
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
    mixed.build().unwrap()
}

fn mixed_request() -> TraversalRequest {
    TraversalRequest::new(StoragePath::root()).observation_plan(
        ObservationPlan::default()
            .with_acl(ObservationMode::BestEffort)
            .with_xattrs(ObservationMode::BestEffort)
            .with_tags(ObservationMode::BestEffort),
    )
}

#[tokio::test(start_paused = true)]
async fn probe_throttling_cannot_mask_a_permanent_metadata_denial() {
    let (initial, old) = fixture_with_capabilities(vec![Ok(page(&["file"]))], None, supported());
    *old.observation.write() = Some(Err(network_failure()));
    let (new, roles) = fixture_with_capabilities(vec![], None, supported());
    *roles.observation.write() = Some(Ok(mixed_observation()));
    let request = mixed_request();
    check_probe(
        &initial,
        new,
        request,
        Some((FailureClass::PermissionDenied, Operation::Observe)),
    )
    .await;
}

#[tokio::test(start_paused = true)]
async fn ordinary_probe_keeps_a_denial_from_a_disconnected_listing_page() {
    let (initial, _) = fixture(vec![Err(network_failure())], None);
    let (new, _) = fixture(vec![Ok(mixed_page())], None);
    let request = TraversalRequest::new(StoragePath::root());
    check_probe(
        &initial,
        new,
        request,
        Some((FailureClass::PermissionDenied, Operation::Traverse)),
    )
    .await;
}

#[tokio::test(start_paused = true)]
async fn a_deliverable_best_effort_failure_is_not_a_session_refusal() {
    let (initial, old) = fixture_with_capabilities(vec![Ok(page(&["file"]))], None, supported());
    *old.observation.write() = Some(Err(network_failure()));
    let (new, roles) = fixture_with_capabilities(vec![Ok(page(&["file"]))], None, supported());
    let observed = MetadataObservationParts {
        acl: MetadataObservation::Failed {
            class: FailureClass::PermissionDenied,
            transience: Transience::Permanent,
        },
        ..Default::default()
    };
    *roles.observation.write() = Some(Ok(observed.build().unwrap()));
    let request = TraversalRequest::new(StoragePath::root())
        .observation_plan(ObservationPlan::default().with_acl(ObservationMode::BestEffort));
    let (mut session, status) =
        recoverable_traversal(&initial, request, policy(), reconnect(new)).unwrap();
    let mut delivered = false;
    let mut completed = Vec::new();
    while let Some(item) = session.next_item(&mut completed).await {
        if let TraversalItem::Entry(entry) = item
            && entry.path().as_str() == "file"
        {
            assert!(matches!(
                entry.metadata().acl(),
                MetadataObservation::Failed {
                    class: FailureClass::PermissionDenied,
                    ..
                }
            ));
            delivered = true;
        }
    }
    assert!(delivered);
    assert!(matches!(
        session.finish().await,
        Ok(TraversalOutcome::Completed(_))
    ));
    assert_eq!(status.counters().successful_recoveries, 1);
}

#[tokio::test(start_paused = true)]
async fn ordinary_mixed_refusal_survives_a_clean_replacement() {
    for operation in [Operation::Traverse, Operation::Observe] {
        let response = if operation == Operation::Traverse {
            mixed_page()
        } else {
            page(&["file"])
        };
        let (initial, roles) = fixture_with_capabilities(vec![Ok(response)], None, supported());
        *roles.observation.write() = Some(Ok(mixed_observation()));
        let (new, _) = fixture_with_capabilities(vec![], None, supported());
        for window in [Duration::ZERO, policy().recovery_window] {
            let mut recovery = policy();
            recovery.recovery_window = window;
            assert_original_refusal(
                &initial,
                new.clone(),
                (operation, FailureClass::PermissionDenied),
                0,
                recovery,
            )
            .await;
        }
    }
}

#[tokio::test(start_paused = true)]
async fn ordinary_replay_cannot_erase_a_new_mixed_refusal() {
    let (initial, _) = fixture_with_capabilities(vec![Err(network_failure())], None, supported());
    let (new, _) =
        fixture_with_capabilities(vec![Ok(page(&[])), Ok(mixed_page())], None, supported());
    assert_original_refusal(
        &initial,
        new,
        (Operation::Traverse, FailureClass::PermissionDenied),
        1,
        policy(),
    )
    .await;
}

async fn assert_original_refusal(
    initial: &Storage,
    new: Storage,
    (operation, class): (Operation, FailureClass),
    recoveries: u64,
    recovery: TraversalRecoveryPolicy,
) {
    let (session, status) =
        recoverable_traversal(initial, mixed_request(), recovery, reconnect(new)).unwrap();
    let (resumed, result) = drain(session).await;
    assert!(
        matches!(result, Err(TraversalTerminalFailure::Session(ref e))
        if e.class() == class && e.operation() == operation),
        "{result:?}"
    );
    assert_eq!(status.counters().reconnect_attempts, recoveries);
    assert_eq!(status.counters().successful_recoveries, recoveries);
    assert_eq!(resumed, recoveries);
    assert!(status.failure_signal().failure().is_none());
}

#[tokio::test(start_paused = true)]
async fn only_named_missing_children_may_be_ignored_on_a_disconnected_page() {
    use crate::storage::listing::ChildFailure;
    for named in [false, true] {
        let root = StoragePath::root();
        let mut mixed = mixed_page();
        mixed.failures.pop();
        let missing = if named {
            ChildFailure::vanished(&root, "gone").unwrap()
        } else {
            let failure = EntryOperationFailure::new(
                root.clone(),
                Operation::Traverse,
                FailureClass::NotFound,
                Transience::Permanent,
                "directory read failed",
            )
            .unwrap();
            ChildFailure::from_failure(&root, failure)
        };
        mixed.push_failure(missing);
        let (initial, _) = fixture(vec![Ok(mixed)], None);
        let (new, _) = fixture(vec![Ok(page(&[]))], None);
        let (session, status) = recoverable_traversal(
            &initial,
            TraversalRequest::new(root),
            policy(),
            reconnect(new),
        )
        .unwrap();
        let (resumed, result) = drain(session).await;
        if named {
            assert!(
                matches!(result, Ok(TraversalOutcome::Completed(_))),
                "{result:?}"
            );
        } else {
            assert!(
                matches!(result, Err(TraversalTerminalFailure::Session(ref e))
                if e.class() == FailureClass::NotFound),
                "{result:?}"
            );
        }
        assert_eq!(resumed, u64::from(named));
        assert_eq!(status.counters().reconnect_attempts, u64::from(named));
        assert!(status.failure_signal().failure().is_none());
    }
}

fn inline_mixed(class: FailureClass, transience: Transience) -> MetadataObservations {
    MetadataObservationParts {
        acl: MetadataObservation::Failed { class, transience },
        tags: MetadataObservation::Failed {
            class: FailureClass::Connectivity,
            transience: Transience::Transient,
        },
        ..Default::default()
    }
    .build()
    .unwrap()
}

#[tokio::test(start_paused = true)]
async fn a_later_inline_denial_invalidates_an_earlier_retryable_fault() {
    for (denial, class) in [
        (Err(authentication_failure()), FailureClass::Authentication),
        (
            Ok(inline_mixed(
                FailureClass::PermissionDenied,
                Transience::Permanent,
            )),
            FailureClass::PermissionDenied,
        ),
        (
            Ok(inline_mixed(FailureClass::Timeout, Transience::Permanent)),
            FailureClass::Timeout,
        ),
    ] {
        for fault in [
            Ok(inline_mixed(FailureClass::Throttled, Transience::Transient)),
            Err(network_failure()),
        ] {
            for names in [["a", "b"], ["b", "a"]] {
                let (initial, roles) =
                    fixture_with_capabilities(vec![Ok(page(&names))], None, supported());
                *roles.inline_responses.write() = HashMap::from([
                    (StoragePath::new("a").unwrap(), fault.clone()),
                    (StoragePath::new("b").unwrap(), denial.clone()),
                ]);
                let (new, _) = fixture_with_capabilities(vec![], None, supported());
                assert_original_refusal(&initial, new, (Operation::Observe, class), 0, policy())
                    .await;
            }
        }
    }
}
