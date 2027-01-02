//! Hold the public output queue full until the replacement connection is ready.
use super::*;
use crate::model::MAX_HISTORY_RECORDS;
use crate::traversal::DEFAULT_MAX_BUFFERED_ITEMS;

fn long_history() -> SourceDescriptor {
    let mut child = descriptor(StoragePath::new("z").unwrap(), EntryKind::File);
    let records = (0..=MAX_HISTORY_RECORDS)
        .map(|i| {
            VersionRecord::from_listing(
                format!("rev{i}"),
                i == MAX_HISTORY_RECORDS,
                RecordKind::Object {
                    size: 0,
                    etag: "t".into(),
                    modified: None,
                },
                child.source_identity.clone(),
            )
            .unwrap()
        })
        .collect();
    child.listing.history = Some(Box::new(
        ObjectHistory::whole(records, HistoryOrder::Server).unwrap(),
    ));
    child
}

pub(super) fn interrupted_listing(request: ListRequest) -> ListingStream {
    ListingStream::from_producer(request.path.clone(), move |sink| async move {
        let files = (0..DEFAULT_MAX_BUFFERED_ITEMS.get())
            .map(|i| {
                descriptor(
                    StoragePath::new(format!("p{i:04}")).unwrap(),
                    EntryKind::File,
                )
            })
            .collect();
        for files in [files, vec![long_history()]] {
            let page = ListingPage::from_descriptors(&request.path, files, vec![], 0);
            if sink.send(page).await.is_err() {
                return;
            }
        }
        // Let the first history segment reach the blocked output before the next page fails.
        sleep(Duration::from_millis(5)).await;
        sink.fail(network_failure()).await;
    })
}

fn interrupted_source() -> Storage {
    fixture_storage(Fixture {
        fails: true,
        first_page: false,
        metadata: MetadataMode::Healthy,
        children: Children::BackpressuredHistory,
    })
}

#[tokio::test(start_paused = true)]
async fn restart_drains_the_last_history_segment_before_resumed() {
    let initial = interrupted_source();
    let (mut session, status) = recoverable_traversal(
        &initial,
        TraversalRequest::new(StoragePath::root()),
        TraversalRecoveryPolicy {
            resume: TraversalRecoveryResume::RestartRoot,
            ..policy()
        },
        reconnect(false, Arc::new(AtomicUsize::new(0))),
    )
    .unwrap();
    let mut updates = status.subscribe();
    timeout(
        Duration::from_secs(1),
        updates
            .wait_for(|state| matches!(state, TraversalRecoveryState::Running { recoveries: 1 })),
    )
    .await
    .unwrap()
    .unwrap();
    let mut segments = Vec::new();
    let mut resumed = false;
    let mut completed = Vec::new();
    while let Some(item) = session.next_item(&mut completed).await {
        match item {
            TraversalItem::Entry(e) => {
                let Some(h) = e.history() else { continue };
                assert!(!resumed);
                segments.push((h.segment(), h.is_complete(), h.records().len()));
            }
            TraversalItem::Resumed(_) => {
                assert_eq!(segments, [(0, false, MAX_HISTORY_RECORDS), (1, true, 1)]);
                assert!(!resumed);
                resumed = true;
            }
            _ => {}
        }
    }
    assert!(resumed);
    assert!(matches!(
        session.finish().await,
        Ok(TraversalOutcome::Completed(_))
    ));
    assert!(matches!(
        *updates.borrow(),
        TraversalRecoveryState::Running { recoveries: 1 }
    ));
    assert_eq!(status.counters().successful_recoveries, 1);
    assert!(status.failure_signal().failure().is_none());
}
