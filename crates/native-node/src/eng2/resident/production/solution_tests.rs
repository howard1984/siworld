use super::*;
use crate::eng2::producer::search_fixture;
use std::sync::atomic::{AtomicUsize, Ordering};

#[test]
fn found_before_settlement_rejection_never_enters_commit() {
    use std::sync::mpsc::sync_channel;

    let workers = rayon::ThreadPoolBuilder::new()
        .num_threads(1)
        .build()
        .unwrap();
    for (accepted, current, reason) in [
        (false, true, Some("template_settlement_self_check_failed")),
        (true, false, Some("stale_parent")),
        (true, true, None),
    ] {
        let directory = super::super::tests::directory();
        let events = block_events::Recorder::new(
            &directory,
            [1; 32],
            [4; 32],
            Some([5; 32]),
            &"6".repeat(64),
            &"7".repeat(64),
        );
        let production = Mutex::new(ProductionStatus::default());
        let header = Header {
            network: [1; 32],
            height: 7,
            parent: [2; 32],
            timestamp: 100,
            target: [255; 32],
            execution_commitment: [3; 32],
            body_commitment: [4; 32],
            nonce: 12,
        };
        let template = Template::new(&header).unwrap();
        let (batch, attempts, _) = search_fixture(header)
            .search_parallel(
                &workers,
                #[cfg(any(
                    target_os = "macos",
                    all(target_os = "linux", feature = "linux-miner")
                ))]
                super::super::super::producer::mac_mining::Mode::Fast,
                &mut NonceCursor::new(&workers),
                || SearchControl::Continue,
            )
            .unwrap();
        let Batch::Found(winner) = batch else {
            panic!("fixture did not find a block");
        };
        assert_eq!(attempts, 1);

        let (release, wait) = sync_channel(1);
        let (waiting, found) = sync_channel(1);
        let entered_commit = AtomicUsize::new(0);
        let still_current = std::sync::atomic::AtomicBool::new(true);
        let (verification_started, verifier_entered) = sync_channel(1);
        let staging = Staging::default();
        let mut verification = staging.settlement_check(template.id, move |_| {
            verification_started.send(()).unwrap();
            wait.recv().unwrap()
        });
        std::thread::scope(|scope| {
            let resolve = scope.spawn(|| {
                let mut first_poll = true;
                observe_solution(&events, &production, &winner.header, template, || {
                    resolve_verified_solution(
                        &winner.header,
                        &mut verification,
                        || {
                            if std::mem::take(&mut first_poll) {
                                waiting.send(()).unwrap();
                            }
                            Ok(still_current.load(Ordering::Acquire))
                        },
                        |verified| {
                            assert!(verified.matches(&winner.header));
                            entered_commit.fetch_add(1, Ordering::Relaxed);
                            Ok(Solution::Committed(()))
                        },
                    )
                })
                .unwrap()
            });
            let found_while_pending = found.recv_timeout(Duration::from_secs(5));
            let verifier_started = verifier_entered.recv_timeout(Duration::from_secs(5));
            let offers_before_release = entered_commit.load(Ordering::Relaxed);
            let blocks_before_release = production.lock().unwrap().blocks;
            still_current.store(current, Ordering::Release);
            release.send(accepted).unwrap();
            let outcome = resolve.join().unwrap();
            found_while_pending.unwrap();
            verifier_started.unwrap();
            assert_eq!(offers_before_release, 0);
            assert_eq!(blocks_before_release, 0);
            if let Some(reason) = reason {
                assert!(matches!(outcome, Solution::Discarded(code) if code == reason));
            } else {
                assert!(matches!(outcome, Solution::Committed(())));
            }
        });
        assert_eq!(
            entered_commit.load(Ordering::Relaxed),
            usize::from(reason.is_none())
        );
        assert_eq!(
            production.lock().unwrap().blocks,
            u64::from(reason.is_none())
        );
        assert_eq!(
            production.lock().unwrap().mining_accounting.discarded,
            u64::from(reason.is_some())
        );
        events.finish();
        std::fs::remove_dir_all(directory).unwrap();
    }
}

#[test]
fn cancelled_batch_winner_is_submitted_or_discarded_against_current_binding() {
    let workers = rayon::ThreadPoolBuilder::new()
        .num_threads(1)
        .build()
        .unwrap();
    for (parent, generation, revision, shutdown, reason) in [
        ([2; 32], 3, 6, false, None),
        ([8; 32], 4, 7, false, Some("stale_parent")),
        ([2; 32], 4, 6, false, Some("stale_template_generation")),
        ([2; 32], 3, 7, false, Some("stale_canonical_revision")),
        ([2; 32], 3, 6, true, Some("shutdown")),
    ] {
        let directory = super::super::tests::directory();
        let events = block_events::Recorder::new(
            &directory,
            [1; 32],
            [4; 32],
            Some([5; 32]),
            &"6".repeat(64),
            &"7".repeat(64),
        );
        let production = Mutex::new(ProductionStatus::default());
        let candidate = Candidate {
            generation: 3,
            header_revision: 6,
            policy_revision: 0,
            reservations: Vec::new(),
        };
        let template_header = Header {
            network: [1; 32],
            height: 7,
            parent: [2; 32],
            timestamp: 100,
            target: [255; 32],
            execution_commitment: [3; 32],
            body_commitment: [4; 32],
            nonce: 12,
        };
        let template = Template::new(&template_header).unwrap();
        let polls = AtomicUsize::new(0);
        let control = || {
            // Permit work preflight, lane setup, and one hash.
            if polls.fetch_add(1, Ordering::Relaxed) < 3 {
                SearchControl::Continue
            } else {
                SearchControl::Cancel
            }
        };
        let (batch, attempts, _) = search_fixture(template_header)
            .search_parallel(
                &workers,
                #[cfg(any(
                    target_os = "macos",
                    all(target_os = "linux", feature = "linux-miner")
                ))]
                super::super::super::producer::mac_mining::Mode::Fast,
                &mut NonceCursor::new(&workers),
                control,
            )
            .unwrap();
        assert!(control() == SearchControl::Cancel);
        let Batch::Found(winner) = batch else {
            panic!("cancelled batch lost its winning hash")
        };
        assert_eq!(attempts, 1);

        let mut submitted = false;
        let outcome = observe_solution(&events, &production, &winner.header, template, || {
            // These values stand in for the snapshot captured under the
            // canonical owner. The real production binding check is shared.
            let outcome = if shutdown {
                Solution::Discarded("shutdown")
            } else if let Some(reason) =
                candidate.invalid_binding(&winner.header, parent, generation, revision)
            {
                Solution::Discarded(reason)
            } else {
                submitted = true;
                Solution::Committed(())
            };
            Ok(outcome)
        })
        .unwrap();
        assert_eq!(submitted, reason.is_none());
        assert_eq!(production.lock().unwrap().blocks, u64::from(submitted));
        assert_eq!(production.lock().unwrap().mining_accounting.produced, 1);
        assert_eq!(
            production.lock().unwrap().mining_accounting.discarded,
            u64::from(!submitted)
        );
        events.finish();

        let records: Vec<Value> =
            std::fs::read_to_string(directory.join("native-block-events-0.jsonl"))
                .unwrap()
                .lines()
                .map(|line| serde_json::from_str(line).unwrap())
                .collect();
        let produced = &records[1];
        assert_eq!(produced["kind"], "native-block-produced");
        assert_eq!(produced["template_id"], crate::local::hex(&template.id));
        let end = records.last().unwrap();
        assert_eq!(end["kind"], "native-event-stream-end");
        if let Some(reason) = reason {
            assert!(matches!(outcome, Solution::Discarded(code) if code == reason));
            let discard = &records[2];
            assert_eq!(records.len(), 4);
            assert_eq!(discard["kind"], "native-solution-discarded");
            assert_eq!(discard["reason_code"], reason);
            assert_eq!(discard["height"], 7);
            assert_eq!(discard["template_id"], produced["template_id"]);
            assert_eq!(discard["block_id"], produced["block_id"]);
            for field in ["ip", "peer_address", "reward_address", "recipient"] {
                assert!(discard.get(field).is_none());
            }
        } else {
            assert!(matches!(outcome, Solution::Committed(())));
            assert_eq!(records.len(), 3);
        }
        drop(events);
        std::fs::remove_dir_all(directory).unwrap();
    }
}
