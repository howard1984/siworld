//! Resident nonce work. Every lane owns one disjoint range in a bounded batch.
use super::*;
use rayon::prelude::*;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Instant;

pub(crate) enum Batch {
    Found(ProducedBlock),
    Pending(Work),
    Warming(Work),
    Paused(Work),
    Cancelled,
    Exhausted,
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum SearchControl {
    Continue,
    Pause,
    Cancel,
}

const ATTEMPTS_PER_WORKER: u16 = 256;
/// Offsets in the current batch. A partially searched lane resumes at its
/// first untried nonce without rescanning or skipping another lane's range.
pub(crate) struct NonceCursor(Vec<u16>);

impl NonceCursor {
    pub(crate) fn new(workers: &rayon::ThreadPool) -> Self {
        Self(vec![0; workers.current_num_threads()])
    }

    pub(crate) fn reset(&mut self) {
        self.0.fill(0);
    }
}
type SearchInterval = Option<(Instant, Instant)>;
type ScanResult = (u64, Option<u64>, SearchInterval);

fn combine_intervals(a: SearchInterval, b: SearchInterval) -> SearchInterval {
    match (a, b) {
        (Some((start_a, end_a)), Some((start_b, end_b))) => {
            Some((start_a.min(start_b), end_a.max(end_b)))
        }
        (a, b) => a.or(b),
    }
}

fn scan<Hasher: FnMut(u64) -> bool>(
    workers: &rayon::ThreadPool,
    first: u64,
    offsets: &mut [u16],
    attempts_per_worker: u16,
    cancelled: impl Fn() -> bool + Sync,
    make_hasher: impl Fn() -> Result<Hasher, &'static str> + Sync,
) -> Result<ScanResult, &'static str> {
    let won = AtomicBool::new(false);
    workers.install(|| {
        offsets
            .par_iter_mut()
            .enumerate()
            .map(|(lane, next)| {
                if cancelled() {
                    return Ok((0, None, None));
                }
                let mut matches = make_hasher()?;
                let mut attempts = 0;
                let mut began = None;
                let start = lane as u128 * u128::from(attempts_per_worker) + u128::from(first);
                for offset in *next..attempts_per_worker {
                    let Ok(nonce) = u64::try_from(start + u128::from(offset)) else {
                        break;
                    };
                    if won.load(Ordering::Relaxed) || cancelled() {
                        break;
                    }
                    if began.is_none() {
                        began = Some(Instant::now());
                    }
                    attempts += 1;
                    *next = offset + 1;
                    if matches(nonce)
                        && won
                            .compare_exchange(false, true, Ordering::Relaxed, Ordering::Relaxed)
                            .is_ok()
                    {
                        return Ok((
                            attempts,
                            Some(nonce),
                            began.map(|start| (start, Instant::now())),
                        ));
                    }
                }
                Ok((attempts, None, began.map(|start| (start, Instant::now()))))
            })
            .try_reduce(
                || (0, None, None),
                |(a, first, timing_a), (b, second, timing_b)| {
                    Ok((
                        a + b,
                        first.or(second),
                        combine_intervals(timing_a, timing_b),
                    ))
                },
            )
    })
}

impl Work {
    pub(crate) fn search_parallel(
        mut self,
        workers: &rayon::ThreadPool,
        #[cfg(any(target_os = "macos", all(target_os = "linux", feature = "linux-miner")))]
        mode: mac_mining::Mode,
        cursor: &mut NonceCursor,
        control: impl Fn() -> SearchControl + Sync,
    ) -> Result<(Batch, u64, Option<(Instant, Instant)>), String> {
        match control() {
            SearchControl::Cancel => return Ok((Batch::Cancelled, 0, None)),
            SearchControl::Pause => return Ok((Batch::Paused(self), 0, None)),
            SearchControl::Continue => (),
        }
        let seed = self
            .header
            .pow_seed()
            .map_err(|_| "invalid production header")?;
        // Rayon's jobs borrow only the header-derived constant inputs. There
        // is exactly one body, one reward receipt, and one owner of admission.
        #[cfg(any(target_os = "macos", all(target_os = "linux", feature = "linux-miner")))]
        let light = if mode == mac_mining::Mode::Light {
            self.randomx
                .map(|keys| mac_mining::light_cache(keys.current()))
                .transpose()?
        } else {
            None
        };
        #[cfg(any(target_os = "macos", all(target_os = "linux", feature = "linux-miner")))]
        let fast_keys = self.randomx.filter(|_| mode == mac_mining::Mode::Fast);
        #[cfg(not(any(target_os = "macos", all(target_os = "linux", feature = "linux-miner"))))]
        let fast_keys = self.randomx;
        let dataset = if let Some(keys) = fast_keys {
            let Some(dataset) =
                super::super::proof_of_work::fast_dataset(keys, workers.current_num_threads())?
            else {
                return Ok((Batch::Warming(self), 0, None));
            };
            Some(dataset)
        } else {
            None
        };
        let cancelled_during_batch = AtomicBool::new(false);
        let (attempts, found, interval) = scan(
            workers,
            self.header.nonce,
            &mut cursor.0,
            ATTEMPTS_PER_WORKER,
            || {
                let control = control();
                if control == SearchControl::Cancel {
                    cancelled_during_batch.store(true, Ordering::Relaxed);
                }
                control != SearchControl::Continue
            },
            || {
                let mut vm = dataset.as_ref().map(|dataset| dataset.vm()).transpose()?;
                #[cfg(any(target_os = "macos", all(target_os = "linux", feature = "linux-miner")))]
                let mut light_vm = light.as_ref().map(|cache| cache.vm()).transpose()?;
                Ok(move |nonce| {
                    #[cfg(any(
                        target_os = "macos",
                        all(target_os = "linux", feature = "linux-miner")
                    ))]
                    if let Some(vm) = &mut light_vm {
                        let digest = vm.hash_header(seed, nonce);
                        return siworld_core::pow::meets_target(&digest, &self.header.target);
                    }
                    let digest = if let Some(vm) = &mut vm {
                        vm.hash_header(seed, nonce)
                    } else {
                        siworld_core::pow::pow_hash(&seed, nonce, self.pow_iterations)
                    };
                    siworld_core::pow::meets_target(&digest, &self.header.target)
                })
            },
        )?;
        let batch_size = u64::from(ATTEMPTS_PER_WORKER) * cursor.0.len() as u64;
        let remaining = u128::from(u64::MAX) - u128::from(self.header.nonce) + 1;
        let expected = remaining.min(u128::from(batch_size)) as u64;
        // A control change can stop the next hash, but cannot revoke one
        // already completed. The canonical owner decides whether to submit it.
        let batch = if let Some(nonce) = found {
            self.header.nonce = nonce;
            Batch::Found(ProducedBlock {
                header: self.header,
                body: self.body,
                reward_secret: self.reward_secret,
            })
        } else if cancelled_during_batch.load(Ordering::Relaxed)
            || control() == SearchControl::Cancel
        {
            Batch::Cancelled
        } else if cursor
            .0
            .iter()
            .map(|offset| u64::from(*offset))
            .sum::<u64>()
            != expected
        {
            Batch::Paused(self)
        } else if let Some(next) = self.header.nonce.checked_add(expected) {
            self.header.nonce = next;
            cursor.reset();
            Batch::Pending(self)
        } else {
            Batch::Exhausted
        };
        Ok((batch, attempts, interval))
    }
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeSet;
    use std::sync::Mutex;

    use super::*;

    fn pool(workers: usize) -> rayon::ThreadPool {
        rayon::ThreadPoolBuilder::new()
            .num_threads(workers)
            .build()
            .unwrap()
    }

    #[test]
    fn native_parallel_search_returns_one_valid_winner_and_leaves_the_body_unchanged() {
        let test_work = || Work {
            header: Header {
                network: [1; 32],
                height: 1,
                parent: [2; 32],
                timestamp: 1,
                target: [255; 32],
                execution_commitment: [3; 32],
                body_commitment: [4; 32],
                nonce: 17,
            },
            body: crate::eng2::body::tests::body(),
            pow_iterations: 0,
            randomx: None,
            reward_secret: Zeroizing::new(Vec::new()),
            clock: None,
        };
        let initial_work = test_work();
        let seed = initial_work.header.pow_seed().unwrap();
        let proof = initial_work.body.transactions[0].proof.clone();
        let workers = pool(3);
        let (cancelled, attempts, elapsed) = test_work()
            .search_parallel(
                &workers,
                #[cfg(any(
                    target_os = "macos",
                    all(target_os = "linux", feature = "linux-miner")
                ))]
                mac_mining::Mode::Fast,
                &mut NonceCursor::new(&workers),
                || SearchControl::Cancel,
            )
            .unwrap();
        assert!(matches!(cancelled, Batch::Cancelled));
        assert_eq!(attempts, 0);
        assert!(elapsed.is_none());
        let mut cursor = NonceCursor::new(&workers);
        let (paused, attempts, elapsed) = initial_work
            .search_parallel(
                &workers,
                #[cfg(any(
                    target_os = "macos",
                    all(target_os = "linux", feature = "linux-miner")
                ))]
                mac_mining::Mode::Fast,
                &mut cursor,
                || SearchControl::Pause,
            )
            .unwrap();
        let Batch::Paused(paused) = paused else {
            panic!("a same-head wait discarded the proof");
        };
        assert_eq!(attempts, 0);
        assert!(elapsed.is_none());
        assert_eq!(paused.header.nonce, 17);
        assert_eq!(paused.header.pow_seed().unwrap(), seed);
        assert_eq!(paused.body.transactions[0].proof, proof);
        let (found, attempts, _) = paused
            .search_parallel(
                &workers,
                #[cfg(any(
                    target_os = "macos",
                    all(target_os = "linux", feature = "linux-miner")
                ))]
                mac_mining::Mode::Fast,
                &mut cursor,
                || SearchControl::Continue,
            )
            .unwrap();
        let Batch::Found(found) = found else {
            panic!("bounded lowest-difficulty fixture did not produce a result");
        };
        assert!((1..=3 * u64::from(ATTEMPTS_PER_WORKER)).contains(&attempts));
        assert_eq!(found.header.pow_seed().unwrap(), seed);
        assert!(siworld_core::pow::meets_target(
            &siworld_core::pow::pow_hash(&seed, found.header.nonce, 0),
            &found.header.target,
        ));
        assert_eq!(found.body.transactions[0].proof, proof);
    }

    #[test]
    fn a_winning_hash_survives_cancellation_at_the_batch_boundary() {
        use std::sync::atomic::AtomicUsize;

        let workers = pool(1);
        let work = Work {
            header: Header {
                network: [1; 32],
                height: 1,
                parent: [2; 32],
                timestamp: 1,
                target: [255; 32],
                execution_commitment: [3; 32],
                body_commitment: [4; 32],
                nonce: 17,
            },
            body: crate::eng2::body::tests::body(),
            pow_iterations: 0,
            randomx: None,
            reward_secret: Zeroizing::new(Vec::new()),
            clock: None,
        };
        let seed = work.header.pow_seed().unwrap();
        assert!(siworld_core::pow::meets_target(
            &siworld_core::pow::pow_hash(&seed, 17, 0),
            &work.header.target,
        ));
        let calls = AtomicUsize::new(0);
        let control = || {
            // Permit work preflight, lane setup, and one hash.
            if calls.fetch_add(1, Ordering::Relaxed) < 3 {
                SearchControl::Continue
            } else {
                SearchControl::Cancel
            }
        };
        let (batch, attempts, timing) = work
            .search_parallel(
                &workers,
                #[cfg(any(
                    target_os = "macos",
                    all(target_os = "linux", feature = "linux-miner")
                ))]
                mac_mining::Mode::Fast,
                &mut NonceCursor::new(&workers),
                control,
            )
            .unwrap();
        assert!(control() == SearchControl::Cancel);
        assert!(matches!(batch, Batch::Found(block) if block.header.nonce == 17));
        assert_eq!(attempts, 1);
        assert!(timing.is_some());
    }

    #[test]
    fn delayed_body_progress_keeps_searching_then_resumes_the_same_nonce_cursor() {
        use std::sync::atomic::AtomicUsize;

        let work = Work {
            header: Header {
                network: [1; 32],
                height: 1,
                parent: [2; 32],
                timestamp: 1,
                target: [1; 32],
                execution_commitment: [3; 32],
                body_commitment: [4; 32],
                nonce: 17,
            },
            body: crate::eng2::body::tests::body(),
            pow_iterations: 0,
            randomx: None,
            reward_secret: Zeroizing::new(Vec::new()),
            clock: None,
        };
        let workers = pool(1);
        let mut cursor = NonceCursor::new(&workers);
        let polls = AtomicUsize::new(0);
        let (paused, attempts, _) = work
            .search_parallel(
                &workers,
                #[cfg(any(
                    target_os = "macos",
                    all(target_os = "linux", feature = "linux-miner")
                ))]
                mac_mining::Mode::Fast,
                &mut cursor,
                || {
                    if polls.fetch_add(1, Ordering::Relaxed) < 8 {
                        SearchControl::Continue
                    } else {
                        SearchControl::Pause
                    }
                },
            )
            .unwrap();
        let Batch::Paused(paused) = paused else {
            panic!("delayed body progress must pause without cancelling work");
        };
        assert!(attempts > 0);
        assert_eq!(paused.header.nonce, 17);
        assert!(cursor.0[0] > 0);

        let (resumed, resumed_attempts, _) = paused
            .search_parallel(
                &workers,
                #[cfg(any(
                    target_os = "macos",
                    all(target_os = "linux", feature = "linux-miner")
                ))]
                mac_mining::Mode::Fast,
                &mut cursor,
                || SearchControl::Continue,
            )
            .unwrap();
        assert!(!matches!(resumed, Batch::Cancelled));
        assert!(resumed_attempts > 0);
    }

    #[test]
    fn partial_batch_resumes_each_lane_without_rehashing_or_skipping() {
        use std::sync::atomic::AtomicUsize;

        let workers = pool(4);
        let mut offsets = [0; 4];
        let calls = AtomicUsize::new(0);
        let seen = Mutex::new(BTreeSet::new());
        let make_hasher = || {
            Ok(|nonce| {
                assert!(seen.lock().unwrap().insert(nonce));
                calls.fetch_add(1, Ordering::Relaxed);
                false
            })
        };
        let (before, winner, timing) = scan(
            &workers,
            7,
            &mut offsets,
            16,
            || calls.load(Ordering::Relaxed) >= 11,
            make_hasher,
        )
        .unwrap();
        assert!((11..64).contains(&before));
        assert!(winner.is_none() && timing.is_some());
        let (after, winner, timing) =
            scan(&workers, 7, &mut offsets, 16, || false, make_hasher).unwrap();
        assert!(winner.is_none() && timing.is_some());
        assert_eq!(before + after, 64);
        assert_eq!(offsets, [16; 4]);
        assert_eq!(seen.into_inner().unwrap(), (7..71).collect());
    }

    #[test]
    fn cancelled_lanes_do_not_construct_hashers() {
        let workers = pool(2);
        let mut offsets = [0; 2];
        let (attempts, winner, timing) = scan::<fn(u64) -> bool>(
            &workers,
            7,
            &mut offsets,
            16,
            || true,
            || panic!("a cancelled lane initialized a hasher"),
        )
        .unwrap();
        assert_eq!((attempts, winner, timing, offsets), (0, None, None, [0; 2]));
    }

    #[test]
    fn all_lanes_are_disjoint_and_exactly_accounted() {
        let workers = pool(4);
        let seen = Mutex::new(BTreeSet::new());
        let (attempts, winner, timing) = scan(
            &workers,
            7,
            &mut [0; 4],
            16,
            || false,
            || {
                Ok(|nonce| {
                    assert!(seen.lock().unwrap().insert(nonce));
                    false
                })
            },
        )
        .unwrap();
        assert_eq!((attempts, winner), (64, None));
        assert!(timing.is_some());
        assert_eq!(seen.into_inner().unwrap(), (7..71).collect());
    }

    #[test]
    fn cancellation_performs_no_hash_and_the_final_nonce_does_not_wrap() {
        let workers = pool(3);
        assert_eq!(
            scan(
                &workers,
                5,
                &mut [0; 3],
                4,
                || true,
                || Ok(|_| panic!("cancelled hash"))
            )
            .unwrap(),
            (0, None, None)
        );
        let seen = Mutex::new(BTreeSet::new());
        let (attempts, winner, _) = scan(
            &workers,
            u64::MAX - 3,
            &mut [0; 3],
            2,
            || false,
            || {
                Ok(|nonce| {
                    assert!(seen.lock().unwrap().insert(nonce));
                    false
                })
            },
        )
        .unwrap();
        assert_eq!((attempts, winner), (4, None));
        assert_eq!(
            seen.into_inner().unwrap(),
            (u64::MAX - 3..=u64::MAX).collect()
        );
    }

    #[test]
    fn at_most_one_winner_and_the_counter_includes_in_flight_work() {
        let workers = pool(4);
        let seen = Mutex::new(BTreeSet::new());
        let (attempts, winner, _) = scan(
            &workers,
            100,
            &mut [0; 4],
            4,
            || false,
            || {
                Ok(|nonce| {
                    assert!(seen.lock().unwrap().insert(nonce));
                    true
                })
            },
        )
        .unwrap();
        let seen = seen.into_inner().unwrap();
        assert_eq!(attempts, seen.len() as u64);
        assert!(seen.contains(&winner.unwrap()));
        assert!((1..=4).contains(&attempts));
    }
}
