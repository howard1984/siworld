use std::collections::VecDeque;
use std::time::{Duration, Instant};

#[derive(Default)]
pub(super) struct Hashrate {
    start: Option<Instant>,
    buckets: VecDeque<(u64, u64, u128)>,
}

impl Hashrate {
    pub(super) fn record(&mut self, now: Instant, elapsed: Duration, attempts: u64) {
        let start = *self
            .start
            .get_or_insert_with(|| now.checked_sub(elapsed).unwrap_or(now));
        let Some(since_start) = now.checked_duration_since(start) else {
            return;
        };
        let second = since_start.as_secs();
        if self.buckets.back().is_some_and(|(t, _, _)| *t > second) {
            return;
        }
        while self
            .buckets
            .front()
            .is_some_and(|(t, _, _)| second.saturating_sub(*t) >= 600)
        {
            self.buckets.pop_front();
        }
        match self.buckets.back_mut() {
            Some((t, count, nanos)) if *t == second => {
                *count = count.saturating_add(attempts);
                *nanos = nanos.saturating_add(elapsed.as_nanos());
            }
            _ => self
                .buckets
                .push_back((second, attempts, elapsed.as_nanos())),
        }
    }

    pub(super) fn average(&self, now: Instant, seconds: u64) -> Option<u64> {
        let elapsed = now.checked_duration_since(self.start?)?;
        if elapsed.as_secs() < seconds {
            return None;
        }
        let current = elapsed.as_secs();
        let (attempts, nanos) = self
            .buckets
            .iter()
            .filter(|(t, _, _)| current.checked_sub(*t).is_some_and(|age| age < seconds))
            .try_fold((0_u128, 0_u128), |(total, time), (_, attempts, nanos)| {
                Some((
                    total.checked_add(u128::from(*attempts))?,
                    time.checked_add(*nanos)?,
                ))
            })?;
        u64::try_from(attempts.checked_mul(1_000_000_000)?.checked_div(nanos)?).ok()
    }
}
