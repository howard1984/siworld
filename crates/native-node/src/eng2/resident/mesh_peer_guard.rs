//! Local peer quarantine and bounded admission counters.

use crate::wire::Hash;
use std::{
    collections::BTreeMap,
    net::IpAddr,
    sync::Mutex,
    time::{Duration, Instant},
};

const MAX_RECORDS: usize = 4096;

#[derive(Clone, Copy)]
struct Record {
    seen: Instant,
    address: IpAddr,
    score: u8,
    rate_violations: u8,
    download_rate: Option<(Instant, u64)>,
    banned_until: Option<Instant>,
}

#[derive(Default)]
struct State {
    peers: BTreeMap<Hash, Record>,
    addresses: BTreeMap<IpAddr, Instant>,
    bans: u64,
    penalties: u64,
    rate_penalties: u64,
    slow_sources: u64,
}

#[derive(Default)]
pub(super) struct Guard(Mutex<State>);

impl Guard {
    pub(super) fn admits_address(&self, address: IpAddr, now: Instant) -> bool {
        self.0.lock().is_ok_and(|state| {
            state
                .addresses
                .get(&address.to_canonical())
                .is_none_or(|until| now >= *until)
        })
    }

    pub(super) fn verified(&self, identity: Hash, address: IpAddr, now: Instant) -> bool {
        let address = address.to_canonical();
        let Ok(mut state) = self.0.lock() else {
            return false;
        };
        if state
            .addresses
            .get(&address)
            .is_some_and(|until| now < *until)
            || state
                .peers
                .get(&identity)
                .and_then(|record| record.banned_until)
                .is_some_and(|until| now < until)
        {
            return false;
        }
        if let Some(record) = state.peers.get_mut(&identity) {
            if record.banned_until.is_some() {
                record.score = 0;
                record.rate_violations = 0;
                record.banned_until = None;
            }
            record.address = address;
            record.seen = now;
            return true;
        }
        if state.peers.len() >= MAX_RECORDS {
            let expired = state
                .peers
                .iter()
                .filter(|(_, record)| record.banned_until.is_none_or(|until| now >= until))
                .min_by_key(|(_, record)| record.seen)
                .map(|(identity, _)| *identity);
            let Some(expired) = expired else {
                return false;
            };
            state.peers.remove(&expired);
        }
        state.peers.insert(
            identity,
            Record {
                seen: now,
                address,
                score: 0,
                rate_violations: 0,
                download_rate: None,
                banned_until: None,
            },
        );
        true
    }

    pub(super) fn admits_peer(&self, peer: Hash, now: Instant) -> bool {
        self.0.lock().is_ok_and(|state| {
            state.peers.get(&peer).is_none_or(|record| {
                record.banned_until.is_none_or(|until| now >= until)
                    && state
                        .addresses
                        .get(&record.address)
                        .is_none_or(|until| now >= *until)
            })
        })
    }

    pub(super) fn invalid(&self, peer: Hash, now: Instant, duration: Duration) {
        let Ok(mut state) = self.0.lock() else {
            return;
        };
        if state.peers.contains_key(&peer) {
            state.penalties = state.penalties.saturating_add(1);
            Self::ban(&mut state, peer, now, duration);
        }
    }

    pub(super) fn rate_violation(
        &self,
        peer: Hash,
        now: Instant,
        threshold: u8,
        duration: Duration,
    ) {
        let Ok(mut state) = self.0.lock() else {
            return;
        };
        let Some(record) = state.peers.get_mut(&peer) else {
            return;
        };
        record.seen = now;
        record.score = record.score.saturating_add(1);
        record.rate_violations = record.rate_violations.saturating_add(1);
        let quarantine = record.rate_violations >= threshold;
        state.penalties = state.penalties.saturating_add(1);
        state.rate_penalties = state.rate_penalties.saturating_add(1);
        if quarantine {
            Self::ban(&mut state, peer, now, duration);
        }
    }

    pub(super) fn slow(&self, peer: Hash, now: Instant) {
        if let Ok(mut state) = self.0.lock()
            && let Some(record) = state.peers.get_mut(&peer)
        {
            record.seen = now;
            record.score = record.score.saturating_add(1);
            record.download_rate = None;
            state.slow_sources = state.slow_sources.saturating_add(1);
            state.penalties = state.penalties.saturating_add(1);
        }
    }

    pub(super) fn note_download(&self, peer: Hash, bytes: u64, duration: Duration, now: Instant) {
        let milliseconds = duration.as_millis();
        if bytes < 64 * 1024 || milliseconds == 0 {
            return;
        }
        if let Ok(mut state) = self.0.lock()
            && let Some(record) = state.peers.get_mut(&peer)
        {
            let rate = (u128::from(bytes) * 1000 / milliseconds).min(u128::from(u64::MAX));
            record.download_rate = Some((now, rate as u64));
        }
    }

    pub(super) fn has_faster_source(
        &self,
        alternatives: &[Hash],
        bytes_per_second: u64,
        now: Instant,
    ) -> bool {
        self.0.lock().is_ok_and(|state| {
            alternatives.iter().any(|peer| {
                state.peers.get(peer).is_some_and(|record| {
                    record.banned_until.is_none_or(|until| now >= until)
                        && record.download_rate.is_some_and(|(measured, rate)| {
                            now.saturating_duration_since(measured) <= Duration::from_secs(600)
                                && rate >= bytes_per_second
                        })
                })
            })
        })
    }

    fn ban(state: &mut State, peer: Hash, now: Instant, duration: Duration) {
        let Some(record) = state.peers.get_mut(&peer) else {
            return;
        };
        record.seen = now;
        let address = record.address;
        let until = now + duration;
        record.banned_until = Some(
            record
                .banned_until
                .map_or(until, |current| current.max(until)),
        );
        // Owner-local loopback simulations share an operating-system address.
        // Their distinct authenticated identities retain independent scores.
        if !address.is_loopback() {
            state.addresses.retain(|_, expiration| *expiration > now);
            if state.addresses.len() < MAX_RECORDS || state.addresses.contains_key(&address) {
                let deadline = state.addresses.entry(address).or_insert(until);
                *deadline = (*deadline).max(until);
            }
        }
        state.bans = state.bans.saturating_add(1);
    }

    pub(super) fn report(&self, now: Instant) -> serde_json::Value {
        self.0.lock().map_or(
            serde_json::Value::Null,
            |state| serde_json::json!({
                "quarantine_events": state.bans,
                "penalty_events": state.penalties,
                "rate_penalty_events": state.rate_penalties,
                "slow_source_events": state.slow_sources,
                "active_identity_cooldowns": state.peers.values().filter(|record|
                    record.banned_until.is_some_and(|until| until > now)
                ).count(),
                "active_ip_cooldowns": state.addresses.values().filter(|until| **until > now).count(),
            }),
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn penalty_counter_survives_reconnect_and_distinguishes_quarantine() {
        let guard = Guard::default();
        let now = Instant::now();
        let peer = [7; 32];
        let address = IpAddr::from([192, 0, 2, 1]);
        let duration = Duration::from_secs(10);
        assert!(guard.verified(peer, address, now));
        assert_eq!(guard.report(now)["penalty_events"], 0);
        guard.rate_violation(peer, now, 2, duration);
        assert_eq!(guard.report(now)["rate_penalty_events"], 1);
        assert_eq!(guard.report(now)["quarantine_events"], 0);
        guard.rate_violation(peer, now, 2, duration);
        let banned = guard.report(now);
        assert_eq!(banned["rate_penalty_events"], 2);
        assert_eq!(banned["active_identity_cooldowns"], 1);
        assert_eq!(banned["active_ip_cooldowns"], 1);
        let expired = guard.report(now + duration);
        assert_eq!(expired["active_identity_cooldowns"], 0);
        assert_eq!(expired["active_ip_cooldowns"], 0);
        assert_eq!(expired["quarantine_events"], 1);
        assert!(guard.verified(peer, address, now + duration));
        guard.slow(peer, now + duration);
        guard.invalid(peer, now + duration, duration);
        let counts = guard.report(now + duration);
        assert_eq!(counts["penalty_events"], 4);
        assert_eq!(counts["slow_source_events"], 1);
        assert_eq!(counts["rate_penalty_events"], 2);
        assert_eq!(counts["quarantine_events"], 2);
    }

    #[test]
    fn mesh_guard_quarantines_identity_and_origin_but_not_slow_sources() {
        let guard = Guard::default();
        let peer = [1; 32];
        let neighboring_peer = [2; 32];
        let address = "192.0.2.1".parse().unwrap();
        let neighbor_address = "192.0.2.2".parse().unwrap();
        let now = Instant::now();
        assert!(guard.verified(peer, address, now));
        assert!(guard.verified(neighboring_peer, neighbor_address, now));
        for _ in 0..10 {
            guard.slow(neighboring_peer, now);
        }
        guard.rate_violation(neighboring_peer, now, 4, Duration::from_secs(3600));
        assert!(guard.admits_peer(neighboring_peer, now));
        let duration = Duration::from_secs(24 * 60 * 60);
        guard.invalid(peer, now, duration);
        assert!(!guard.admits_peer(peer, now));
        assert!(!guard.admits_address(address, now));
        assert!(!guard.verified([3; 32], address, now));
        assert!(guard.admits_peer(neighboring_peer, now));
        assert!(guard.verified(peer, address, now + duration));

        let limit = Duration::from_secs(60 * 60);
        for _ in 0..3 {
            guard.rate_violation(peer, now + duration, 4, limit);
            assert!(guard.admits_peer(peer, now + duration));
        }
        guard.rate_violation(peer, now + duration, 4, limit);
        assert!(!guard.admits_peer(peer, now + duration));
        assert!(guard.admits_peer(peer, now + duration + limit));
    }
}
