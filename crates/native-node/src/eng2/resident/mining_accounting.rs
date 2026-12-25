//! Run-scoped mining observations. These never take part in block admission.

use super::{Driver, Hash, Value, json};
use crate::eng2::header::Header;
use num_bigint::BigUint;
use std::collections::VecDeque;

const RECENT_TEMPLATES: usize = 16;
const UNFINALIZED_BLOCKS: usize = 256;

#[allow(clippy::float_arithmetic, reason = "rounded JSON diagnostic only")]
fn display_hits(numerator: &BigUint) -> f64 {
    numerator
        .iter_u64_digits()
        .rev()
        .fold(0.0, |acc, limb| acc * 2f64.powi(64) + limb as f64)
        * 2f64.powi(-256)
}

#[derive(Clone, Copy)]
pub(super) struct Template {
    pub id: Hash,
    parent: Hash,
    height: u64,
    target: Hash,
}

impl Template {
    pub(super) fn new(header: &Header) -> Result<Self, crate::eng2::header::HeaderError> {
        Ok(Self {
            id: header.pow_seed()?,
            parent: header.parent,
            height: header.height,
            target: header.target,
        })
    }
}

#[derive(Default)]
pub(super) struct Accounting {
    recent: VecDeque<(Template, u64)>,
    expected_numerator: BigUint,
    pub(super) produced: u64,
    pub(super) discarded: u64,
    pub(super) unresolved: u64,
    canonical: Canonical,
}

#[derive(Default)]
struct Canonical {
    pending: Vec<(u64, Hash)>,
    finalized: u64,
    overflowed: bool,
    snapshot: Option<((Hash, u64), u64)>,
}

impl Canonical {
    fn record(&mut self, height: u64, id: Hash) {
        self.snapshot = None;
        if !self.overflowed && !self.pending.contains(&(height, id)) {
            if self.pending.len() == UNFINALIZED_BLOCKS {
                self.overflowed = true;
                self.pending.clear();
            } else {
                self.pending.push((height, id));
            }
        }
    }

    fn count(
        &mut self,
        tip: Hash,
        floor: u64,
        mut lookup: impl FnMut(u64) -> Option<Option<Hash>>,
    ) -> Option<u64> {
        if self.overflowed {
            return None;
        }
        let key = (tip, floor);
        if let Some((found, count)) = self.snapshot
            && found == key
        {
            return Some(count);
        }
        let mut count = self.finalized;
        let mut finalized = self.finalized;
        for &(height, id) in &self.pending {
            if lookup(height)? == Some(id) {
                count += 1;
                if height <= floor {
                    finalized += 1;
                }
            }
        }
        self.finalized = finalized;
        self.pending.retain(|(height, _)| *height > floor);
        self.snapshot = Some((key, count));
        Some(count)
    }
}

impl Accounting {
    pub(super) fn record_batch(&mut self, template: Template, attempts: u64) {
        if attempts == 0 {
            return;
        }
        self.expected_numerator += BigUint::from_bytes_be(&template.target) * attempts;
        let previous = self
            .recent
            .iter()
            .position(|(previous, _)| previous.id == template.id)
            .and_then(|index| self.recent.remove(index))
            .map_or(0, |(_, count)| count);
        if self.recent.len() == RECENT_TEMPLATES {
            self.recent.pop_front();
        }
        self.recent.push_back((template, previous + attempts));
    }

    pub(super) fn record_commit(&mut self, height: u64, id: Hash) {
        self.canonical.record(height, id);
    }

    pub(super) fn status(
        &mut self,
        owner: &Driver,
        height: u64,
        tip: Hash,
        admitted: u64,
    ) -> Value {
        let floor = owner
            .store()
            .finality_fence()
            .map_or(0, |(height, _)| height);
        let canonical = self.canonical.count(tip, floor, |candidate_height| {
            if candidate_height > height {
                return Some(None);
            }
            owner.header(candidate_height).ok()?.id().ok().map(Some)
        });
        self.json(admitted, canonical)
    }

    pub(super) fn json(&self, admitted: u64, canonical: Option<u64>) -> Value {
        json!({
            "expected_hits": display_hits(&self.expected_numerator),
            "expected_hits_numerator": self.expected_numerator.to_str_radix(10),
            "local_produced": self.produced,
            "locally_admitted": admitted,
            "canonical_accepted": canonical,
            "canonical_tracking_limit_reached": self.canonical.overflowed,
            "discarded": self.discarded,
            "unresolved": self.unresolved,
            "pending": self.produced.saturating_sub(admitted).saturating_sub(self.discarded).saturating_sub(self.unresolved),
            "recent_templates": self.recent.iter().map(|(template, attempts)| json!({
                "template_id": crate::local::hex(&template.id),
                "parent_id": crate::local::hex(&template.parent),
                "height": template.height,
                "target": crate::local::hex(&template.target),
                "attempts": attempts,
            })).collect::<Vec<_>>(),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn expected_hits_preserve_exact_target_arithmetic_after_detail_eviction() {
        let mut stats = Accounting::default();
        for i in 0..=RECENT_TEMPLATES {
            let mut target = [0; 32];
            target[0] = 0x40; // One quarter of all 256-bit digests.
            stats.record_batch(
                Template {
                    id: [i as u8; 32],
                    parent: [3; 32],
                    height: 7,
                    target,
                },
                2,
            );
        }
        let mut target = [0; 32];
        target[31] = 1;
        let last = Template {
            id: [90; 32],
            parent: [5; 32],
            height: 8,
            target,
        };
        let mut other = last;
        other.id = [91; 32];
        stats.record_batch(last, 1);
        stats.record_batch(other, 1);
        stats.record_batch(last, 2);
        let value = stats.json(0, Some(0));
        let expected = (BigUint::from(2 * (RECENT_TEMPLATES + 1)) << 254usize) + 4u8;
        assert_eq!(value["expected_hits_numerator"], expected.to_str_radix(10));
        assert_eq!(value["expected_hits"], 8.5);
        let recent = value["recent_templates"].as_array().unwrap();
        assert_eq!(recent.len(), RECENT_TEMPLATES);
        assert_eq!(recent.last().unwrap()["attempts"], 3);
        assert_eq!(recent.last().unwrap()["target"], crate::local::hex(&target));
    }

    #[test]
    fn canonical_count_tracks_reorganizations_and_folds_finalized_membership() {
        let mut blocks = Canonical::default();
        blocks.record(1, [1; 32]);
        blocks.record(2, [2; 32]);
        assert_eq!(
            blocks.count([2; 32], 0, |height| Some(Some([height as u8; 32]))),
            Some(2)
        );
        assert_eq!(
            blocks.count([9; 32], 1, |height| Some(Some(if height == 1 {
                [1; 32]
            } else {
                [9; 32]
            }))),
            Some(1)
        );
        assert_eq!(blocks.pending, vec![(2, [2; 32])]);
        assert_eq!(blocks.count([3; 32], 2, |_| Some(Some([2; 32]))), Some(2));
        assert!(blocks.pending.is_empty());
        assert_eq!(
            blocks.count([4; 32], 3, |_| panic!("finalized headers need no reread")),
            Some(2)
        );
    }

    #[test]
    fn canonical_count_reports_an_unreadable_or_untracked_history_as_unknown() {
        let mut blocks = Canonical::default();
        blocks.record(1, [1; 32]);
        assert_eq!(blocks.count([1; 32], 1, |_| None), None);
        assert_eq!(blocks.pending.len(), 1);
        for height in 2..=(UNFINALIZED_BLOCKS as u64 + 1) {
            blocks.record(height, [1; 32]);
        }
        assert_eq!(
            blocks.count([1; 32], 0, |_| panic!("tracking limit reached")),
            None
        );
        assert!(blocks.pending.is_empty());
    }
}
