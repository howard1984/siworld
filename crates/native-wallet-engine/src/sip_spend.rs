//! Wallet-side SIP quotes and disjoint input plans for fixed-width payments.

use crate::consolidation_budget::MAX_CONSOLIDATIONS_IN_FLIGHT;
use crate::wire::DigestBytes;
use std::fmt;
const SIP_CONSOLIDATION_TARGET: usize = 4;

#[derive(Clone, Copy)]
pub(crate) struct SipInput {
    pub commitment: DigestBytes,
    pub atoms: u64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SipSpendQuote {
    pub available_atoms: u128,
    pub max_single_atoms: u64,
    pub fee_atoms: u64,
}

/// Aggregate terms for a payment preview, without private input identifiers.
/// Atom fields must be kept as integers or encoded as decimal strings at UI boundaries.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SipBatchQuote {
    pub amount_atoms: u128,
    pub fee_atoms: u128,
    pub part_count: usize,
}

impl SipBatchQuote {
    pub(crate) fn from_parts(parts: &[SipPaymentPart]) -> Self {
        Self {
            amount_atoms: parts.iter().map(|part| u128::from(part.amount_atoms)).sum(),
            fee_atoms: parts.iter().map(|part| u128::from(part.fee_atoms)).sum(),
            part_count: parts.len(),
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SipPaymentPart {
    pub amount_atoms: u64,
    pub fee_atoms: u64,
    pub inputs: [Option<DigestBytes>; 2],
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SipPaymentPlanError {
    UnverifiedTip,
    FeeOverflow,
    BelowMinimum,
    InvalidOutput,
    InsufficientFunds,
    WorkLimit,
}

impl fmt::Display for SipPaymentPlanError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::UnverifiedTip => "eng2 payment requires the complete verified receipt tip",
            Self::FeeOverflow => "eng2 payment fee overflow",
            Self::BelowMinimum => "SIP payment is below the minimum output amount",
            Self::InvalidOutput => {
                "SIP payment would leave a recipient amount or change below the minimum output amount"
            }
            Self::InsufficientFunds => "insufficient mature unreserved SIP after fees",
            Self::WorkLimit => {
                "SIP payment planning could not confirm the fewest parts within the work limit"
            }
        })
    }
}

pub(crate) fn quote(inputs: &[SipInput], fee: u64, minimum: u64) -> SipSpendQuote {
    let largest = &inputs[..inputs.len().min(2)];
    SipSpendQuote {
        available_atoms: inputs.iter().map(|input| u128::from(input.atoms)).sum(),
        max_single_atoms: ranges(largest, fee, minimum)
            .map(|(_, max)| max)
            .max()
            .unwrap_or(0),
        fee_atoms: fee,
    }
}

/// All inputs are eligible and sorted by decreasing amount.
/// Independent parts never depend on unconfirmed change.
pub(crate) fn plan(
    inputs: &[SipInput],
    fee: u64,
    amount: Option<u128>,
    minimum: u64,
) -> Result<Vec<SipPaymentPart>, SipPaymentPlanError> {
    if let Some(amount) = amount {
        if amount < u128::from(minimum) {
            return Err(SipPaymentPlanError::BelowMinimum);
        }
        // Keep more liquidity when one note can cover the whole payment.
        if let Ok(amount) = u64::try_from(amount)
            && let Some(input) = inputs
                .iter()
                .rev()
                .find(|input| valid_outputs(u128::from(input.atoms), amount, fee, minimum))
        {
            return Ok(vec![make_part(
                std::slice::from_ref(input),
                amount,
                fee,
                minimum,
            )]);
        }
    }
    // A Send All confirmation carries the exact net amount quoted earlier.
    // Reuse the same optimum when the eligible balance still matches it.
    if let Some(parts) = send_all(inputs, fee, minimum, amount) {
        return Ok(parts);
    }
    // The largest pair can leave subminimum change even when another pair
    // covers the same payment exactly. Check that before opening another part.
    if let Some(amount) = amount.and_then(|value| u64::try_from(value).ok())
        && let Some(total) = amount.checked_add(fee)
        && inputs.len() >= 2
        && !valid_outputs(
            u128::from(inputs[0].atoms) + u128::from(inputs[1].atoms),
            amount,
            fee,
            minimum,
        )
        && let Some(pair) = exact_pair(inputs, total)
    {
        return Ok(vec![make_part(&pair, amount, fee, minimum)]);
    }
    let adjacent = adjacent_plan(inputs, fee, amount, minimum);
    match amount {
        Some(amount) => minimize_parts(inputs, fee, amount, minimum, adjacent),
        None => adjacent,
    }
}

fn adjacent_plan(
    inputs: &[SipInput],
    fee: u64,
    amount: Option<u128>,
    minimum: u64,
) -> Result<Vec<SipPaymentPart>, SipPaymentPlanError> {
    let mut remaining = amount;
    let mut selected: Vec<(&[SipInput], SipPaymentPart)> = Vec::new();
    let mut hit_output_constraint = false;
    for pair in inputs.chunks(2) {
        let Some(max) = ranges(pair, fee, minimum).map(|(_, max)| max).max() else {
            continue;
        };
        if let Some(left) = remaining
            && left <= u128::from(max)
        {
            let left = left as u64;
            let is_valid =
                |amount| ranges(pair, fee, minimum).any(|(min, max)| (min..=max).contains(&amount));
            let tail = if is_valid(left) {
                Some(left)
            } else {
                selected.iter_mut().rev().find_map(|(earlier, part)| {
                    let total = u128::from(part.amount_atoms) + u128::from(left);
                    let (first, second) = rebalance(earlier, pair, total, fee, minimum)?;
                    *part = make_part(earlier, first, fee, minimum);
                    Some(second)
                })
            };
            if let Some(tail) = tail {
                selected.push((pair, make_part(pair, tail, fee, minimum)));
                remaining = Some(0);
                break;
            }
            hit_output_constraint = true;
            continue;
        }
        selected.push((pair, make_part(pair, max, fee, minimum)));
        remaining = remaining.map(|left| left - u128::from(max));
    }
    if remaining.is_some_and(|left| left != 0) && hit_output_constraint {
        return Err(SipPaymentPlanError::InvalidOutput);
    }
    if selected.is_empty() || remaining.is_some_and(|left| left != 0) {
        return Err(SipPaymentPlanError::InsufficientFunds);
    }
    Ok(selected.into_iter().map(|(_, part)| part).collect())
}

const MAX_EXACT_PARTS: usize = 64;
const EXACT_GROUP_BUDGET: usize = 65_536;
fn minimize_parts(
    inputs: &[SipInput],
    fee: u64,
    amount: u128,
    minimum: u64,
    adjacent: Result<Vec<SipPaymentPart>, SipPaymentPlanError>,
) -> Result<Vec<SipPaymentPart>, SipPaymentPlanError> {
    let max_parts = (amount / u128::from(minimum.max(1))).min(inputs.len() as u128) as usize;
    let max_parts = adjacent
        .as_ref()
        .map_or(max_parts, |parts| max_parts.min(parts.len() - 1));
    let mut search = ExactPayment {
        inputs,
        fee,
        minimum,
        occupied: Vec::new(),
        remaining_groups: EXACT_GROUP_BUDGET,
    };
    let mut gross = 0u128;
    for (index, notes) in inputs.chunks(2).enumerate() {
        let count = index + 1;
        if count > max_parts {
            break;
        }
        gross += notes
            .iter()
            .map(|note| u128::from(note.atoms))
            .sum::<u128>();
        // No plan of this size can draw more than the largest 2 * count notes.
        if amount > gross.saturating_sub(count as u128 * u128::from(fee)) {
            continue;
        }
        if let Some(parts) = search.plan(count, amount, gross)? {
            return Ok(parts);
        }
    }
    // For more parts than pairs of notes, the same gross upper bound holds.
    for count in inputs.len().div_ceil(2) + 1..=max_parts {
        if amount > gross.saturating_sub(count as u128 * u128::from(fee)) {
            break;
        }
        if let Some(parts) = search.plan(count, amount, gross)? {
            return Ok(parts);
        }
    }
    adjacent
}

struct ExactPayment<'a> {
    inputs: &'a [SipInput],
    fee: u64,
    minimum: u64,
    occupied: Vec<bool>,
    remaining_groups: usize,
}

impl ExactPayment<'_> {
    fn plan(
        &mut self,
        count: usize,
        amount: u128,
        gross: u128,
    ) -> Result<Option<Vec<SipPaymentPart>>, SipPaymentPlanError> {
        if count > MAX_EXACT_PARTS {
            return Err(SipPaymentPlanError::WorkLimit);
        }
        let required = amount + count as u128 * u128::from(self.fee);
        let slack = gross - required;
        if slack < u128::from(self.minimum)
            && let Ok(required) = u64::try_from(required)
        {
            return self.zero_change_plan(count, required, slack as u64);
        }
        if let Some(parts) = self.top_prefix_plan(count, amount, gross) {
            return Ok(Some(parts));
        }
        self.occupied.resize(self.inputs.len(), false);
        let mut parts = Vec::with_capacity(count);
        if self.search(0, count, amount, amount, &mut parts)?.is_none() {
            return Ok(None);
        }
        parts.reverse();
        Ok(Some(parts))
    }

    fn top_prefix_plan(
        &self,
        count: usize,
        amount: u128,
        mut gross: u128,
    ) -> Option<Vec<SipPaymentPart>> {
        let required = amount + count as u128 * u128::from(self.fee);
        for length in (count..=self.inputs.len().min(2 * count)).rev() {
            if gross < required {
                break;
            }
            if let Ok(gross) = u64::try_from(gross)
                && let Some(parts) =
                    match_payment_groups(&self.inputs[..length], count, self.fee, self.minimum)
                && let Some(parts) = allocate_change(parts, gross - required as u64, self.minimum)
            {
                return Some(parts);
            }
            gross -= u128::from(self.inputs[length - 1].atoms);
        }
        None
    }

    fn zero_change_plan(
        &mut self,
        count: usize,
        required: u64,
        slack: u64,
    ) -> Result<Option<Vec<SipPaymentPart>>, SipPaymentPlanError> {
        // With room for less than the minimum change, a compatible plan must
        // spend the exact gross amount. Only search amounts, then match inputs.
        let max_notes = self.inputs.len().min(2 * count);
        let next = self.inputs.get(max_notes).map_or(0, |note| note.atoms);
        let weakest = self.inputs[max_notes - 1].atoms;
        // An input is mandatory if its best replacement misses the gross target.
        // An input below the weakest possible replacement cannot participate.
        let mandatory = self.inputs[..max_notes].partition_point(|note| note.atoms - next > slack);
        let end = self
            .inputs
            .partition_point(|note| weakest.saturating_sub(note.atoms) <= slack);
        let mut selected = self.inputs[..mandatory].to_vec();
        let mandatory_gross = selected
            .iter()
            .map(|note| u128::from(note.atoms))
            .sum::<u128>();
        let Some(remaining) = u128::from(required).checked_sub(mandatory_gross) else {
            return Ok(None);
        };
        self.zero_change_search(mandatory, end, count, remaining as u64, &mut selected)
    }

    fn zero_change_search(
        &mut self,
        start: usize,
        end: usize,
        count: usize,
        remaining: u64,
        selected: &mut Vec<SipInput>,
    ) -> Result<Option<Vec<SipPaymentPart>>, SipPaymentPlanError> {
        if remaining == 0 {
            return Ok(match_payment_groups(
                selected,
                count,
                self.fee,
                self.minimum,
            ));
        }
        let slots = 2 * count - selected.len();
        let capacity = self.inputs[start..end]
            .iter()
            .take(slots)
            .map(|note| u128::from(note.atoms))
            .sum::<u128>();
        if u128::from(remaining) > capacity {
            return Ok(None);
        }
        let mut previous = None;
        for index in start..end {
            let note = self.inputs[index];
            if previous == Some(note.atoms) || note.atoms > remaining {
                continue;
            }
            previous = Some(note.atoms);
            self.remaining_groups = self
                .remaining_groups
                .checked_sub(1)
                .ok_or(SipPaymentPlanError::WorkLimit)?;
            selected.push(note);
            let plan =
                self.zero_change_search(index + 1, end, count, remaining - note.atoms, selected);
            selected.pop();
            if let Some(parts) = plan? {
                return Ok(Some(parts));
            }
        }
        Ok(None)
    }

    fn search(
        &mut self,
        start: usize,
        count: usize,
        low: u128,
        high: u128,
        parts: &mut Vec<SipPaymentPart>,
    ) -> Result<Option<u128>, SipPaymentPlanError> {
        if count == 0 {
            return Ok((low == 0).then_some(0));
        }
        let mut capacity = 0u128;
        let mut available = 0;
        for (index, note) in self.inputs.iter().enumerate().skip(start) {
            if !self.occupied[index] {
                capacity += u128::from(note.atoms);
                available += 1;
                if available == 2 * count {
                    break;
                }
            }
        }
        let low = low.max(count as u128 * u128::from(self.minimum));
        let high = high.min(capacity.saturating_sub(count as u128 * u128::from(self.fee)));
        if available < count || low > high {
            return Ok(None);
        }
        let mut prior_first = None;
        for first in start..self.inputs.len() {
            if self.occupied[first] || prior_first == Some(self.inputs[first].atoms) {
                continue;
            }
            prior_first = Some(self.inputs[first].atoms);
            let mut prior_second = None;
            for second in first..self.inputs.len() {
                if self.occupied[second] {
                    continue;
                }
                if second != first {
                    if prior_second == Some(self.inputs[second].atoms) {
                        continue;
                    }
                    prior_second = Some(self.inputs[second].atoms);
                }
                self.remaining_groups = self
                    .remaining_groups
                    .checked_sub(1)
                    .ok_or(SipPaymentPlanError::WorkLimit)?;
                let notes = [self.inputs[first], self.inputs[second]];
                let used = if second == first {
                    &notes[..1]
                } else {
                    &notes[..]
                };
                let gross = used.iter().map(|note| u128::from(note.atoms)).sum();
                for (min, max) in net_range(gross, self.fee, self.minimum)
                    .into_iter()
                    .flatten()
                {
                    let min = u128::from(min);
                    if high < min {
                        continue;
                    }
                    // A group accepts an interval or its exact zero-change value.
                    // Subtract that interval, then resolve exact amounts on return.
                    self.occupied[second] = true;
                    let tail = self.search(
                        first + 1,
                        count - 1,
                        low.saturating_sub(u128::from(max)),
                        high - min,
                        parts,
                    );
                    self.occupied[second] = false;
                    if let Some(tail) = tail? {
                        let amount = min.max(low.saturating_sub(tail));
                        parts.push(make_part(used, amount as u64, self.fee, self.minimum));
                        return Ok(Some(amount + tail));
                    }
                }
            }
        }
        Ok(None)
    }
}

fn match_payment_groups(
    inputs: &[SipInput],
    count: usize,
    fee: u64,
    minimum: u64,
) -> Option<Vec<SipPaymentPart>> {
    let singles = 2 * count - inputs.len();
    let threshold = u128::from(fee) + u128::from(minimum);
    let strong = inputs.partition_point(|note| u128::from(note.atoms) >= threshold);
    let first_single = strong.checked_sub(singles)?;
    let pairs = inputs[..first_single]
        .iter()
        .chain(&inputs[strong..])
        .copied();
    let mut parts = Vec::with_capacity(count);
    for input in &inputs[first_single..strong] {
        parts.push(make_part(
            std::slice::from_ref(input),
            input.atoms - fee,
            fee,
            minimum,
        ));
    }
    for (first, second) in pairs
        .clone()
        .zip(pairs.rev())
        .take(inputs.len().checked_sub(count)?)
    {
        let gross = first.atoms + second.atoms;
        if u128::from(gross) < threshold {
            return None;
        }
        parts.push(make_part(&[first, second], gross - fee, fee, minimum));
    }
    Some(parts)
}

/// Any group can take zero change or a contiguous positive range. Choose the
/// fewest groups with enough capacity and spread change within those ranges.
fn allocate_change(
    mut parts: Vec<SipPaymentPart>,
    change: u64,
    minimum: u64,
) -> Option<Vec<SipPaymentPart>> {
    if change == 0 {
        return Some(parts);
    }
    let mut capacities = parts
        .iter()
        .enumerate()
        .filter_map(|(index, part)| {
            let room = part.amount_atoms.checked_sub(minimum)?;
            (room >= minimum).then_some((index, room))
        })
        .collect::<Vec<_>>();
    capacities.sort_unstable_by_key(|&(index, capacity)| (std::cmp::Reverse(capacity), index));
    let mut total = 0u64;
    let needed = capacities.iter().position(|&(_, capacity)| {
        total += capacity;
        total >= change
    })? + 1;
    let mut remaining = change.checked_sub(needed as u64 * minimum)?;
    for (index, capacity) in capacities.into_iter().take(needed) {
        let extra = remaining.min(capacity - minimum);
        parts[index].amount_atoms -= minimum + extra;
        remaining -= extra;
    }
    Some(parts)
}

/// Maximize the net recipient amount, then minimize transaction count. When
/// the aggregate fits in u64, every qualifying group can spend its full net.
/// A feasible subset of a given size can be replaced by the largest notes of
/// that size. Two qualifying singletons can always share a transaction.
fn send_all(
    inputs: &[SipInput],
    fee: u64,
    minimum: u64,
    confirmed_amount: Option<u128>,
) -> Option<Vec<SipPaymentPart>> {
    inputs
        .iter()
        .try_fold(0u64, |sum, note| sum.checked_add(note.atoms))?;
    let threshold = u128::from(fee) + u128::from(minimum);
    let mut best = (0, 0usize);
    for parity in 0..=1 {
        if parity == 1
            && inputs
                .first()
                .is_none_or(|note| u128::from(note.atoms) < threshold)
        {
            continue;
        }
        // Each extra pair adds its input sum and costs one additional fee.
        // Adjacent prefix increments decrease as the notes become smaller.
        let profitable_pairs = inputs[parity..]
            .chunks_exact(2)
            .take_while(|pair| {
                u128::from(pair[0].atoms) + u128::from(pair[1].atoms) > u128::from(fee)
            })
            .count();
        let mut low = 0;
        let mut high = profitable_pairs + 1;
        while high - low > 1 {
            let count = low + (high - low) / 2;
            let prefix = &inputs[..2 * count + parity];
            let single = send_all_single(prefix, threshold);
            // Removing a pair from a feasible subset preserves feasibility
            // at that parity, so the largest feasible prefix is searchable.
            if send_all_pairs(prefix, single)
                .all(|pair| u128::from(pair[0].atoms) + u128::from(pair[1].atoms) >= threshold)
            {
                low = count;
            } else {
                high = count;
            }
        }
        let count = 2 * low + parity;
        let gross: u64 = inputs[..count].iter().map(|note| note.atoms).sum();
        let net = gross - (low + parity) as u64 * fee;
        if net > best.0 || net == best.0 && count.div_ceil(2) < best.1.div_ceil(2) {
            best = (net, count);
        }
    }
    if best.1 == 0 || confirmed_amount.is_some_and(|amount| amount != u128::from(best.0)) {
        return None;
    }
    let selected = &inputs[..best.1];
    let mut parts = Vec::with_capacity(selected.len().div_ceil(2));
    let mut add = |group: &[SipInput]| {
        let net = group.iter().map(|note| note.atoms).sum::<u64>() - fee;
        parts.push(make_part(group, net, fee, minimum));
    };
    // Preserve the usual ordering when every adjacent group is already valid.
    if selected.chunks(2).all(|group| {
        group
            .iter()
            .map(|note| u128::from(note.atoms))
            .sum::<u128>()
            >= threshold
    }) {
        for group in selected.chunks(2) {
            add(group);
        }
    } else {
        let single = send_all_single(selected, threshold);
        for pair in send_all_pairs(selected, single) {
            add(&pair);
        }
        if let Some(single) = single {
            add(&selected[single..=single]);
        }
    }
    Some(parts)
}

fn send_all_single(inputs: &[SipInput], threshold: u128) -> Option<usize> {
    if inputs.len() % 2 == 0 {
        return None;
    }
    // The smallest standalone input is the best singleton: any stronger
    // candidate can take its place in a pair without weakening that pair.
    inputs
        .iter()
        .rposition(|note| u128::from(note.atoms) >= threshold)
}

fn send_all_pairs(
    inputs: &[SipInput],
    single: Option<usize>,
) -> impl Iterator<Item = [SipInput; 2]> + '_ {
    let notes = inputs
        .iter()
        .copied()
        .enumerate()
        .filter_map(move |(index, note)| (Some(index) != single).then_some(note));
    // Pair each weakest remaining input with the strongest. Exchanging
    // partners in any feasible pairing cannot invalidate either new pair.
    notes
        .clone()
        .zip(notes.rev())
        .take(inputs.len() / 2)
        .map(|(first, last)| [first, last])
}

fn exact_pair(inputs: &[SipInput], total: u64) -> Option<[SipInput; 2]> {
    let mut first = 0;
    let mut last = inputs.len().checked_sub(1)?;
    while first < last {
        let pair = [inputs[first], inputs[last]];
        match (u128::from(pair[0].atoms) + u128::from(pair[1].atoms)).cmp(&u128::from(total)) {
            std::cmp::Ordering::Less => last -= 1,
            std::cmp::Ordering::Greater => first += 1,
            std::cmp::Ordering::Equal => return Some(pair),
        }
    }
    None
}

fn net_range(total: u128, fee: u64, minimum: u64) -> [Option<(u64, u64)>; 2] {
    let net = total.saturating_sub(u128::from(fee));
    let max_output = u64::MAX - fee;
    let exact = u64::try_from(net)
        .ok()
        .filter(|net| (minimum..=max_output).contains(net));
    let least = u128::from(minimum).max(net.saturating_sub(u128::from(u64::MAX)));
    let most = net
        .saturating_sub(u128::from(minimum))
        .min(u128::from(max_output));
    [
        exact.map(|amount| (amount, amount)),
        (least <= most).then(|| (least as u64, most as u64)),
    ]
}

pub(crate) fn valid_outputs(total: u128, amount: u64, fee: u64, minimum: u64) -> bool {
    net_range(total, fee, minimum)
        .into_iter()
        .flatten()
        .any(|(min, max)| (min..=max).contains(&amount))
}

fn ranges(inputs: &[SipInput], fee: u64, minimum: u64) -> impl Iterator<Item = (u64, u64)> {
    let first = inputs.first().map_or(0, |input| u128::from(input.atoms));
    let second = inputs.get(1).map_or(0, |input| u128::from(input.atoms));
    net_range(first, fee, minimum)
        .into_iter()
        .chain(net_range(second, fee, minimum))
        .chain(net_range(first + second, fee, minimum))
        .flatten()
}

fn make_part(inputs: &[SipInput], amount: u64, fee: u64, minimum: u64) -> SipPaymentPart {
    let commitments = if let Some(single) = inputs
        .iter()
        .find(|input| valid_outputs(u128::from(input.atoms), amount, fee, minimum))
    {
        [Some(single.commitment), None]
    } else {
        [
            Some(inputs[0].commitment),
            inputs.get(1).map(|input| input.commitment),
        ]
    };
    SipPaymentPart {
        amount_atoms: amount,
        fee_atoms: fee,
        inputs: commitments,
    }
}

fn rebalance(
    first: &[SipInput],
    second: &[SipInput],
    total: u128,
    fee: u64,
    minimum: u64,
) -> Option<(u64, u64)> {
    for (first_min, first_max) in ranges(first, fee, minimum) {
        for (second_min, second_max) in ranges(second, fee, minimum) {
            if total > u128::from(first_max) + u128::from(second_max) {
                continue;
            }
            let lower = u128::from(second_min).max(total.saturating_sub(u128::from(first_max)));
            let upper = u128::from(second_max).min(total.saturating_sub(u128::from(first_min)));
            if lower <= upper {
                return Some(((total - lower) as u64, lower as u64));
            }
        }
    }
    None
}

/// Plan only from useful, background-ready inputs, in decreasing amount order.
/// The count includes economically useful unreserved inputs that are still
/// waiting for background eligibility.
pub(crate) fn plan_consolidation(
    mut ready: Vec<SipInput>,
    useful_count: usize,
    fee: u64,
    remaining_fee_budget: u64,
    in_flight: usize,
) -> Vec<SipPaymentPart> {
    let available_slots = MAX_CONSOLIDATIONS_IN_FLIGHT.saturating_sub(in_flight);
    let wanted = useful_count.saturating_sub(SIP_CONSOLIDATION_TARGET);
    let mut remaining = remaining_fee_budget;
    let mut parts = Vec::new();
    for _ in 0..available_slots.min(wanted) {
        if fee > remaining || ready.len() < 2 {
            break;
        }
        // Grow the smallest of the largest notes where possible. Keep the
        // largest notes available for independent foreground payments.
        let smallest = *ready.last().expect("checked candidate count");
        let partners = &ready[..ready.len() - 1];
        let preferred = partners.len().min(SIP_CONSOLIDATION_TARGET) - 1;
        let Some((index, target)) = (preferred..partners.len())
            .chain((0..preferred).rev())
            .find_map(|index| {
                partners[index]
                    .atoms
                    .checked_add(smallest.atoms)
                    .and_then(|total| total.checked_sub(fee))
                    .filter(|&net| net > partners[index].atoms)
                    .map(|net| (index, net))
            })
        else {
            break;
        };
        let partner = ready.remove(index);
        ready.pop();
        parts.push(SipPaymentPart {
            amount_atoms: target,
            fee_atoms: fee,
            inputs: [Some(partner.commitment), Some(smallest.commitment)],
        });
        remaining -= fee;
    }
    parts
}

#[cfg(test)]
mod tests {
    use super::*;

    fn inputs(values: &[u64]) -> Vec<SipInput> {
        values
            .iter()
            .enumerate()
            .map(|(index, &atoms)| SipInput {
                commitment: [u8::try_from(index).unwrap(); 48],
                atoms,
            })
            .collect()
    }

    #[test]
    fn quote_and_plan_have_the_same_single_payment_boundary() {
        let eligible = inputs(&[2164, 2164, 2000]);
        assert_eq!(quote(&[], 4, 1).max_single_atoms, 0);
        assert_eq!(quote(&eligible[..1], 4, 1).max_single_atoms, 2160);
        assert_eq!(quote(&eligible, 4, 1).max_single_atoms, 4324);
        assert_eq!(plan(&eligible, 4, Some(4324), 1).unwrap().len(), 1);
        assert_eq!(plan(&eligible, 4, Some(4325), 1).unwrap().len(), 2);
    }

    #[test]
    fn repartitions_an_amount_one_atom_above_the_single_limit() {
        let eligible = inputs(&[1_500_000, 1_400_000, 1_300_000, 1_200_000]);
        let fee = 339_452;
        let minimum = 10_000;
        let amount = 2_560_549;
        let parts = plan(&eligible, fee, Some(amount), minimum).unwrap();
        assert_eq!(parts.len(), 2);
        assert_eq!(SipBatchQuote::from_parts(&parts).amount_atoms, amount);
        for part in parts {
            let total = eligible
                .iter()
                .filter(|note| part.inputs.contains(&Some(note.commitment)))
                .map(|note| u128::from(note.atoms))
                .sum::<u128>();
            assert!(valid_outputs(total, part.amount_atoms, fee, minimum));
        }
    }

    #[test]
    fn uses_an_exact_nonadjacent_pair_when_the_largest_pair_leaves_dust_change() {
        let eligible = inputs(&[1_010_000, 1_009_000, 1_008_000]);
        let parts = plan(&eligible, 339_452, Some(1_678_548), 10_000).unwrap();
        assert_eq!(parts.len(), 1);
        assert_eq!(parts[0].amount_atoms, 1_678_548);
        assert_eq!(
            parts[0].inputs,
            [Some(eligible[0].commitment), Some(eligible[2].commitment)]
        );
    }

    #[test]
    fn rejects_dust_change_and_recipient_amounts_before_signing() {
        let eligible = inputs(&[1_000_000]);
        let fee = 339_452;
        let minimum = 10_000;
        assert_eq!(
            plan(&eligible, fee, Some(9_999), minimum),
            Err(SipPaymentPlanError::BelowMinimum)
        );
        assert_eq!(
            plan(&eligible, fee, Some(660_547), minimum),
            Err(SipPaymentPlanError::InvalidOutput)
        );
        assert_eq!(
            plan(&eligible, fee, None, minimum).unwrap()[0].amount_atoms,
            660_548
        );
        assert_eq!(
            plan(&eligible, fee, Some(660_548), minimum).unwrap().len(),
            1
        );
    }

    #[test]
    fn exact_search_reports_a_work_limit_instead_of_insufficient_funds() {
        let eligible = inputs(&[20, 19, 18]);
        let mut search = ExactPayment {
            inputs: &eligible,
            fee: 3,
            minimum: 5,
            occupied: vec![false; eligible.len()],
            remaining_groups: 0,
        };
        assert_eq!(
            search.search(0, 2, 30, 30, &mut Vec::new()),
            Err(SipPaymentPlanError::WorkLimit)
        );
        assert_eq!(
            plan(&eligible, 3, Some(1_000), 5),
            Err(SipPaymentPlanError::InsufficientFunds)
        );
    }

    #[test]
    fn fixed_payment_uses_two_pairs_when_either_pair_would_leave_dust() {
        let eligible = inputs(&[1_000_000; 4]);
        let parts = plan(&eligible, 339_452, Some(1_660_547), 10_000).unwrap();
        assert_eq!(parts.len(), 2);
        assert_eq!(SipBatchQuote::from_parts(&parts).amount_atoms, 1_660_547);
        assert_eq!(SipBatchQuote::from_parts(&parts).fee_atoms, 678_904);
        assert!(parts.iter().all(|part| valid_outputs(
            2_000_000,
            part.amount_atoms,
            339_452,
            10_000
        )));
    }

    #[test]
    fn fixed_payment_uses_nine_parts_after_eliminating_a_near_capacity_eight_part_plan() {
        let mut values = [
            465_542, 637_428, 447_185, 766_287, 166_143, 737_268, 182_082, 479_713, 42_360,
            430_974, 404_834, 813_687, 222_455, 604_949, 455_064, 497_585, 336_923, 674_567,
            83_716, 671_523, 16_751, 795_441, 301_512, 384_042,
        ];
        values.sort_unstable_by(|a, b| b.cmp(a));
        let eligible = inputs(&values);
        let parts = plan(&eligible, 339_452, Some(6_544_607), 10_000).unwrap();
        assert_eq!(parts.len(), 9);
        assert_eq!(SipBatchQuote::from_parts(&parts).amount_atoms, 6_544_607);
    }

    #[test]
    fn fixed_payment_can_reserve_one_single_and_one_nonadjacent_pair() {
        let eligible = inputs(&[13, 8, 7, 7]);
        let parts = plan(&eligible, 3, Some(22), 10).unwrap();
        assert_eq!(parts.len(), 2);
        assert_eq!(SipBatchQuote::from_parts(&parts).amount_atoms, 22);
        assert_eq!(parts[0].inputs, [Some(eligible[0].commitment), None]);
        assert_eq!(parts[0].amount_atoms, 10);
        assert_eq!(parts[1].amount_atoms, 12);
    }

    #[test]
    fn send_all_pairs_economical_notes_with_small_notes_and_reuses_the_quote_at_confirmation() {
        let eligible = inputs(&[1_000_000, 1_000_000, 180_000, 160_000]);
        let quote = plan(&eligible, 339_452, None, 10_000).unwrap();
        assert_eq!(quote.len(), 2);
        assert_eq!(SipBatchQuote::from_parts(&quote).amount_atoms, 1_661_096);
        assert_eq!(
            plan(&eligible, 339_452, Some(1_661_096), 10_000).unwrap(),
            quote
        );
    }

    #[test]
    fn send_all_uses_50_distinct_inputs_in_25_parts() {
        let eligible = inputs(&[2164; 50]);
        let parts = plan(&eligible, 4, None, 1).unwrap();
        assert_eq!(parts.len(), 25);
        assert_eq!(
            parts.iter().map(|part| part.amount_atoms).sum::<u64>(),
            108100
        );
        for (index, part) in parts.iter().enumerate() {
            assert_eq!(
                part.inputs,
                [
                    Some(eligible[2 * index].commitment),
                    Some(eligible[2 * index + 1].commitment),
                ]
            );
        }
    }

    #[test]
    fn single_input_selection_preserves_inputs_for_later_payments() {
        let eligible = inputs(&[25200, 25000, 10100, 200]);
        let first = plan(&eligible, 4, Some(150), 1).unwrap();
        let next = plan(&eligible[..3], 4, Some(10000), 1).unwrap();
        let last = plan(&eligible[..2], 4, Some(50155), 1).unwrap();
        assert_eq!(first[0].inputs, [Some(eligible[3].commitment), None]);
        assert_eq!(next[0].inputs, [Some(eligible[2].commitment), None]);
        assert_eq!(
            last[0].inputs,
            [Some(eligible[0].commitment), Some(eligible[1].commitment)]
        );
    }

    #[test]
    fn two_input_wallet_matches_an_exhaustive_output_oracle() {
        const FEE: u64 = 3;
        const MINIMUM: u64 = 10;
        // Enumerate recipient and change amounts independently of net_range.
        let accepts = |total: u64, amount: u64| {
            amount >= MINIMUM
                && total
                    .checked_sub(FEE + amount)
                    .is_some_and(|change| change == 0 || change >= MINIMUM)
        };
        for first in 1..=30 {
            for second in 1..=first {
                let eligible = inputs(&[first, second]);
                for amount in MINIMUM..=first + second {
                    let expected = if accepts(first + second, amount)
                        || accepts(first, amount)
                        || accepts(second, amount)
                    {
                        Some(1)
                    } else if (MINIMUM..amount)
                        .any(|part| accepts(first, part) && accepts(second, amount - part))
                    {
                        Some(2)
                    } else {
                        None
                    };
                    let plan = plan(&eligible, FEE, Some(amount.into()), MINIMUM).ok();
                    assert_eq!(
                        plan.as_ref().map(Vec::len),
                        expected,
                        "notes {first}/{second}, amount {amount}"
                    );
                    if let Some(parts) = plan {
                        assert_eq!(
                            SipBatchQuote::from_parts(&parts).amount_atoms,
                            u128::from(amount)
                        );
                        let mut used = Vec::new();
                        for part in parts {
                            let total = part
                                .inputs
                                .iter()
                                .flatten()
                                .map(|input| {
                                    assert!(!used.contains(input));
                                    used.push(*input);
                                    eligible
                                        .iter()
                                        .find(|note| &note.commitment == input)
                                        .unwrap()
                                        .atoms
                                })
                                .sum();
                            assert!(accepts(total, part.amount_atoms));
                        }
                    }
                }
            }
        }
    }

    #[test]
    fn dust_and_zero_amount_do_not_create_transactions() {
        let eligible = inputs(&[10, 2, 1, 1]);
        assert!(plan(&eligible, 4, Some(0), 1).is_err());
        assert!(plan(&eligible, 4, Some(9), 1).is_err());
        let parts = plan(&eligible, 4, None, 1).unwrap();
        assert_eq!(parts.len(), 1);
        assert_eq!(parts[0].amount_atoms, 8);
        assert!(plan(&[], 4, None, 1).is_err());
    }

    #[test]
    fn consolidation_obeys_budget_slots_and_keeps_largest_notes_free() {
        let ready = inputs(&[40, 30, 20, 10, 8, 7]);
        let planned = plan_consolidation(ready.clone(), 6, 4, 8, 0);
        assert_eq!(planned.len(), 2);
        assert_eq!(
            planned[0],
            SipPaymentPart {
                amount_atoms: 13,
                fee_atoms: 4,
                inputs: [Some(ready[3].commitment), Some(ready[5].commitment)],
            }
        );
        assert_eq!(
            planned[1].inputs,
            [Some(ready[2].commitment), Some(ready[4].commitment)]
        );
        assert_eq!(plan_consolidation(ready.clone(), 6, 4, 7, 0).len(), 1);
        assert_eq!(
            plan_consolidation(ready.clone(), 6, 4, u64::MAX, 1).len(),
            1
        );
        assert!(plan_consolidation(ready.clone(), 6, 4, u64::MAX, 2).is_empty());
        assert!(plan_consolidation(ready, 6, 4, 3, 0).is_empty());
    }

    #[test]
    fn consolidation_waits_with_four_notes_or_fewer_than_two_ready_inputs() {
        let ready = inputs(&[50, 40, 25, 10]);
        assert!(plan_consolidation(ready.clone(), 4, 4, u64::MAX, 0).is_empty());
        assert!(plan_consolidation(ready[..1].to_vec(), 8, 4, u64::MAX, 0).is_empty());
        assert!(plan_consolidation(inputs(&[u64::MAX; 5]), 5, 4, u64::MAX, 0).is_empty());
    }

    #[test]
    fn consolidation_models_fifty_notes_and_an_hourly_reward() {
        const FEE: u64 = 339_452;
        const REWARD: u64 = 2_164_000_000;
        const BUDGET: u64 = 50_000_000;
        let mut notes = inputs(&[REWARD; 50]);
        let mut fees = 0;
        let mut count = 0;
        for _ in 0..23 {
            let parts = plan_consolidation(notes.clone(), notes.len(), FEE, BUDGET - fees, 0);
            assert_eq!(parts.len(), 2);
            for part in parts {
                let original_count = notes.len();
                notes.retain(|note| !part.inputs.contains(&Some(note.commitment)));
                assert_eq!(notes.len(), original_count - 2);
                notes.push(SipInput {
                    commitment: [50 + count; 48],
                    atoms: part.amount_atoms,
                });
                fees += part.fee_atoms;
                count += 1;
            }
            notes.sort_unstable_by_key(|input| (std::cmp::Reverse(input.atoms), input.commitment));
        }
        assert_eq!(notes.len(), 4);
        assert_eq!(count, 46);
        assert_eq!(fees, 15_614_792);
        assert_eq!(
            notes.iter().map(|note| note.atoms).sum::<u64>(),
            REWARD * 50 - fees
        );

        let mut daily_fees = 0;
        for hour in 0..24 {
            notes.push(SipInput {
                commitment: [100 + hour; 48],
                atoms: REWARD,
            });
            notes.sort_unstable_by_key(|input| (std::cmp::Reverse(input.atoms), input.commitment));
            let parts = plan_consolidation(notes.clone(), notes.len(), FEE, BUDGET - daily_fees, 0);
            assert_eq!(parts.len(), 1);
            let part = &parts[0];
            notes.retain(|note| !part.inputs.contains(&Some(note.commitment)));
            notes.push(SipInput {
                commitment: [200 + hour; 48],
                atoms: part.amount_atoms,
            });
            assert_eq!(notes.len(), 4);
            daily_fees += part.fee_atoms;
        }
        assert_eq!(daily_fees, 8_146_848);
    }
}
