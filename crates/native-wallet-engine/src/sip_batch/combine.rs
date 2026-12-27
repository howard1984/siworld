//! Combine this wallet's own notes so every payment leaves as one transaction.
//!
//! A payment spends at most two notes. Notes are therefore first sent to this
//! wallet's own address, two at a time, until the payment fits in one
//! transaction and the recipient receives the exact amount as one note.

use super::*;
use native::multi_asset::MIN_PACKAGE_DEPOSIT;

const COMBINE_ID: [u8; 8] = *b"SWMERGE1";
/// With two notes the whole balance still fits in one payment, and the larger
/// one stays spendable while the rest is being combined.
const KEEP_NOTES: usize = 2;
/// Leaves submission slots for payments made while notes are combined.
const AUTOMATIC_IN_FLIGHT: usize = 2;
/// A branch switch rarely reaches this far back. It would leave a self payment
/// without its inputs until the checkpoint rules it out.
const SETTLED_BLOCKS: u64 = 6;

/// A confirmed payment that has not been given its inputs yet.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SipPaymentRequest {
    pub amount_atoms: u128,
    pub priority: bool,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SipRequestState {
    /// Fits in one transaction now. Confirm it with these inputs excluded.
    Ready { excluded: Vec<DigestBytes> },
    /// Needs this many combining transactions, including unconfirmed ones.
    Combining { transactions: usize },
    /// The wallet does not hold enough after fees.
    Short,
}

pub struct SipCombinePlan {
    pub requests: Vec<SipRequestState>,
    /// Self payments to reserve now.
    pub parts: Vec<SipPaymentPart>,
}

/// The exact terms of a payment that is preceded by combining transactions.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SipCombineQuote {
    pub amount_atoms: u128,
    /// Fees of the payment and of all combining transactions.
    pub fee_atoms: u128,
    pub transactions: usize,
}

pub struct SipCombineRelease {
    pub index: Zeroizing<Vec<u8>>,
    /// Stored packets that no remaining attempt refers to.
    pub packets: Vec<Hash>,
}

#[derive(Clone, Copy, Debug)]
struct Note {
    atoms: u64,
    /// `None` until the transaction that creates it is included.
    commitment: Option<DigestBytes>,
}

#[derive(Clone, Copy)]
struct Fees {
    combine: u64,
    payment: u64,
}

impl Fees {
    /// Every note beyond the second needs one combining transaction.
    fn total(self, notes: usize) -> u128 {
        u128::from(self.combine) * notes.saturating_sub(KEEP_NOTES) as u128
            + u128::from(self.payment)
    }
}

/// The fewest of the largest notes that pay `amount` and leave valid change.
fn notes_for(notes: &[Note], amount: u128, fees: Fees) -> Option<usize> {
    let mut total = 0u128;
    (1..=notes.len()).find(|&count| {
        total += u128::from(notes[count - 1].atoms);
        total
            .checked_sub(amount + fees.total(count))
            .is_some_and(|change| change == 0 || change >= u128::from(MIN_PACKAGE_DEPOSIT))
    })
}

/// Pair the smallest notes first, which keeps the number of rounds low.
fn pair_smallest(mut notes: Vec<Note>, limit: usize, fee: u64) -> Vec<SipPaymentPart> {
    let mut parts = Vec::new();
    while parts.len() < limit && notes.len() >= 2 {
        let (Some(second), Some(first)) = (notes.pop(), notes.pop()) else {
            break;
        };
        let Some(amount_atoms) = first
            .atoms
            .checked_add(second.atoms)
            .and_then(|total| total.checked_sub(fee))
        else {
            break;
        };
        parts.push(SipPaymentPart {
            amount_atoms,
            fee_atoms: fee,
            inputs: [first.commitment, second.commitment],
        });
    }
    parts
}

pub fn is_sip_combine(id: &Hash) -> bool {
    id.starts_with(&COMBINE_ID)
}

impl Eng2LightState {
    fn combine_notes(
        &self,
        index: &SipBatchIndex,
        reserved: &[DigestBytes],
    ) -> Result<Vec<Note>, String> {
        let floor = self.sip_fee(false)?.max(MIN_PACKAGE_DEPOSIT);
        let mut notes = self
            .sip_inputs(reserved)
            .into_iter()
            .map(|input| Note {
                atoms: input.atoms,
                commitment: Some(input.commitment),
            })
            .collect::<Vec<_>>();
        for reservation in index.reservations() {
            for (position, part) in reservation.parts.iter().enumerate() {
                let position = position as u32;
                if index.attempt(&reservation.id, position).is_some()
                    && self.sip_batch_original_status(index, reservation.id, position)?
                        != SipBatchOriginal::Current
                {
                    continue;
                }
                // Inputs become spent with the block that creates the outputs.
                let Some(total) = self.unspent_inputs(part) else {
                    continue;
                };
                let own = is_sip_combine(&reservation.id);
                let change = total
                    .checked_sub(u128::from(part.amount_atoms) + u128::from(part.fee_atoms))
                    .ok_or("eng2 payment change exceeds its inputs")?;
                for atoms in [u64::try_from(change).ok(), own.then_some(part.amount_atoms)] {
                    if let Some(atoms) = atoms {
                        notes.push(Note {
                            atoms,
                            commitment: None,
                        });
                    }
                }
            }
        }
        notes.retain(|note| note.atoms > floor);
        notes.sort_unstable_by_key(|note| (std::cmp::Reverse(note.atoms), note.commitment));
        Ok(notes)
    }

    fn combine_ready(&self, commitment: &DigestBytes, now: u64) -> Result<bool, String> {
        Ok(self.wallet().receipts().iter().any(|row| {
            &row.commitment == commitment
                && row.height.max(row.note().unlock_height) + SETTLED_BLOCKS <= self.height()
        }) && self.sip_background_ready(commitment, now)?)
    }

    /// Self payments that are still changing the balance, and their value.
    pub fn sip_combining(&self, index: &SipBatchIndex) -> (usize, u128) {
        index
            .reservations()
            .filter(|row| is_sip_combine(&row.id))
            .flat_map(|row| &row.parts)
            .filter(|part| self.unspent_inputs(part).is_some())
            .fold((0, 0), |(count, atoms), part| {
                (count + 1, atoms + u128::from(part.amount_atoms))
            })
    }

    fn unspent_inputs(&self, part: &SipPaymentPart) -> Option<u128> {
        part.inputs.iter().flatten().try_fold(0u128, |sum, input| {
            self.wallet()
                .receipts()
                .iter()
                .find(|row| &row.commitment == input && !row.spent)
                .map(|row| sum + u128::from(row.note().value))
        })
    }

    fn combine_exclusions(
        index: &SipBatchIndex,
        legacy_reserved: &[DigestBytes],
    ) -> Vec<DigestBytes> {
        index
            .reserved_inputs()
            .chain(legacy_reserved)
            .copied()
            .collect()
    }

    /// Decide what to do for `requests`, in order. Notes chosen for one request
    /// are not offered to a later one. Without requests, settled notes that the
    /// background policy allows at `automatic` are combined down to two.
    /// `settled` tells whether a statement is included or ruled out for good.
    pub fn sip_combine_plan(
        &self,
        index: &SipBatchIndex,
        legacy_reserved: &[DigestBytes],
        requests: &[SipPaymentRequest],
        automatic: Option<u64>,
        settled: impl Fn(Hash) -> bool,
    ) -> Result<SipCombinePlan, String> {
        if self.height() == 0 || index.scope != self.sip_batch_scope() {
            return Err("eng2 combining requires this wallet at a verified tip".into());
        }
        let combine_fee = self.sip_fee(false)?;
        let mut excluded = Self::combine_exclusions(index, legacy_reserved);
        let mut notes = self.combine_notes(index, &excluded)?;
        // Another copy of this wallet can spend the same notes first. Such an
        // attempt keeps its submission slot until the checkpoint rules it out.
        let combining = index
            .reservations()
            .filter(|row| is_sip_combine(&row.id))
            .filter(|row| {
                index
                    .attempt(&row.id, 0)
                    .is_none_or(|attempt| !settled(attempt.statement_id))
            })
            .count();
        let mut plan = SipCombinePlan {
            requests: Vec::with_capacity(requests.len()),
            parts: Vec::new(),
        };
        let mut slots = MAX_SIP_BATCH_IN_FLIGHT.saturating_sub(combining);
        for request in requests {
            let direct =
                self.sip_payment_plan(Some(request.amount_atoms), request.priority, &excluded);
            if let Ok([part]) = direct.as_deref() {
                plan.requests.push(SipRequestState::Ready {
                    excluded: excluded.clone(),
                });
                let used = part.inputs.iter().flatten().copied().collect::<Vec<_>>();
                notes.retain(|note| note.commitment.is_none_or(|id| !used.contains(&id)));
                excluded.extend(used);
                continue;
            }
            let fees = Fees {
                combine: combine_fee,
                payment: self.sip_fee(request.priority)?,
            };
            let Some(count) = notes_for(&notes, request.amount_atoms, fees) else {
                plan.requests.push(SipRequestState::Short);
                continue;
            };
            let chosen = notes.drain(..count).collect::<Vec<_>>();
            let available = chosen
                .iter()
                .copied()
                .filter(|note| note.commitment.is_some())
                .collect::<Vec<_>>();
            if count <= KEEP_NOTES && available.len() == count {
                // Only these notes remain available to the payment planner.
                let used = available.iter().filter_map(|note| note.commitment);
                let mut others = excluded.clone();
                others.extend(notes.iter().filter_map(|note| note.commitment));
                others.extend(
                    self.sip_inputs(&excluded)
                        .iter()
                        .map(|input| input.commitment)
                        .filter(|id| !available.iter().any(|note| note.commitment == Some(*id))),
                );
                others.sort_unstable();
                others.dedup();
                plan.requests
                    .push(SipRequestState::Ready { excluded: others });
                excluded.extend(used);
                continue;
            }
            let wanted = count.saturating_sub(KEEP_NOTES);
            let unconfirmed = chosen.len() - available.len();
            plan.requests.push(SipRequestState::Combining {
                transactions: wanted + unconfirmed,
            });
            let parts = pair_smallest(available.clone(), slots.min(wanted), combine_fee);
            slots -= parts.len();
            plan.parts.extend(parts);
            excluded.extend(available.iter().filter_map(|note| note.commitment));
        }
        if requests.is_empty()
            && let Some(now) = automatic
        {
            let mut ready = Vec::new();
            for note in &notes {
                if let Some(commitment) = &note.commitment
                    && self.combine_ready(commitment, now)?
                {
                    ready.push(*note);
                }
            }
            let limit = AUTOMATIC_IN_FLIGHT
                .saturating_sub(combining)
                .min(notes.len().saturating_sub(KEEP_NOTES));
            plan.parts = pair_smallest(ready, limit, combine_fee);
        }
        Ok(plan)
    }

    /// Terms for a new payment behind `earlier` ones when it does not fit in
    /// one transaction. `None` sends everything that is left after fees.
    pub fn sip_combine_quote(
        &self,
        index: &SipBatchIndex,
        legacy_reserved: &[DigestBytes],
        earlier: &[SipPaymentRequest],
        amount: Option<u128>,
        priority: bool,
    ) -> Result<SipCombineQuote, SipPaymentPlanError> {
        let unavailable = |_| SipPaymentPlanError::UnverifiedTip;
        let excluded = Self::combine_exclusions(index, legacy_reserved);
        let mut notes = self.combine_notes(index, &excluded).map_err(unavailable)?;
        let fees = |priority| -> Result<Fees, SipPaymentPlanError> {
            Ok(Fees {
                combine: self
                    .sip_fee(false)
                    .map_err(|_| SipPaymentPlanError::FeeOverflow)?,
                payment: self
                    .sip_fee(priority)
                    .map_err(|_| SipPaymentPlanError::FeeOverflow)?,
            })
        };
        for request in earlier {
            let count = notes_for(&notes, request.amount_atoms, fees(request.priority)?)
                .ok_or(SipPaymentPlanError::InsufficientFunds)?;
            notes.drain(..count);
        }
        let fees = fees(priority)?;
        let total: u128 = notes.iter().map(|note| u128::from(note.atoms)).sum();
        let (amount_atoms, count) = match amount {
            Some(amount) if amount < u128::from(MIN_PACKAGE_DEPOSIT) => {
                return Err(SipPaymentPlanError::BelowMinimum);
            }
            Some(amount) => {
                let count = notes_for(&notes, amount, fees).ok_or_else(|| {
                    if total >= amount + fees.total(notes.len()) {
                        SipPaymentPlanError::InvalidOutput
                    } else {
                        SipPaymentPlanError::InsufficientFunds
                    }
                })?;
                (amount, count)
            }
            None => (
                total
                    .checked_sub(fees.total(notes.len()))
                    .filter(|amount| *amount >= u128::from(MIN_PACKAGE_DEPOSIT))
                    .ok_or(SipPaymentPlanError::InsufficientFunds)?,
                notes.len(),
            ),
        };
        if u64::try_from(amount_atoms).is_err() {
            return Err(SipPaymentPlanError::InvalidOutput);
        }
        Ok(SipCombineQuote {
            amount_atoms,
            fee_atoms: fees.total(count),
            transactions: count.saturating_sub(KEEP_NOTES),
        })
    }

    /// Reserve one planned self payment. The caller publishes the returned
    /// index under the wallet lock before anything is proved.
    pub fn stage_sip_combine(
        &self,
        index: &SipBatchIndex,
        random: [u8; 24],
        part: SipPaymentPart,
        legacy_reserved: &[DigestBytes],
    ) -> Result<Zeroizing<Vec<u8>>, String> {
        self.check_sip_preparation(
            self.context().config().network,
            self.tip_snapshot().selector,
        )?;
        let reserved = Self::combine_exclusions(index, legacy_reserved);
        let total = self.validate_sip_part(false, &part, &reserved, None)?;
        if part.inputs[1].is_none()
            || total != u128::from(part.amount_atoms) + u128::from(part.fee_atoms)
        {
            return Err("eng2 combining must return the full value of two inputs".into());
        }
        let mut id = [0; 32];
        id[..8].copy_from_slice(&COMBINE_ID);
        id[8..].copy_from_slice(&random);
        let reservation = SipBatchReservation {
            id,
            scope: self.sip_batch_scope(),
            anchor: self.tip_snapshot().selector,
            recipient: self.wallet().address(),
            amount_atoms: u128::from(part.amount_atoms),
            fee_ceiling_atoms: u128::from(part.fee_atoms),
            priority: false,
            parts: vec![part],
        };
        reservation.validate()?;
        index.stage(&reservation, legacy_reserved)
    }

    /// Drop self payments that need no more tracking: covered by the
    /// checkpoint, ruled out by it, or never signed and no longer possible.
    /// Payments to anyone else always stay in the index.
    pub fn release_sip_combines(
        &self,
        index: &SipBatchIndex,
        floor: Option<VerifiedCheckpoint>,
        mut included: impl FnMut(Hash) -> Option<Snapshot>,
        mut absent: impl FnMut(Hash) -> bool,
    ) -> Result<Option<SipCombineRelease>, String> {
        if index.scope != self.sip_batch_scope() {
            return Err("eng2 batch index belongs to another wallet".into());
        }
        let mut released = BTreeSet::new();
        for reservation in index.reservations().filter(|row| is_sip_combine(&row.id)) {
            let id = reservation.id;
            let attempts = index
                .attempts
                .range((id, 0)..=(id, u32::MAX))
                .chain(index.retired.range((id, 0)..=(id, u32::MAX)))
                .map(|(_, attempt)| attempt)
                .collect::<Vec<_>>();
            let done = if attempts.is_empty() {
                reservation
                    .parts
                    .iter()
                    .any(|part| self.validate_sip_part(false, part, &[], None).is_err())
            } else if let Some(floor) = floor {
                attempts.iter().all(|attempt| {
                    self.sip_batch_absence_finalized(index, floor, attempt)
                        && absent(attempt.statement_id)
                }) || self
                    .finalize_sip_batch(index, id, floor, &mut included, &mut absent)?
                    .is_some()
            } else {
                false
            };
            if done {
                released.insert(id);
            }
        }
        if released.is_empty() {
            return Ok(None);
        }
        let packets = index
            .attempts()
            .chain(index.retired_attempts())
            .filter(|((id, _), _)| released.contains(id))
            .filter_map(|(_, attempt)| attempt.packet_reference())
            .collect();
        Ok(Some(SipCombineRelease {
            index: index.encode_without(&released)?,
            packets,
        }))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const FEE: u64 = 340_000;
    const FEES: Fees = Fees {
        combine: FEE,
        payment: FEE,
    };

    fn id(index: usize) -> DigestBytes {
        let mut id = [0; 48];
        id[..8].copy_from_slice(&(index as u64).to_be_bytes());
        id
    }

    fn notes(atoms: impl IntoIterator<Item = u64>) -> Vec<Note> {
        let mut notes = atoms
            .into_iter()
            .enumerate()
            .map(|(index, atoms)| Note {
                atoms,
                commitment: Some(id(index)),
            })
            .collect::<Vec<_>>();
        notes.sort_unstable_by_key(|note| std::cmp::Reverse(note.atoms));
        notes
    }

    /// Runs the planned merges to the end and returns the last notes.
    fn combine(mut notes: Vec<Note>, amount: u128) -> (Vec<Note>, usize, usize) {
        let mut transactions = 0;
        let mut rounds = 0;
        loop {
            let count = notes_for(&notes, amount, FEES).unwrap();
            if count <= KEEP_NOTES {
                return (notes, transactions, rounds);
            }
            rounds += 1;
            let parts = pair_smallest(
                notes[..count].to_vec(),
                MAX_SIP_BATCH_IN_FLIGHT.min(count - KEEP_NOTES),
                FEE,
            );
            assert!(!parts.is_empty());
            for part in parts {
                transactions += 1;
                notes.retain(|note| !part.inputs.contains(&note.commitment));
                notes.push(Note {
                    atoms: part.amount_atoms,
                    commitment: Some(id(1_000 + transactions)),
                });
            }
            notes.sort_unstable_by_key(|note| std::cmp::Reverse(note.atoms));
        }
    }

    #[test]
    fn a_large_amount_ends_in_one_exact_payment_with_the_quoted_fees() {
        let start = notes(vec![2_300_000_000; 180]);
        let amount = 400_000_000_000;
        let count = notes_for(&start, amount, FEES).unwrap();
        let before: u128 = start.iter().map(|note| u128::from(note.atoms)).sum();
        let (end, transactions, rounds) = combine(start, amount);
        assert_eq!(transactions, count - KEEP_NOTES);
        assert!(rounds <= transactions.div_ceil(MAX_SIP_BATCH_IN_FLIGHT) + 4);
        let after: u128 = end.iter().map(|note| u128::from(note.atoms)).sum();
        assert_eq!(before - after, u128::from(FEE) * transactions as u128);
        let paid: u128 = end[..notes_for(&end, amount, FEES).unwrap()]
            .iter()
            .map(|note| u128::from(note.atoms))
            .sum();
        assert!(paid >= amount + u128::from(FEE));
    }

    #[test]
    fn send_all_leaves_nothing_behind() {
        let start = notes([
            900_000_000,
            800_000_000,
            700_000_000,
            600_000_000,
            500_000_000,
        ]);
        let total: u128 = start.iter().map(|note| u128::from(note.atoms)).sum();
        let amount = total - FEES.total(5);
        assert_eq!(notes_for(&start, amount, FEES), Some(5));
        let (end, transactions, _) = combine(start, amount);
        assert_eq!((end.len(), transactions), (2, 3));
        let left: u128 = end.iter().map(|note| u128::from(note.atoms)).sum();
        assert_eq!(left, amount + u128::from(FEE));
    }

    #[test]
    fn change_too_small_to_exist_takes_another_note() {
        let start = notes([1_000_000_000, 1_000_000_000, 500_000_000]);
        let amount = 2_000_000_000 - u128::from(FEE) - 1;
        assert_eq!(notes_for(&start, amount, FEES), Some(3));
        assert_eq!(notes_for(&start[..2], amount, FEES), None);
        assert_eq!(notes_for(&start, amount + 1, FEES), Some(2));
    }

    #[test]
    fn combining_pairs_the_smallest_notes_and_keeps_the_largest_free() {
        let start = notes([5_000_000_000, 40_000_000, 30_000_000, 20_000_000]);
        let parts = pair_smallest(start, 1, FEE);
        assert_eq!(parts.len(), 1);
        assert_eq!(parts[0].amount_atoms, 50_000_000 - FEE);
        assert!(!parts[0].inputs.contains(&Some(id(0))));
        assert!(pair_smallest(notes([5]), 4, FEE).is_empty());
    }
}
