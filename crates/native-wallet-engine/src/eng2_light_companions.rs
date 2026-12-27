//! Further addresses of one recovery phrase, read in the same pass.
//!
//! Header work, receipt inclusion and the output tree do not depend on the
//! address. The leading wallet verifies them once. Each companion keeps only
//! its own notes, spent notes and membership paths.
use super::*;
use crate::paths::{OwnedMap, SharedPath};
use crate::wallet::OwnedNote;

const MAGIC: &[u8; 8] = b"SWE2CO01";
pub const MAX_COMPANION_CACHE: usize = 64 * 1024 * 1024;

pub(super) struct Companion {
    account: u32,
    wallet: Wallet,
    spent: BTreeSet<DigestBytes>,
    commitments: BTreeSet<DigestBytes>,
    owned: OwnedMap,
}

pub(super) struct Staged {
    receipts: Vec<OwnedNote>,
    spent: BTreeSet<DigestBytes>,
    commitments: BTreeSet<DigestBytes>,
    outputs: BTreeSet<DigestBytes>,
    pub(super) path: SharedPath,
}

impl Staged {
    /// False when this companion cannot keep the output.
    pub(super) fn output(&mut self, commitment: &DigestBytes) -> bool {
        self.path.retain = self.outputs.contains(commitment);
        !self.path.retain
            || self.path.owned.len() < crate::paths::MAX_OWNED
                && self.commitments.insert(*commitment)
    }
}

impl Eng2LightState {
    /// Read these addresses together with this one from the first block.
    pub fn follow(&mut self, seed: &Zeroizing<[u8; 32]>, accounts: &[u32]) -> Result<(), String> {
        if self.height() != 0 || !self.companions.is_empty() {
            return Err("eng2 companion addresses require an unread wallet".into());
        }
        self.companions = self.empty_companions(seed, accounts)?;
        Ok(())
    }

    fn empty_companions(
        &self,
        seed: &Zeroizing<[u8; 32]>,
        accounts: &[u32],
    ) -> Result<Vec<Companion>, String> {
        let mut addresses = BTreeSet::from([encode_digest(&self.wallet.address().owner())]);
        accounts
            .iter()
            .map(|&account| {
                let wallet =
                    Wallet::from_seed(self.context.config().network, seed.clone(), account)?;
                if !addresses.insert(encode_digest(&wallet.address().owner())) {
                    return Err("eng2 companion address repeated".into());
                }
                Ok(Companion {
                    account,
                    wallet,
                    spent: BTreeSet::new(),
                    commitments: BTreeSet::new(),
                    owned: OwnedMap::new(),
                })
            })
            .collect()
    }

    pub fn has_companions(&self) -> bool {
        !self.companions.is_empty()
    }

    pub fn companion_wallets(&self) -> impl Iterator<Item = (u32, &Wallet)> {
        self.companions.iter().map(|row| (row.account, &row.wallet))
    }

    pub(super) fn stage_companions(
        &self,
        receipt: &ReceiptBlock,
        nullifiers: &BTreeSet<DigestBytes>,
    ) -> Result<Vec<Staged>, String> {
        if self.companions.is_empty() {
            return Ok(Vec::new());
        }
        let threads = std::thread::available_parallelism().map_or(1, usize::from);
        let size = self.companions.len().div_ceil(threads);
        std::thread::scope(|scope| {
            let workers = self
                .companions
                .chunks(size)
                .map(|rows| {
                    scope.spawn(move || {
                        rows.iter()
                            .map(|row| row.stage(receipt, nullifiers))
                            .collect::<Result<Vec<_>, _>>()
                    })
                })
                .collect::<Vec<_>>();
            let mut staged = Vec::with_capacity(self.companions.len());
            for worker in workers {
                staged.extend(worker.join().map_err(|_| "eng2 companion scan stopped")??);
            }
            Ok(staged)
        })
    }

    /// `trial` already holds the new public state. Only its private sets are
    /// exchanged while each companion records its notes.
    pub(super) fn commit_companions(
        &mut self,
        trial: &mut State,
        staged: Vec<Staged>,
        block: &Block,
    ) {
        if staged.len() != self.companions.len() {
            self.companions.clear();
        }
        for (row, mut next) in self.companions.iter_mut().zip(staged) {
            std::mem::swap(&mut trial.spent, &mut next.spent);
            std::mem::swap(&mut trial.commitments, &mut next.commitments);
            row.wallet.commit_light_receipts(
                trial,
                next.receipts,
                std::slice::from_ref(block),
                true,
            );
            std::mem::swap(&mut trial.spent, &mut next.spent);
            std::mem::swap(&mut trial.commitments, &mut next.commitments);
            row.spent = next.spent;
            row.commitments = next.commitments;
            row.owned = next.path.owned;
        }
    }

    /// Ends the combined pass after `inspect` has seen it complete. None when
    /// that refuses it; this wallet continues alone either way.
    pub fn take_companions_with(
        &mut self,
        inspect: impl FnOnce(&Self) -> bool,
    ) -> Option<Vec<(u32, Self)>> {
        let accepted = inspect(self);
        let companions = self.take_companions();
        accepted.then_some(companions)
    }

    /// Complete wallets for the companions. This one continues alone.
    pub fn take_companions(&mut self) -> Vec<(u32, Self)> {
        std::mem::take(&mut self.companions)
            .into_iter()
            .map(|row| {
                let mut state = self.state.clone();
                state.spent = row.spent;
                state.commitments = row.commitments;
                (
                    row.account,
                    Self {
                        header_validation: self.header_validation,
                        context: self.context.clone(),
                        state,
                        wallet: row.wallet,
                        paths: self.paths.with_owned(row.owned),
                        headers: self.headers.clone(),
                        genesis_governance: self.genesis_governance.clone(),
                        checkpoint_governance: self.checkpoint_governance.clone(),
                        checkpoint_replay_required: self.checkpoint_replay_required,
                        prover: None,
                        prepared: None,
                        companions: Vec::new(),
                    },
                )
            })
            .collect()
    }

    /// Private notes of the companions at this height. The caller seals them.
    pub fn companion_cache(&self) -> Result<Zeroizing<Vec<u8>>, String> {
        let mut out = Zeroizing::new(MAGIC.to_vec());
        out.extend(binding(&self.context));
        out.extend(encode_digest(&self.wallet.address().owner()));
        out.extend(self.height().to_le_bytes());
        out.extend(self.tip());
        out.push(u8::try_from(self.companions.len()).map_err(|_| "eng2 companion count rejected")?);
        for row in &self.companions {
            out.extend(row.account.to_le_bytes());
            for part in [
                row.wallet.local_receipt_cache()?,
                Zeroizing::new(self.paths.with_owned(row.owned.clone()).cache_owned()),
            ] {
                out.extend((part.len() as u32).to_le_bytes());
                out.extend_from_slice(&part);
            }
        }
        if out.len() > MAX_COMPANION_CACHE {
            return Err("eng2 companion cache capacity exceeded".into());
        }
        Ok(out)
    }

    /// Continue a combined pass. The record must belong to exactly this wallet,
    /// height and block; otherwise nothing changes.
    pub fn open_companions(
        &mut self,
        seed: &Zeroizing<[u8; 32]>,
        bytes: &[u8],
    ) -> Result<(), String> {
        const INVALID: &str = "eng2 companion cache rejected";
        let mut input = bytes;
        let mut take = |count: usize| -> Result<&[u8], String> {
            let (value, rest) = input.split_at_checked(count).ok_or(INVALID)?;
            input = rest;
            Ok(value)
        };
        let context = binding(&self.context);
        if !self.companions.is_empty()
            || take(MAGIC.len())? != MAGIC
            || take(context.len())? != context
            || take(48)? != encode_digest(&self.wallet.address().owner())
            || take(8)? != self.height().to_le_bytes()
            || take(32)? != self.tip()
        {
            return Err(INVALID.into());
        }
        let count = take(1)?[0];
        let mut rows = Vec::new();
        for _ in 0..count {
            let account = u32::from_le_bytes(take(4)?.try_into().expect("fixed account"));
            let length = u32::from_le_bytes(take(4)?.try_into().expect("fixed length")) as usize;
            let receipts = take(length)?;
            let length = u32::from_le_bytes(take(4)?.try_into().expect("fixed length")) as usize;
            rows.push((account, receipts, take(length)?));
        }
        if !input.is_empty() {
            return Err(INVALID.into());
        }
        let accounts = rows.iter().map(|row| row.0).collect::<Vec<_>>();
        let mut companions = self.empty_companions(seed, &accounts)?;
        for (row, (_, receipts, owned)) in companions.iter_mut().zip(rows) {
            let mut state = self.state.clone();
            row.wallet.open_local_receipts(&mut state, receipts)?;
            for note in row.wallet.receipts() {
                if !self.payment_inclusion_valid(note.height, note.block_id) {
                    return Err(INVALID.into());
                }
            }
            let mut paths = self.paths.with_owned(OwnedMap::new());
            paths.open_local_owned(owned)?;
            let expected = row
                .wallet
                .receipts()
                .iter()
                .filter(|note| !note.spent && note.note().value > 0)
                .map(|note| note.commitment)
                .collect::<BTreeSet<_>>();
            if expected != paths.all_paths().into_keys().collect() {
                return Err(INVALID.into());
            }
            row.spent = state.spent;
            row.commitments = state.commitments;
            row.owned = paths.into_owned();
        }
        self.companions = companions;
        Ok(())
    }
}

impl Companion {
    fn stage(
        &self,
        receipt: &ReceiptBlock,
        nullifiers: &BTreeSet<DigestBytes>,
    ) -> Result<Staged, String> {
        let receipts = receipt.scan_receipts(&self.wallet)?;
        let mut spent = self.spent.clone();
        let mut owned = self.owned.clone();
        for row in self.wallet.receipts().iter().chain(&receipts) {
            if nullifiers.contains(&row.nullifier) {
                if !spent.insert(row.nullifier) {
                    return Err("eng2 wallet owned nullifier already spent".into());
                }
                owned.remove(&row.commitment);
            }
        }
        let outputs = receipts
            .iter()
            .filter(|row| row.note().value > 0 && !spent.contains(&row.nullifier))
            .map(|row| row.commitment)
            .collect();
        Ok(Staged {
            receipts,
            spent,
            commitments: self.commitments.clone(),
            outputs,
            path: SharedPath {
                owned,
                retain: false,
            },
        })
    }
}
