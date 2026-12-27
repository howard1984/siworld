//! Finds which addresses of one recovery phrase have received SIP.
//!
//! This is a display aid for choosing an address. It checks header continuity
//! and receipt inclusion, not proof of work. The balance of the address in use
//! still comes from the complete wallet scan.
use crate::{
    eng2_history::{Context, HEADER_BYTES, Header, ReceiptBlock},
    wallet::Wallet,
    wire::{DigestBytes, Hash},
};
use native::codec::{PublicTransaction, encode_digest};
use std::collections::BTreeMap;
use zeroize::Zeroizing;

const MAGIC: &[u8; 8] = b"SWEADR01";
/// Addresses examined for one phrase, matching the web wallet.
pub const ADDRESSES: u32 = 10;
const MAX_NOTES: usize = 1_000_000;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AddressTotal {
    pub account: u32,
    pub atoms: u128,
    /// True when the address has ever received SIP, even if it is empty now.
    pub used: bool,
}

struct Entry {
    account: u32,
    wallet: Wallet,
    used: bool,
    unspent: BTreeMap<DigestBytes, u64>,
}

pub struct AddressProbe {
    context: Context,
    entries: Vec<Entry>,
    height: u64,
    tip: Hash,
}

impl AddressProbe {
    pub fn new(
        genesis: &[u8],
        expected: Hash,
        seed: &Zeroizing<[u8; 32]>,
        accounts: &[u32],
    ) -> Result<Self, String> {
        let (context, _) = Context::from_genesis_with_governance_bytes(genesis, expected)?;
        let entries = accounts
            .iter()
            .map(|&account| {
                Ok(Entry {
                    account,
                    wallet: Wallet::from_seed(context.config().network, seed.clone(), account)?,
                    used: false,
                    unspent: BTreeMap::new(),
                })
            })
            .collect::<Result<Vec<_>, String>>()?;
        let tip = context.genesis();
        Ok(Self {
            context,
            entries,
            height: 0,
            tip,
        })
    }

    pub fn context(&self) -> &Context {
        &self.context
    }

    pub fn height(&self) -> u64 {
        self.height
    }

    pub fn tip(&self) -> Hash {
        self.tip
    }

    /// Nothing changes when a block is rejected.
    pub fn append(&mut self, raw_header: &[u8], receipt: &[u8]) -> Result<(), String> {
        let encoded: [u8; HEADER_BYTES] = raw_header
            .try_into()
            .map_err(|_| "address search header width rejected")?;
        let header = Header::decode(raw_header, &self.context.config().network)
            .map_err(|_| "address search header encoding rejected")?;
        if header.height != self.height + 1 || header.parent != self.tip {
            return Err("address search header does not extend the searched chain".into());
        }
        let id = header
            .id()
            .map_err(|_| "address search header identity rejected")?;
        let receipt = ReceiptBlock::decode(&self.context, &encoded, receipt)?;
        let spent = receipt
            .transactions()
            .iter()
            .map(|record| {
                PublicTransaction::decode(&record.body)
                    .map(|public| public.nf.map(|nullifier| encode_digest(&nullifier)))
                    .map_err(|_| "address search transaction fields rejected".to_string())
            })
            .collect::<Result<Vec<_>, _>>()?;
        // One thread per group of addresses. The receipt is shared, read-only.
        let threads = std::thread::available_parallelism()
            .map_or(1, usize::from)
            .min(self.entries.len())
            .max(1);
        let size = self.entries.len().div_ceil(threads).max(1);
        let found = std::thread::scope(|scope| {
            let workers = self
                .entries
                .chunks(size)
                .map(|entries| {
                    let receipt = &receipt;
                    scope.spawn(move || {
                        entries
                            .iter()
                            .map(|entry| {
                                Ok(receipt
                                    .scan_receipts(&entry.wallet)?
                                    .iter()
                                    .filter(|row| {
                                        row.note().asset_id.0 == [0; 32] && row.note().value > 0
                                    })
                                    .map(|row| (row.nullifier, row.note().value))
                                    .collect::<Vec<_>>())
                            })
                            .collect::<Result<Vec<_>, String>>()
                    })
                })
                .collect::<Vec<_>>();
            workers
                .into_iter()
                .map(|worker| {
                    worker
                        .join()
                        .map_err(|_| "address search stopped".to_string())?
                })
                .collect::<Result<Vec<_>, String>>()
        })?;
        for (entry, rows) in self.entries.iter_mut().zip(found.into_iter().flatten()) {
            entry.used |= !rows.is_empty();
            entry.unspent.extend(rows);
            for nullifier in spent.iter().flatten() {
                entry.unspent.remove(nullifier);
            }
        }
        self.height = header.height;
        self.tip = id;
        Ok(())
    }

    /// Start from a combined wallet pass instead of reading the chain again.
    /// Every address must be present in that pass.
    pub fn adopt(
        &mut self,
        lead: u32,
        state: &crate::eng2_light::Eng2LightState,
    ) -> Result<(), String> {
        let wallets = std::iter::once((lead, state.wallet()))
            .chain(state.companion_wallets())
            .collect::<BTreeMap<_, _>>();
        let mut found = Vec::with_capacity(self.entries.len());
        for entry in &self.entries {
            let wallet = wallets
                .get(&entry.account)
                .filter(|wallet| wallet.address() == entry.wallet.address())
                .ok_or("combined pass lacks an address")?;
            let rows = wallet
                .receipts()
                .iter()
                .filter(|row| row.note().asset_id.0 == [0; 32] && row.note().value > 0);
            found.push((
                rows.clone().next().is_some(),
                rows.filter(|row| !row.spent)
                    .map(|row| (row.nullifier, row.note().value))
                    .collect(),
            ));
        }
        if state.context().binding() != self.context.binding() {
            return Err("combined pass belongs to another network".into());
        }
        for (entry, (used, unspent)) in self.entries.iter_mut().zip(found) {
            entry.used = used;
            entry.unspent = unspent;
        }
        self.height = state.height();
        self.tip = state.tip();
        Ok(())
    }

    pub fn totals(&self) -> Vec<AddressTotal> {
        self.entries
            .iter()
            .map(|entry| AddressTotal {
                account: entry.account,
                atoms: entry.unspent.values().map(|value| u128::from(*value)).sum(),
                used: entry.used,
            })
            .collect()
    }

    /// Private balances. The caller seals this before writing it to disk.
    pub fn state(&self) -> Zeroizing<Vec<u8>> {
        let mut out = Zeroizing::new(MAGIC.to_vec());
        out.extend(self.context.binding());
        out.extend(self.height.to_le_bytes());
        out.extend(self.tip);
        out.extend((self.entries.len() as u32).to_le_bytes());
        for entry in &self.entries {
            out.extend(entry.account.to_le_bytes());
            out.push(u8::from(entry.used));
            out.extend((entry.unspent.len() as u32).to_le_bytes());
            for (nullifier, value) in &entry.unspent {
                out.extend(nullifier);
                out.extend(value.to_le_bytes());
            }
        }
        out
    }

    /// Resume from sealed local state. The caller checks that the saved tip is
    /// still on the current chain before appending to it.
    pub fn restore(&mut self, bytes: &[u8]) -> Result<(), String> {
        const INVALID: &str = "saved address search rejected";
        let mut rest = bytes;
        let mut take = |length: usize| -> Result<&[u8], String> {
            let (head, tail) = rest.split_at_checked(length).ok_or(INVALID)?;
            rest = tail;
            Ok(head)
        };
        let binding = self.context.binding();
        if take(MAGIC.len())? != MAGIC || take(binding.len())? != &binding[..] {
            return Err(INVALID.into());
        }
        let height = u64::from_le_bytes(take(8)?.try_into().expect("fixed width"));
        let tip: Hash = take(32)?.try_into().expect("fixed width");
        let count = u32::from_le_bytes(take(4)?.try_into().expect("fixed width")) as usize;
        if count != self.entries.len() {
            return Err(INVALID.into());
        }
        let mut restored = Vec::with_capacity(count);
        for entry in &self.entries {
            if u32::from_le_bytes(take(4)?.try_into().expect("fixed width")) != entry.account {
                return Err(INVALID.into());
            }
            let used = take(1)?[0] != 0;
            let notes = u32::from_le_bytes(take(4)?.try_into().expect("fixed width")) as usize;
            if notes > MAX_NOTES {
                return Err(INVALID.into());
            }
            let mut unspent = BTreeMap::new();
            for _ in 0..notes {
                let nullifier: DigestBytes = take(48)?.try_into().expect("fixed width");
                let value = u64::from_le_bytes(take(8)?.try_into().expect("fixed width"));
                unspent.insert(nullifier, value);
            }
            restored.push((used, unspent));
        }
        if !rest.is_empty() {
            return Err(INVALID.into());
        }
        for (entry, (used, unspent)) in self.entries.iter_mut().zip(restored) {
            entry.used = used;
            entry.unspent = unspent;
        }
        self.height = height;
        self.tip = tip;
        Ok(())
    }
}

/// The addresses to list: every number up to the last one that holds SIP, with
/// no gaps, always including the first.
pub fn listed(totals: &[AddressTotal]) -> u32 {
    totals
        .iter()
        .filter(|total| total.atoms > 0)
        .map(|total| total.account + 1)
        .max()
        .unwrap_or(1)
}
