//! Small lookup service for published payments.
//!
//! The index stores nothing it has not verified itself. Callers can repeat every
//! check from the returned record, so the operator is never trusted for amounts
//! or addresses. This index reads a directory of public block files; a real
//! deployment reads the same data from its own full node.
use crate::{ADDRESS_BYTES, Hash, Payment, Record, SIP, address, hex};
use engine::eng2_history::{Context, HEADER_BYTES, ReceiptBlock};
use serde_json::{Value, json};
use std::{collections::BTreeMap, path::Path};

const MAX_WAITING: usize = 10_000;
pub const MAX_PAGE: usize = 100;

pub struct Block {
    pub id: Hash,
    pub header: [u8; HEADER_BYTES],
    pub receipt: Vec<u8>,
}

pub struct Index {
    context: Context,
    blocks: Vec<Block>,
    transactions: BTreeMap<Hash, usize>,
    /// Verified payments, whether or not a checkpoint covers them yet.
    published: BTreeMap<Hash, (Record, Payment)>,
    /// Final payments in the order in which they became final. The position is
    /// the poll cursor. Nothing here can be undone, so entries never move.
    finals: Vec<Hash>,
    /// Well-formed records whose transaction is not in a selected block yet.
    waiting: BTreeMap<Hash, Record>,
    checkpoint_height: u64,
}

pub enum Published {
    Stored,
    AlreadyStored,
    Waiting,
}

impl Index {
    pub fn new(context: Context) -> Self {
        Self {
            context,
            blocks: Vec::new(),
            transactions: BTreeMap::new(),
            published: BTreeMap::new(),
            finals: Vec::new(),
            waiting: BTreeMap::new(),
            checkpoint_height: 0,
        }
    }

    pub fn open(directory: &Path) -> Result<Self, String> {
        let read = |name: &str| {
            std::fs::read(directory.join(name)).map_err(|error| format!("{name}: {error}"))
        };
        let id: Hash = read("genesis-id.bin")?
            .try_into()
            .map_err(|_| "genesis-id.bin width")?;
        let mut index = Self::new(Context::from_genesis(&read("genesis.bin")?, id)?);
        let mut height = 1;
        while directory.join(format!("header-{height}.bin")).exists() {
            index.append(
                &read(&format!("header-{height}.bin"))?,
                read(&format!("receipt-{height}.bin"))?,
            )?;
            height += 1;
        }
        Ok(index)
    }

    pub fn context(&self) -> &Context {
        &self.context
    }
    pub fn height(&self) -> u64 {
        self.blocks.len() as u64
    }
    pub fn block(&self, height: u64) -> Option<&Block> {
        self.blocks
            .get(usize::try_from(height.checked_sub(1)?).ok()?)
    }

    /// Add the next selected block. Headers come from the operator's own node;
    /// linking and receipt authentication are checked again here.
    pub fn append(&mut self, header: &[u8], receipt: Vec<u8>) -> Result<(), String> {
        let header: [u8; HEADER_BYTES] = header.try_into().map_err(|_| "header width")?;
        let block = ReceiptBlock::decode(&self.context, &header, &receipt)?;
        let parent = self.blocks.last().map_or(self.context.genesis(), |b| b.id);
        if block.header().parent != parent || block.header().height != self.height() + 1 {
            return Err("block does not extend the selected chain".into());
        }
        for transaction in block.transactions() {
            self.transactions.insert(
                transaction.statement_id(&self.context.config().network),
                self.blocks.len(),
            );
        }
        let id = block.header().id().map_err(|_| "header identity")?;
        self.blocks.push(Block {
            id,
            header,
            receipt,
        });
        for (key, record) in std::mem::take(&mut self.waiting) {
            if self.transactions.contains_key(&record.transaction) {
                // A record that fails here was never publishable. Drop it.
                let _ = self.publish(record);
            } else {
                self.waiting.insert(key, record);
            }
        }
        Ok(())
    }

    /// Accept a signed checkpoint that the operator's node has verified.
    pub fn accept_checkpoint(&mut self, height: u64) {
        self.checkpoint_height = self.checkpoint_height.max(height.min(self.height()));
        self.settle();
    }

    /// Give newly covered payments their permanent place, oldest block first.
    fn settle(&mut self) {
        let mut covered: Vec<_> = self
            .published
            .values()
            .filter(|(record, payment)| {
                payment.height.max(payment.unlock_height) <= self.checkpoint_height
                    && !self.finals.contains(&record.transaction)
            })
            .map(|(record, payment)| (payment.height, record.transaction))
            .collect();
        covered.sort_unstable();
        self.finals.extend(covered.into_iter().map(|(_, id)| id));
    }

    /// Undo selected blocks above `height`. Payments in them wait again. Blocks
    /// below an accepted checkpoint are never undone.
    pub fn rollback(&mut self, height: u64) -> Result<(), String> {
        if height < self.checkpoint_height {
            return Err("a signed checkpoint covers this block".into());
        }
        let keep = usize::try_from(height).unwrap_or(usize::MAX);
        self.blocks.truncate(keep);
        self.transactions.retain(|_, at| *at < keep);
        for (id, (record, payment)) in std::mem::take(&mut self.published) {
            if payment.height <= height {
                self.published.insert(id, (record, payment));
            } else {
                self.waiting.insert(record_key(&record), record);
            }
        }
        Ok(())
    }

    pub fn publish(&mut self, record: Record) -> Result<Published, String> {
        record
            .check_chain(&self.context)
            .map_err(|error| error.code())?;
        if let Some((stored, _)) = self.published.get(&record.transaction) {
            return if stored == &record {
                Ok(Published::AlreadyStored)
            } else {
                Err("record_does_not_match_transaction".into())
            };
        }
        let Some(at) = self.transactions.get(&record.transaction) else {
            if self.waiting.len() >= MAX_WAITING {
                return Err("waiting_list_full".into());
            }
            self.waiting.insert(record_key(&record), record);
            return Ok(Published::Waiting);
        };
        let block = &self.blocks[*at];
        let payment = record
            .verify(&self.context, &block.header, &block.receipt)
            .map_err(|error| error.code())?;
        self.published.insert(record.transaction, (record, payment));
        self.settle();
        Ok(Published::Stored)
    }

    pub fn payment(&self, transaction: &Hash) -> Option<Value> {
        self.published
            .contains_key(transaction)
            .then(|| self.describe(transaction))
    }

    /// Final payments to one address after cursor `after`, plus the ones that
    /// still wait for a checkpoint. Only `payments` may be credited.
    pub fn payments(&self, address: &Hash, after: u64, limit: usize) -> Value {
        let ours = |id: &&Hash| {
            let (record, _) = &self.published[*id];
            &address_id(&record.network, &record.address) == address
        };
        let start = usize::try_from(after)
            .unwrap_or(usize::MAX)
            .min(self.finals.len());
        let mut next = self.finals.len();
        let mut rows = Vec::new();
        for (at, id) in self.finals.iter().enumerate().skip(start) {
            if ours(&id) {
                rows.push(self.describe(id));
                if rows.len() == limit.clamp(1, MAX_PAGE) {
                    next = at + 1;
                    break;
                }
            }
        }
        let pending: Vec<_> = self
            .published
            .keys()
            .filter(|id| !self.finals.contains(id))
            .filter(ours)
            .take(MAX_PAGE)
            .map(|id| self.describe(id))
            .collect();
        json!({"payments": rows, "pending": pending, "next": next.to_string()})
    }

    pub fn status(&self) -> Value {
        json!({
            "protocol": "siworld-public-payment",
            "version": 1,
            "network": hex(&self.context.config().network),
            "genesis": hex(&self.context.genesis()),
            "height": self.height().to_string(),
            "checkpoint_height": self.checkpoint_height.to_string(),
        })
    }

    fn describe(&self, transaction: &Hash) -> Value {
        let (record, payment) = &self.published[transaction];
        let mut value = describe(record, payment);
        value["confirmations"] = (self.height() + 1 - payment.height).to_string().into();
        value["final"] = self.finals.contains(transaction).into();
        value
    }

    /// Public evidence that lets a caller repeat the whole check.
    pub fn evidence(&self, height: u64) -> Option<Value> {
        let block = self.block(height)?;
        Some(json!({
            "height": height.to_string(),
            "block_id": hex(&block.id),
            "header": hex(&block.header),
            "receipt": hex(&block.receipt),
        }))
    }
}

fn record_key(record: &Record) -> Hash {
    *blake3::hash(&record.encode()).as_bytes()
}

/// Fixed-width lookup key for a receiving address.
pub fn address_id(network: &Hash, address: &[u8; ADDRESS_BYTES]) -> Hash {
    let mut hash = blake3::Hasher::new_derive_key("siworld public payment address id v1");
    hash.update(network);
    hash.update(address);
    *hash.finalize().as_bytes()
}

/// Exact decimal SIP. Never use binary floating point for amounts.
pub fn decimal(atoms: u64) -> String {
    let text = format!("{}.{:08}", atoms / 100_000_000, atoms % 100_000_000);
    text.trim_end_matches('0').trim_end_matches('.').to_owned()
}

pub fn describe(record: &Record, payment: &Payment) -> Value {
    json!({
        "transaction_id": hex(&payment.transaction),
        "output_index": crate::PAYMENT_OUTPUT,
        "block_id": hex(&payment.block),
        "height": payment.height.to_string(),
        "timestamp": payment.timestamp.to_string(),
        "asset": if payment.asset == SIP { "SIP".to_owned() } else { hex(&payment.asset) },
        "amount_atoms": payment.atoms.to_string(),
        "amount": if payment.asset == SIP { Value::from(decimal(payment.atoms)) } else { Value::Null },
        "unlock_height": payment.unlock_height.to_string(),
        "address_id": hex(&address_id(&record.network, &record.address)),
        "address": wallet_core::address::full(record.network, &record.address).unwrap_or_default(),
        "public_address": address::public_only(record.network, &record.address).unwrap_or_default(),
        "record": record.to_text(),
    })
}
