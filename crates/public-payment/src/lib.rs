//! Voluntary public disclosure of one SIWORLD payment.
//!
//! A payment is private by default. Its sender holds a 32-byte opening. A
//! [`Record`] publishes that opening with the full receiving address, and anyone
//! can then check the asset, amount and address against the unchanged on-chain
//! transaction. No wallet key, other payment, change output or balance is
//! revealed, and no consensus rule is involved.
//!
//! A valid record says "this transaction pays this amount to this address". It
//! does not say who paid: the sender and the receiver can both create it.

pub mod address;
#[cfg(target_arch = "wasm32")]
pub mod browser;
pub mod index;

use engine::{
    eng2_history::{Context, HEADER_BYTES, ReceiptBlock},
    wire::PublicRecord,
};
use native::{
    codec::{PublicTransaction, decode_digest, encode_digest},
    encryption::{EncryptionContext, PaymentAddress, PaymentEncryptionOpening},
};

pub type Hash = [u8; 32];
/// Length of owner (48) and ML-KEM-768 encapsulation key (1,184).
pub const ADDRESS_BYTES: usize = 1232;
const MAGIC: &[u8; 8] = b"SWPUBPAY";
const VERSION: u8 = 1;
const CHECK: usize = 8;
const BODY_BYTES: usize = 8 + 1 + 32 + 32 + 32 + 1 + 32 + ADDRESS_BYTES;
/// Every version 1 record has exactly this length.
pub const RECORD_BYTES: usize = BODY_BYTES + CHECK;
/// The recipient always uses output 0. Outputs 1 and 2 are sender change.
pub const PAYMENT_OUTPUT: u8 = 0;
const TEXT: &str = "swpay1";
const CHECK_DOMAIN: &str = "siworld public payment record checksum v1";
/// All-zero asset identifier of SIP. One SIP is 100,000,000 atoms.
pub const SIP: Hash = [0; 32];

/// The published disclosure. It deliberately has no block fields: the sender can
/// publish it before confirmation and it stays valid if the chain reorganizes.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Record {
    pub network: Hash,
    pub genesis: Hash,
    pub transaction: Hash,
    pub opening: [u8; 32],
    pub address: [u8; ADDRESS_BYTES],
}

impl Record {
    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(RECORD_BYTES);
        out.extend(MAGIC);
        out.push(VERSION);
        out.extend(self.network);
        out.extend(self.genesis);
        out.extend(self.transaction);
        out.push(PAYMENT_OUTPUT);
        out.extend(self.opening);
        out.extend(self.address);
        out.extend(checksum(&out));
        out
    }

    pub fn decode(bytes: &[u8]) -> Result<Self, Error> {
        if bytes.len() != RECORD_BYTES || &bytes[..8] != MAGIC {
            return Err(Error::Format);
        }
        if bytes[8] != VERSION {
            return Err(Error::Version);
        }
        if bytes[BODY_BYTES..] != checksum(&bytes[..BODY_BYTES]) || bytes[105] != PAYMENT_OUTPUT {
            return Err(Error::Format);
        }
        let hash = |at: usize| -> Hash { bytes[at..at + 32].try_into().expect("fixed width") };
        let record = Self {
            network: hash(9),
            genesis: hash(41),
            transaction: hash(73),
            opening: hash(106),
            address: bytes[138..BODY_BYTES].try_into().expect("fixed width"),
        };
        wallet_core::address::validate(&record.address).map_err(|_| Error::Address)?;
        Ok(record)
    }

    /// `swpay1` and lower-case unpadded base32, suitable for a URL fragment.
    pub fn to_text(&self) -> String {
        format!("{TEXT}{}", address::base32(&self.encode()))
    }

    pub fn from_text(text: &str) -> Result<Self, Error> {
        let body = text.trim().strip_prefix(TEXT).ok_or(Error::Format)?;
        Self::decode(&address::unbase32(body, RECORD_BYTES).ok_or(Error::Format)?)
    }

    fn recipient(&self) -> Result<PaymentAddress, Error> {
        let owner: [u8; 48] = self.address[..48].try_into().expect("fixed width");
        let key: [u8; 1184] = self.address[48..].try_into().expect("fixed width");
        PaymentAddress::new(decode_digest(&owner).map_err(|_| Error::Address)?, key)
            .map_err(|_| Error::Address)
    }

    /// Check the record against one block's public data.
    ///
    /// The caller must already know that `header` is on its selected chain. This
    /// function authenticates `receipt` against the header, but proof of work,
    /// native proofs and fork choice remain the job of a full node.
    pub fn verify(
        &self,
        context: &Context,
        header: &[u8; HEADER_BYTES],
        receipt: &[u8],
    ) -> Result<Payment, Error> {
        self.check_chain(context)?;
        let block = ReceiptBlock::decode(context, header, receipt).map_err(|_| Error::BlockData)?;
        self.verify_block(context, &block)
    }

    fn check_chain(&self, context: &Context) -> Result<(), Error> {
        if self.network != context.config().network || self.genesis != context.genesis() {
            return Err(Error::OtherNetwork);
        }
        Ok(())
    }

    pub fn verify_block(&self, context: &Context, block: &ReceiptBlock) -> Result<Payment, Error> {
        self.check_chain(context)?;
        let transaction = block
            .transactions()
            .iter()
            .find(|record| record.statement_id(&self.network) == self.transaction)
            .ok_or(Error::NotInBlock)?;
        let header = block.header();
        let opened = self.open(transaction)?;
        Ok(Payment {
            transaction: self.transaction,
            block: header.id().map_err(|_| Error::BlockData)?,
            height: header.height,
            timestamp: header.timestamp,
            asset: opened.asset,
            atoms: opened.atoms,
            unlock_height: opened.unlock_height,
            commitment: opened.commitment,
            address: self.address,
        })
    }

    /// Reproduce the recipient ciphertext from the opening, decrypt it and
    /// rebuild the note commitment that the native proof already enforces.
    fn open(&self, transaction: &PublicRecord) -> Result<Opened, Error> {
        let public = PublicTransaction::decode(&transaction.body).map_err(|_| Error::BlockData)?;
        let note = PaymentEncryptionOpening::from_encapsulation_coins(self.opening)
            .verify_payment(
                &self.recipient()?,
                &public.cm[PAYMENT_OUTPUT as usize],
                &public.payment,
                &EncryptionContext::new(self.network),
            )
            .map_err(|_| Error::Mismatch)?;
        Ok(Opened {
            asset: note.asset_id.0,
            atoms: note.value,
            unlock_height: note.unlock_height,
            commitment: encode_digest(&public.cm[PAYMENT_OUTPUT as usize]),
        })
    }
}

struct Opened {
    asset: Hash,
    atoms: u64,
    unlock_height: u64,
    commitment: [u8; 48],
}

/// Facts proved by a record and its block.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Payment {
    pub transaction: Hash,
    pub block: Hash,
    pub height: u64,
    pub timestamp: u64,
    pub asset: Hash,
    pub atoms: u64,
    pub unlock_height: u64,
    pub commitment: [u8; 48],
    pub address: [u8; ADDRESS_BYTES],
}

/// What a receiving service knows about its own chain view.
#[derive(Clone, Copy, Debug)]
pub struct ChainView {
    /// Highest signed checkpoint that the service's own node has accepted.
    pub checkpoint_height: u64,
    /// Block that the same node selected at the payment height.
    pub selected_block: Hash,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Credit {
    /// Credit once, using (network, transaction, output 0) as the unique key.
    Ready,
    /// Valid, but not yet below an accepted checkpoint.
    AwaitingCheckpoint,
    /// The block is no longer selected. Look the transaction up again.
    NotSelected,
    /// The output cannot be spent before this height.
    LockedUntil(u64),
    OtherAsset,
    OtherAddress,
}

impl Payment {
    /// The one rule every integration shares. It never looks at who paid.
    pub fn credit(&self, expected: &[u8; ADDRESS_BYTES], asset: &Hash, view: ChainView) -> Credit {
        if &self.address != expected {
            Credit::OtherAddress
        } else if &self.asset != asset {
            Credit::OtherAsset
        } else if self.block != view.selected_block {
            Credit::NotSelected
        } else if self.height > view.checkpoint_height {
            Credit::AwaitingCheckpoint
        } else if self.unlock_height > view.checkpoint_height {
            Credit::LockedUntil(self.unlock_height)
        } else {
            Credit::Ready
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Error {
    Format,
    Version,
    Address,
    OtherNetwork,
    BlockData,
    NotInBlock,
    Mismatch,
}
impl Error {
    pub fn code(self) -> &'static str {
        match self {
            Self::Format => "record_format",
            Self::Version => "record_version",
            Self::Address => "record_address",
            Self::OtherNetwork => "other_network",
            Self::BlockData => "block_data",
            Self::NotInBlock => "transaction_not_in_block",
            Self::Mismatch => "record_does_not_match_transaction",
        }
    }
}
impl std::fmt::Display for Error {
    fn fmt(&self, out: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        out.write_str(self.code())
    }
}
impl std::error::Error for Error {}

fn checksum(body: &[u8]) -> [u8; CHECK] {
    blake3::derive_key(CHECK_DOMAIN, body)[..CHECK]
        .try_into()
        .expect("fixed width")
}

/// Bind a verifier to one network. `id` must come from a trusted source.
pub fn context(genesis: &[u8], id: &[u8]) -> Result<Context, String> {
    Context::from_genesis(genesis, id.try_into().map_err(|_| "genesis ID width")?)
}

/// Transaction IDs in one selected block.
pub fn transaction_ids(context: &Context, block: &index::Block) -> Result<Vec<Hash>, String> {
    let network = context.config().network;
    Ok(
        ReceiptBlock::decode(context, &block.header, &block.receipt)?
            .transactions()
            .iter()
            .map(|transaction| transaction.statement_id(&network))
            .collect(),
    )
}

pub fn hex(bytes: &[u8]) -> String {
    wallet_core::hex(bytes)
}
