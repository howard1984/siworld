//! Public receiving address verification shared by directory and wallet clients.

pub mod wallet_quorum;

pub mod wallet_lookup;

use bech32::{Hrp, segwit};
use serde::{Deserialize, Serialize};
use siworld_native_wallet_core::{address, hex, network};

pub const FULL_LEN: usize = 2042;
pub const SHORT_LEN: usize = 62;
pub const DESCRIPTOR_LEN: usize = 1266;
pub const MAX_LOOKUP_BODY: usize = 4096;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ResolveError {
    Invalid,
    Unavailable,
    MissingFromAll,
    Mismatch,
}

impl ResolveError {
    pub fn code(self) -> &'static str {
        match self {
            Self::Invalid => "INVALID_SHORT_ADDRESS",
            Self::Unavailable => "DIRECTORY_UNAVAILABLE",
            Self::MissingFromAll => "ADDRESS_NOT_PUBLISHED",
            Self::Mismatch => "RECIPIENT_MISMATCH",
        }
    }
}

#[derive(Clone, Copy)]
pub struct Chain {
    network: [u8; 32],
    genesis: [u8; 32],
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Record {
    pub network_id: String,
    pub genesis_id: String,
    pub short_address: String,
    pub full_address: String,
}

impl Chain {
    pub fn parse(network_id: &str, genesis_id: &str) -> Result<Self, &'static str> {
        Ok(Self {
            network: network(network_id).map_err(|_| "Invalid network ID.")?,
            genesis: network(genesis_id).map_err(|_| "Invalid genesis ID.")?,
        })
    }

    pub fn network(self) -> [u8; 32] {
        self.network
    }

    pub fn genesis(self) -> [u8; 32] {
        self.genesis
    }

    fn canonical_public(self, full: &str) -> Result<[u8; 1232], &'static str> {
        if full.len() != FULL_LEN || !full.starts_with("sivf1") {
            return Err("Use a complete sivf1 receiving address.");
        }
        let public = address::resolve(full, self.network, None)
            .map_err(|_| "Invalid full address or different network.")?;
        if address::full(self.network, &public).ok().as_deref() != Some(full) {
            return Err("Noncanonical full receiving address.");
        }
        Ok(public)
    }

    pub fn fingerprint_full(self, full: &str) -> Result<[u8; 32], &'static str> {
        Ok(self.digest(&self.canonical_public(full)?))
    }

    pub fn from_full(self, full: &str) -> Result<(Record, [u8; 32]), &'static str> {
        let digest = self.fingerprint_full(full)?;
        let record = Record {
            network_id: hex(&self.network),
            genesis_id: hex(&self.genesis),
            short_address: encode_short(&digest),
            full_address: full.to_owned(),
        };
        Ok((record, digest))
    }

    pub fn verify(self, short: &str, record: &Record) -> Result<[u8; 1232], &'static str> {
        let requested = parse_short(short)?;
        if record.network_id != hex(&self.network) || record.genesis_id != hex(&self.genesis) {
            return Err("Directory response belongs to a different chain.");
        }
        if parse_short(&record.short_address)? != requested {
            return Err("Directory response names a different short address.");
        }
        let public = self.canonical_public(&record.full_address)?;
        if self.digest(&public) != requested {
            return Err("The full address does not match the short address.");
        }
        Ok(public)
    }

    fn digest(self, public: &[u8; 1232]) -> [u8; 32] {
        let mut hasher = blake3::Hasher::new_derive_key("siworld recipient descriptor v2");
        hasher.update(&(DESCRIPTOR_LEN as u64).to_le_bytes());
        hasher.update(&[2, 0]);
        hasher.update(&self.genesis);
        hasher.update(public);
        *hasher.finalize().as_bytes()
    }
}

pub fn encode_short(fingerprint: &[u8; 32]) -> String {
    segwit::encode_v1(Hrp::parse("si").expect("fixed HRP"), fingerprint)
        .expect("fixed short address width")
}

pub fn parse_short(short: &str) -> Result<[u8; 32], &'static str> {
    let invalid = "Invalid si1p address or checksum.";
    if short.len() != SHORT_LEN {
        return Err(invalid);
    }
    let (hrp, version, digest) = segwit::decode(short).map_err(|_| invalid)?;
    if !hrp.as_str().eq_ignore_ascii_case("si") || version != segwit::VERSION_1 {
        return Err(invalid);
    }
    digest.try_into().map_err(|_| invalid)
}

#[derive(Deserialize)]
struct Missing {
    error: MissingCode,
}

#[derive(Deserialize)]
struct MissingCode {
    code: String,
}

/// Transport-neutral lookup. Submit one observation per distinct configured origin.
/// A response carrying a mismatched record terminates lookup immediately.
pub struct DirectoryLookup {
    chain: Chain,
    short: String,
    origins: usize,
    missing: usize,
}

impl DirectoryLookup {
    pub fn new(chain: Chain, short: &str, origins: usize) -> Result<Self, ResolveError> {
        parse_short(short).map_err(|_| ResolveError::Invalid)?;
        Ok(Self {
            chain,
            short: short.to_ascii_lowercase(),
            origins,
            missing: 0,
        })
    }

    pub fn path(&self) -> String {
        format!("/directory/v1/addresses/{}", self.short)
    }

    pub fn observe(&mut self, status: u16, body: &[u8]) -> Result<Option<Record>, ResolveError> {
        if status == 404 && body.len() <= MAX_LOOKUP_BODY {
            if serde_json::from_slice::<Missing>(body)
                .is_ok_and(|payload| payload.error.code == "ADDRESS_NOT_FOUND")
            {
                self.missing += 1;
            }
            return Ok(None);
        }
        if status != 200 {
            return Ok(None);
        }
        if body.len() > MAX_LOOKUP_BODY {
            return Err(ResolveError::Mismatch);
        }
        let mut record: Record =
            serde_json::from_slice(body).map_err(|_| ResolveError::Mismatch)?;
        self.chain
            .verify(&self.short, &record)
            .map_err(|_| ResolveError::Mismatch)?;
        record.short_address.clone_from(&self.short);
        Ok(Some(record))
    }

    pub fn unresolved(&self) -> ResolveError {
        if self.origins > 0 && self.missing == self.origins {
            ResolveError::MissingFromAll
        } else {
            ResolveError::Unavailable
        }
    }
}

#[cfg(target_arch = "wasm32")]
mod web;

#[cfg(test)]
mod tests {
    use super::*;

    fn fixture() -> (Chain, Record) {
        let chain = Chain::parse(&"11".repeat(32), &"01".repeat(32)).unwrap();
        let mut raw = [0; 1232];
        raw[0] = 2;
        let full = address::full(chain.network(), &raw).unwrap();
        (chain, chain.from_full(&full).unwrap().0)
    }

    #[test]
    fn shared_short_address_matches_miner_and_rejects_a_typo() {
        let (chain, record) = fixture();
        assert_eq!(
            record.short_address,
            "si1pm7fsphy3c868xclak3xd8xj9fnvrgumpt4mafwhd392hdwgcqz0qvtap8m"
        );
        let mut typo = record.short_address.clone();
        typo.pop();
        typo.push('q');
        assert!(matches!(
            DirectoryLookup::new(chain, &typo, 3),
            Err(ResolveError::Invalid)
        ));
        assert!(parse_short(&record.short_address.replace("si1p", "sivs1")).is_err());
    }

    #[test]
    fn rejects_noncanonical_or_wrong_chain_full_addresses() {
        let (chain, record) = fixture();
        let alternative = format!("sivf1{}", record.full_address[5..].to_ascii_uppercase());
        assert!(chain.from_full(&alternative).is_err());
        let noncanonical = Record {
            full_address: alternative,
            ..record.clone()
        };
        assert!(chain.verify(&record.short_address, &noncanonical).is_err());
        for other in [
            Chain::parse(&"22".repeat(32), &record.genesis_id).unwrap(),
            Chain::parse(&record.network_id, &"02".repeat(32)).unwrap(),
        ] {
            assert!(other.verify(&record.short_address, &record).is_err());
        }
    }

    #[test]
    fn lookup_distinguishes_missing_unavailable_and_mismatch() {
        let (chain, record) = fixture();
        let mut lookup = DirectoryLookup::new(chain, &record.short_address, 2).unwrap();
        let missing = br#"{"error":{"code":"ADDRESS_NOT_FOUND"}}"#;
        assert_eq!(lookup.observe(404, missing), Ok(None));
        assert_eq!(lookup.observe(503, b"unavailable"), Ok(None));
        assert_eq!(lookup.unresolved(), ResolveError::Unavailable);
        assert_eq!(lookup.observe(404, missing), Ok(None));
        assert_eq!(lookup.unresolved(), ResolveError::MissingFromAll);

        let mut lookup = DirectoryLookup::new(chain, &record.short_address, 2).unwrap();
        assert_eq!(lookup.observe(404, b"generic proxy error"), Ok(None));
        assert_eq!(lookup.unresolved(), ResolveError::Unavailable);
        let mut different_raw = [0; 1232];
        different_raw[0] = 3;
        let altered = Record {
            full_address: address::full(chain.network(), &different_raw).unwrap(),
            ..record.clone()
        };
        assert_eq!(
            lookup.observe(200, &serde_json::to_vec(&altered).unwrap()),
            Err(ResolveError::Mismatch)
        );
        let mut lookup =
            DirectoryLookup::new(chain, &record.short_address.to_ascii_uppercase(), 2).unwrap();
        assert!(lookup.path().ends_with(&record.short_address));
        assert_eq!(
            lookup.observe(200, &serde_json::to_vec(&record).unwrap()),
            Ok(Some(record))
        );
    }
}
