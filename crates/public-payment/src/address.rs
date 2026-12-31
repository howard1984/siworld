//! Receiving addresses that ask for public payments.
//!
//! An ordinary address starts with `sivf1`. A service that only accepts public
//! payments shares the same address with the prefix `sivp1`. Wallets that do not
//! know the prefix refuse it, so nobody can pay such a service privately by
//! accident; wallets that know it turn disclosure on for that payment.
use crate::{ADDRESS_BYTES, Hash};

pub const PUBLIC_ONLY: &str = "sivp1";
const PRIVATE: &str = "sivf1";
const ALPHABET: &[u8; 32] = b"abcdefghijklmnopqrstuvwxyz234567";
const CHECK_DOMAIN: &str = "siworld public-only recipient text checksum v1";
const PAYLOAD: usize = 1 + 32 + ADDRESS_BYTES;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Recipient {
    pub network: Hash,
    pub address: [u8; ADDRESS_BYTES],
    /// The payment must be published for the receiver to credit it.
    pub public_only: bool,
}

pub fn public_only(network: Hash, address: &[u8; ADDRESS_BYTES]) -> Result<String, String> {
    wallet_core::address::validate(address)?;
    let mut bytes = vec![1];
    bytes.extend(network);
    bytes.extend(address);
    bytes.extend(checksum(&bytes));
    Ok(format!("{PUBLIC_ONLY}{}", base32(&bytes)))
}

/// Read either spelling. The caller must compare `network` with its own.
pub fn read(text: &str) -> Result<Recipient, String> {
    let text = text.trim();
    if text.starts_with(PRIVATE) {
        let (network, address) = wallet_core::address::read_full(text)?;
        return Ok(Recipient {
            network,
            address,
            public_only: false,
        });
    }
    let bytes = text
        .strip_prefix(PUBLIC_ONLY)
        .and_then(|body| unbase32(body, PAYLOAD + 8))
        .ok_or("Invalid receiving address.")?;
    if bytes[0] != 1 || bytes[PAYLOAD..] != checksum(&bytes[..PAYLOAD]) {
        return Err("Receiving address checksum failed.".into());
    }
    let address = bytes[33..PAYLOAD].try_into().expect("fixed width");
    wallet_core::address::validate(&address)?;
    Ok(Recipient {
        network: bytes[1..33].try_into().expect("fixed width"),
        address,
        public_only: true,
    })
}

fn checksum(payload: &[u8]) -> [u8; 8] {
    blake3::derive_key(CHECK_DOMAIN, payload)[..8]
        .try_into()
        .expect("fixed width")
}

pub(crate) fn base32(bytes: &[u8]) -> String {
    let mut out = String::with_capacity((bytes.len() * 8).div_ceil(5));
    let (mut acc, mut bits) = (0u32, 0);
    for byte in bytes {
        acc = (acc << 8) | u32::from(*byte);
        bits += 8;
        while bits >= 5 {
            bits -= 5;
            out.push(ALPHABET[((acc >> bits) & 31) as usize] as char);
        }
        acc &= (1 << bits) - 1;
    }
    if bits > 0 {
        out.push(ALPHABET[((acc << (5 - bits)) & 31) as usize] as char);
    }
    out
}

/// One spelling per value: exact length, lower case and zero spare bits.
pub(crate) fn unbase32(text: &str, length: usize) -> Option<Vec<u8>> {
    if text.len() != (length * 8).div_ceil(5) {
        return None;
    }
    let mut out = Vec::with_capacity(length);
    let (mut acc, mut bits) = (0u32, 0);
    for byte in text.bytes() {
        acc = (acc << 5) | ALPHABET.iter().position(|c| *c == byte)? as u32;
        bits += 5;
        if bits >= 8 {
            bits -= 8;
            out.push((acc >> bits) as u8);
            acc &= (1 << bits) - 1;
        }
    }
    (acc == 0 && out.len() == length).then_some(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Wallets write addresses and records with the code in the wallet core. The
    /// verifier here is separate, so both must agree on every byte.
    #[test]
    fn wallets_and_the_verifier_write_the_same_text() {
        let address = include_bytes!("../tests/data/exchange-address.bin");
        let text = wallet_core::public_payment::public_address([1; 32], address).unwrap();
        assert_eq!(text, public_only([1; 32], address).unwrap());
        assert_eq!(
            wallet_core::public_payment::read_public(&text).unwrap(),
            ([1; 32], *address)
        );
        assert!(read(&text).unwrap().public_only);
        let record = crate::Record {
            network: [1; 32],
            genesis: [2; 32],
            transaction: [3; 32],
            opening: [4; 32],
            address: *address,
        };
        let text =
            wallet_core::public_payment::record(&[1; 32], &[2; 32], &[3; 32], &[4; 32], address);
        assert_eq!(text, record.to_text());
        assert_eq!(crate::Record::from_text(&text).unwrap(), record);
    }
}
