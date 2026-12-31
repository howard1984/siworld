//! Payments that their sender makes public, and addresses that ask for them.
//!
//! An ordinary receiving address starts with `sivf1`. The same address can also
//! be written with the prefix `sivp1`. Both name one receiver. A wallet that
//! knows `sivp1` publishes a payment to it; an older wallet refuses the address,
//! so nobody pays such a receiver privately by mistake.
//!
//! A published short address `si1p` has a public-only spelling as well: `sipub1p`
//! with the same fingerprint. The address directory only knows the ordinary one.
//!
//! The formats are described in `crates/public-payment/PROTOCOL.md`.
use crate::{
    address,
    recipient::{Network, ShortAddress},
};
use bech32::{Hrp, segwit};

const PREFIX: &str = "sivp1";
const SHORT_HRP: Hrp = Hrp::parse_unchecked("sipub");
const ALPHABET: &[u8; 32] = b"abcdefghijklmnopqrstuvwxyz234567";
const ADDRESS_DOMAIN: &str = "siworld public-only recipient text checksum v1";
const RECORD_DOMAIN: &str = "siworld public payment record checksum v1";
const PAYLOAD: usize = 1 + 32 + 1232;

/// The public-only spelling of an ordinary receiving address.
pub fn public_address(network: [u8; 32], address: &[u8; 1232]) -> Result<String, String> {
    address::validate(address)?;
    let mut bytes = vec![1];
    bytes.extend(network);
    bytes.extend(address);
    bytes.extend(checksum(ADDRESS_DOMAIN, &bytes));
    Ok(format!("{PREFIX}{}", base32(&bytes)))
}

/// Whether the text claims to be a public-only address. It may still be invalid.
pub fn is_public(text: &str) -> bool {
    text.starts_with(PREFIX)
}

/// Read a public-only address and its embedded network. Callers must compare the
/// network with their own before use.
pub fn read_public(text: &str) -> Result<([u8; 32], [u8; 1232]), String> {
    let bytes = text
        .strip_prefix(PREFIX)
        .and_then(|body| unbase32(body, PAYLOAD + 8))
        .ok_or("Invalid receiving address.")?;
    if bytes[0] != 1 || bytes[PAYLOAD..] != checksum(ADDRESS_DOMAIN, &bytes[..PAYLOAD]) {
        return Err("Receiving address checksum failed.".into());
    }
    let address = bytes[33..PAYLOAD].try_into().expect("address width");
    address::validate(&address)?;
    Ok((bytes[1..33].try_into().expect("network width"), address))
}

/// The public-only spelling of a short address.
pub fn public_short(fingerprint: &[u8; 32]) -> String {
    segwit::encode_v1(SHORT_HRP, fingerprint).expect("fixed short address width")
}

/// Whether the text claims to be a public-only short address. It may still be invalid.
pub fn is_public_short(text: &str) -> bool {
    text.starts_with("sipub1")
}

/// Read a public-only short address: its fingerprint names the receiver in the
/// address directory, under the ordinary short address.
pub fn read_public_short(text: &str) -> Result<ShortAddress, String> {
    let invalid = "Invalid public short address.";
    let (hrp, version, bytes) = segwit::decode(text).map_err(|_| invalid)?;
    let id = bytes.try_into().map_err(|_| invalid)?;
    if hrp != SHORT_HRP || version != segwit::VERSION_1 || public_short(&id) != text {
        return Err(invalid.into());
    }
    Ok(ShortAddress {
        network: Network::Mainnet,
        id,
    })
}

/// The record that makes one payment public. `opening` is the encapsulation
/// randomness of its recipient output, which only the two sides can know.
pub fn record(
    network: &[u8; 32],
    genesis: &[u8; 32],
    transaction: &[u8; 32],
    opening: &[u8; 32],
    address: &[u8; 1232],
) -> String {
    let mut bytes = b"SWPUBPAY\x01".to_vec();
    for field in [network, genesis, transaction] {
        bytes.extend(field);
    }
    bytes.push(0);
    bytes.extend(opening);
    bytes.extend(address);
    bytes.extend(checksum(RECORD_DOMAIN, &bytes));
    format!("swpay1{}", base32(&bytes))
}

fn checksum(domain: &str, bytes: &[u8]) -> [u8; 8] {
    blake3::derive_key(domain, bytes)[..8]
        .try_into()
        .expect("checksum width")
}

fn base32(bytes: &[u8]) -> String {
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

/// Exact length and zero spare bits, so every value has one spelling.
fn unbase32(text: &str, length: usize) -> Option<Vec<u8>> {
    if text.len() != (length * 8).div_ceil(5) {
        return None;
    }
    let mut out = Vec::with_capacity(length);
    let (mut acc, mut bits) = (0u32, 0);
    for byte in text.bytes() {
        let value = ALPHABET.iter().position(|letter| *letter == byte)?;
        acc = (acc << 5) | value as u32;
        bits += 5;
        if bits >= 8 {
            bits -= 8;
            out.push((acc >> bits) as u8);
            acc &= (1 << bits) - 1;
        }
    }
    (acc == 0 && out.len() == length).then_some(out)
}
