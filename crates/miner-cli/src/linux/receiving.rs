//! Linux front-end adapter for the existing wallet contact format.
use bech32::{Hrp, segwit};
use siworld_native_wallet_core::address;

const V2_LEN: usize = 1266;
const MAINNET_V2: [u8; 2] = [2, 0];

pub(super) const SHORT_CONTACT: &str = "Short addresses need the matching full address. Paste the full address (sivf1…) or provide the contact file exported from your wallet.";
pub(super) const ADDRESS_REQUIRED: &str = "A receiving address is required. Use siworld-miner config address ADDRESS or start --address ADDRESS with your public sivf1 address.";
pub(super) const ADDRESS_HELP: &str = "Use a public sivf1 full receiving address or a si1p short address with its matching wallet contact file.";

pub(super) fn parse_short(text: &str) -> Result<[u8; 32], String> {
    let invalid = "Invalid short receiving address format or checksum. Check the si1p address.";
    let (hrp, version, bytes) = segwit::decode(text).map_err(|_| invalid)?;
    if !hrp.as_str().eq_ignore_ascii_case("si") {
        return Err("Receiving address belongs to a different network.".into());
    }
    if version != segwit::VERSION_1 {
        return Err(invalid.into());
    }
    bytes.try_into().map_err(|_| invalid.into())
}

pub(super) fn is_short(text: &str) -> bool {
    text.get(..4)
        .is_some_and(|prefix| prefix.eq_ignore_ascii_case("si1p"))
}

fn descriptor_id(genesis: [u8; 32], raw: &[u8; 1232]) -> [u8; 32] {
    let mut hasher = blake3::Hasher::new_derive_key("siworld recipient descriptor v2");
    hasher.update(&(V2_LEN as u64).to_le_bytes());
    hasher.update(&MAINNET_V2);
    hasher.update(&genesis);
    hasher.update(raw);
    *hasher.finalize().as_bytes()
}

pub(super) fn short(genesis: [u8; 32], raw: &[u8; 1232]) -> String {
    segwit::encode_v1(
        Hrp::parse("si").expect("fixed HRP"),
        &descriptor_id(genesis, raw),
    )
    .expect("fixed short address width")
}

fn full(text: &str, network: [u8; 32]) -> Result<[u8; 1232], String> {
    if !text.starts_with("sivf1") {
        return Err("Use a full receiving address starting with sivf1.".into());
    }
    address::resolve(text, network, None)
}

pub(super) fn resolve(
    text: &str,
    contact: Option<&str>,
    network: [u8; 32],
    genesis: [u8; 32],
) -> Result<[u8; 1232], String> {
    if text.is_empty() {
        return Err(ADDRESS_REQUIRED.into());
    }
    if text
        .get(..3)
        .is_some_and(|prefix| prefix.eq_ignore_ascii_case("tsi"))
    {
        return Err(
            "The tsi address belongs to a different network. Use a public si1p or sivf1 address."
                .into(),
        );
    }
    if !is_short(text) {
        if contact.is_some() {
            return Err("A contact file may only accompany a short receiving address".into());
        }
        return full(text, network);
    }
    let expected = parse_short(text)?;
    let raw = full(contact.ok_or(SHORT_CONTACT)?, network)?;
    if descriptor_id(genesis, &raw) != expected {
        return Err("The short address does not match this contact and the selected genesis. Verify both in your wallet.".into());
    }
    Ok(raw)
}

pub(super) fn contact_full(
    input: &[u8],
    network: [u8; 32],
    genesis: [u8; 32],
) -> Result<String, String> {
    if input.len() == V2_LEN {
        if input[..2] != MAINNET_V2 || input[2..34] != genesis {
            return Err("The contact file belongs to a different network or genesis, or has an unsupported version.".into());
        }
        let raw = input[34..].try_into().expect("fixed recipient width");
        return address::full(network, raw);
    }
    let text = std::str::from_utf8(input)
        .map_err(
            |_| "Use a v2 wallet contact file or a text file containing the full sivf1 address.",
        )?
        .trim();
    full(text, network)?;
    Ok(text.to_owned())
}
