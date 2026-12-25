use super::Verifier;
use siworld_recipient_directory::Chain;
use wasm_bindgen::prelude::*;

fn context(network: &str, genesis: &str, anchor: &[u8]) -> Result<Verifier, JsError> {
    let chain = Chain::parse(network, genesis).map_err(JsError::new)?;
    let anchor = anchor
        .try_into()
        .map_err(|_| JsError::new("DIRECTORY_UNTRUSTED_ANCHOR"))?;
    Verifier::new(chain, anchor).map_err(|error| JsError::new(error.code()))
}

/// On success the result is the canonical full address committed by the short address.
#[wasm_bindgen]
pub fn directory_verify_record(
    network: &str,
    genesis: &str,
    anchor: &[u8],
    record: &[u8],
    short_address: &str,
) -> Result<String, JsError> {
    let pin = context(network, genesis, anchor)?;
    super::canonical_short_fingerprint(short_address)
        .map_err(|_| JsError::new("INVALID_SHORT_ADDRESS"))?;
    let record = pin
        .verify_lookup(short_address, record)
        .map_err(|error| JsError::new(error.code()))?;
    Ok(record.full_address().to_owned())
}

/// Verify certificates and all records before the caller activates the page.
#[wasm_bindgen]
pub fn directory_verify_page(
    network: &str,
    genesis: &str,
    anchor: &[u8],
    page: &[u8],
) -> Result<(), JsError> {
    context(network, genesis, anchor)?
        .verify_page(page)
        .map(|_| ())
        .map_err(|error| JsError::new(error.code()))
}

/// Build a canonical request with a caller-generated 32-byte random nonce.
#[wasm_bindgen]
pub fn directory_registration(
    network: &str,
    genesis: &str,
    full_address: &str,
    created: u64,
    nonce: &[u8],
) -> Result<Vec<u8>, JsError> {
    let chain = Chain::parse(network, genesis).map_err(JsError::new)?;
    let nonce = nonce
        .try_into()
        .map_err(|_| JsError::new("DIRECTORY_INVALID_ENCODING"))?;
    super::Registration::new_bytes(chain, full_address, created, nonce)
        .map_err(|error| JsError::new(error.code()))
}

/// Scan a bounded nonce interval. The caller writes a hit as little-endian u64.
#[wasm_bindgen]
pub fn directory_find_work(
    request: &[u8],
    first: u64,
    trials: u32,
) -> Result<Option<u64>, JsError> {
    let registration =
        super::Registration::decode(request).map_err(|error| JsError::new(error.code()))?;
    if trials > super::MAX_WORK_TRIALS {
        return Err(JsError::new("DIRECTORY_INVALID_ENCODING"));
    }
    Ok(registration.find_work(first, trials))
}

/// Verify that a proof contains two distinct, authenticated records at one sequence.
#[wasm_bindgen]
pub fn directory_verify_evidence(
    network: &str,
    genesis: &str,
    anchor: &[u8],
    evidence: &[u8],
) -> Result<(), JsError> {
    context(network, genesis, anchor)?
        .verify_evidence(evidence)
        .map(|_| ())
        .map_err(|error| JsError::new(error.code()))
}

/// Return positions and byte ranges from the authenticated page for local staging.
#[wasm_bindgen]
pub fn directory_page_index(
    network: &str,
    genesis: &str,
    anchor: &[u8],
    bytes: &[u8],
) -> Result<String, JsError> {
    use serde_json::json;
    let hex = |id: super::Id| {
        const DIGITS: &[u8] = b"0123456789abcdef";
        let mut text = String::with_capacity(64);
        for byte in id {
            text.push(DIGITS[usize::from(byte >> 4)] as char);
            text.push(DIGITS[usize::from(byte & 15)] as char);
        }
        text
    };
    let pin = context(network, genesis, anchor)?;
    let page = pin
        .verify_page(bytes)
        .map_err(|error| JsError::new(error.code()))?;
    let position = |at: super::Position| json!({"sequence": at.sequence, "record_id": hex(at.id)});
    let mut offset = super::PAGE_HEADER_BYTES;
    let records: Vec<_> = page
        .records
        .iter()
        .map(|record| {
            offset += 4;
            let length = record.bytes().len();
            let row = json!({
                "sequence": record.sequence(), "record_id": hex(record.id()),
                "fingerprint": hex(record.fingerprint()), "offset": offset, "length": length
            });
            offset += length;
            row
        })
        .collect();
    Ok(json!({
        "head": position(page.head), "after": position(page.after),
        "through": position(page.through), "records": records,
    })
    .to_string())
}
