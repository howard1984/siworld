//! Browser entry points. The page repeats the same check as a server or CLI.
use crate::{Record, address, hex, index};
use engine::eng2_history::{Context, HEADER_BYTES};
use serde_json::json;
use wasm_bindgen::prelude::*;

fn fail(error: impl ToString) -> JsValue {
    JsValue::from_str(&error.to_string())
}

/// Check a record against one block and return the public facts as JSON.
#[wasm_bindgen]
pub fn verify_payment(
    genesis: &[u8],
    genesis_id: &[u8],
    record: &str,
    header: &[u8],
    receipt: &[u8],
) -> Result<String, JsValue> {
    let id = genesis_id.try_into().map_err(fail)?;
    let context = Context::from_genesis(genesis, id).map_err(fail)?;
    let header: &[u8; HEADER_BYTES] = header.try_into().map_err(fail)?;
    let record = Record::from_text(record).map_err(fail)?;
    let payment = record.verify(&context, header, receipt).map_err(fail)?;
    Ok(index::describe(&record, &payment).to_string())
}

/// Sender side: build a record from the opening its wallet stored.
#[wasm_bindgen]
pub fn create_record(
    genesis: &[u8],
    genesis_id: &[u8],
    recipient: &str,
    transaction: &[u8],
    opening: &[u8],
) -> Result<String, JsValue> {
    let genesis_id = genesis_id.try_into().map_err(fail)?;
    let context = Context::from_genesis(genesis, genesis_id).map_err(fail)?;
    let recipient = address::read(recipient).map_err(fail)?;
    if recipient.network != context.config().network {
        return Err(fail("other_network"));
    }
    Ok(Record {
        network: recipient.network,
        genesis: genesis_id,
        transaction: transaction.try_into().map_err(fail)?,
        opening: opening.try_into().map_err(fail)?,
        address: recipient.address,
    }
    .to_text())
}

/// What an address is, and the public-only spelling of the same receiver.
#[wasm_bindgen]
pub fn read_address(text: &str) -> Result<String, JsValue> {
    let value = address::read(text).map_err(fail)?;
    Ok(json!({
        "network": hex(&value.network),
        "public_only": value.public_only,
        "public_address": address::public_only(value.network, &value.address).map_err(fail)?,
        "address_id": hex(&index::address_id(&value.network, &value.address)),
    })
    .to_string())
}
