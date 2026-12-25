use crate::{Chain, DirectoryLookup, parse_short};
use siworld_native_wallet_core::hex;
use wasm_bindgen::prelude::*;

#[wasm_bindgen]
pub fn directory_record(network: &str, genesis: &str, full: &str) -> Result<String, JsError> {
    let chain = Chain::parse(network, genesis).map_err(JsError::new)?;
    let (record, _) = chain.from_full(full).map_err(JsError::new)?;
    serde_json::to_string(&record).map_err(|error| JsError::new(&error.to_string()))
}

#[wasm_bindgen]
pub fn short_fingerprint(short: &str) -> Result<String, JsError> {
    parse_short(short)
        .map(|digest| hex(&digest))
        .map_err(|_| JsError::new("INVALID_SHORT_ADDRESS"))
}

#[wasm_bindgen]
pub struct RecipientLookup(DirectoryLookup);

#[wasm_bindgen]
impl RecipientLookup {
    #[wasm_bindgen(constructor)]
    pub fn new(
        network: &str,
        genesis: &str,
        short: &str,
        origins: usize,
    ) -> Result<RecipientLookup, JsError> {
        let chain = Chain::parse(network, genesis).map_err(JsError::new)?;
        let lookup = DirectoryLookup::new(chain, short, origins)
            .map_err(|error| JsError::new(error.code()))?;
        Ok(Self(lookup))
    }

    pub fn path(&self) -> String {
        self.0.path()
    }

    pub fn observe(&mut self, status: u16, bytes: &[u8]) -> Result<Option<String>, JsError> {
        self.0
            .observe(status, bytes)
            .map_err(|error| JsError::new(error.code()))?
            .map(|record| {
                serde_json::to_string(&record).map_err(|error| JsError::new(&error.to_string()))
            })
            .transpose()
    }

    pub fn unresolved(&self) -> String {
        self.0.unresolved().code().to_owned()
    }
}
