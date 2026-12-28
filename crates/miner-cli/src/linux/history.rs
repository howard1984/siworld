//! Finalized receipts of the public network, read over HTTPS for the first start.
//! The node authenticates every receipt against its own verified headers.
use siworld_native_node::eng2::resident::history_files::{
    CONNECT_TIMEOUT, FILE_TIMEOUT, Failure, Files, read_body,
};

pub(super) fn files(genesis: &str) -> Option<Files> {
    let agent = ureq::Agent::config_builder()
        .https_only(true)
        .max_redirects(0)
        .user_agent("siworld-miner")
        .timeout_connect(Some(CONNECT_TIMEOUT))
        .timeout_global(Some(FILE_TIMEOUT))
        .build()
        .new_agent();
    Files::public(genesis, move |address, received| {
        match agent.get(address).call() {
            Ok(response) if response.status().as_u16() == 200 => {
                read_body(response.into_body().into_reader(), received)
            }
            Err(ureq::Error::StatusCode(404)) => Err(Failure::Missing),
            _ => Err(Failure::Unavailable),
        }
    })
}
