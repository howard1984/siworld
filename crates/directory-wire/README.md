# SIWORLD directory v3 wire verification

This crate verifies canonical binary registration requests, records, signed pages,
and equivocation evidence for SIWORLD recipient lookup. Verification pins the
network, genesis, and Ed25519 ordering key, then derives the full V2 recipient
fingerprint from the canonical wallet address. Registration carries SHA-256 work
over the complete fixed-size request. It does not authenticate a wallet owner.

The public testnet network and genesis identifiers require the retained Ed25519
ordering key. The same formal trust policy runs in native and WASM builds.
Isolated networks use their separately configured verification keys. The public
pin and expected raw-key SHA-256 are in `tests/fixtures/formal-anchor-v3.json`.

Use `Verifier::verify_record` before resolving a payment and compare the resulting
fingerprint against the canonical short address. When importing a page,
`verify_page` checks the signature, each record, and the internal sequence.
The caller must compare the returned head and starting position with its
independently pinned head and persisted cursor before committing the whole page.
Only distinct signed records for the same sequence form equivocation evidence.

The WASM API accepts these same binary envelopes. Generate a fresh 32-byte random
request nonce, construct the request with `directory_registration`, and call
`directory_find_work` in a worker in chunks of at most 65,536 trials. Write the
returned nonce as the final little-endian u64. Restart with a new timestamp if
work becomes older than the server's acceptance window.

The public synthetic vector in `tests/fixtures/version-3.json` has SHA-256
`e59790ba2fa3cc73c2ff4a4ea8b554ce070641c80682e6e37d2f765e4c86da0b`.
The Rust test and the WASM script use this exact fixture. Build a release WASM
artifact for `wasm32-unknown-unknown` and use the matching wasm-bindgen CLI with
`--target nodejs`. Run `node tests/verify-vector.mjs <generated-module.js>`.
