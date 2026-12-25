# SIWORLD recipient directory client

This Rust crate generates a `si1p` short address from a complete `sivf1` address and the pinned network and genesis. It decodes Bech32m version 1, recomputes the full 32-byte V2 recipient commitment and compares it with the entered address. Keep legacy short addresses out of the new flow. Recover the original full address and derive the new short address when migrating an existing recipient.

## Native client

Use `siworld-recipient-directory` as a dependency. For receive, call `Chain::parse(network_id, genesis_id)` and `Chain::from_full(full)`. Submit `{"entries":[{"full_address":"…","short_address":"…"}]}` to `POST /directory/v1/registrations`, then check the mapping through the directory before displaying it as usable. Anonymous registration needs one entry and no credentials.

For send, create `DirectoryLookup::new(chain, short, origin_count)`. Issue a GET of `lookup.path()` at each distinct configured HTTPS origin, with no credentials, no redirects, and a bounded timeout. Pass each response status and up to `MAX_LOOKUP_BODY` bytes to `observe`. A valid `Some(record)` returns `record.full_address` for the existing payment construction path. On `Err`, stop. If no origin returned a result, use `unresolved()`. A qualifying miss requires a 404 with a directory `ADDRESS_NOT_FOUND` response. Display the recipient fingerprint from `parse_short` as hexadecimal. Use all 32 bytes in the verification step.

## Lookup errors

| Error | Meaning |
| --- | --- |
| `INVALID_SHORT_ADDRESS` | Invalid address format or checksum. No request was sent. |
| `ADDRESS_NOT_PUBLISHED` | Every configured origin returned a recognized directory miss. |
| `RECIPIENT_MISMATCH` | A lookup returned a record that failed integrity checks. Cancel the payment. |
| `DIRECTORY_UNAVAILABLE` | The configured origins did not provide a verifiable record or unanimous misses. Retry later. |

The directory authenticates a mapping to an address, while the wallet operator must verify the original source of the short address. Display the complete address fingerprint on demand before the operator authorizes a payment.
