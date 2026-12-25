# Explorer data API

## Overview

The public Explorer provides read-only chain data through the official
website. Use anonymous HTTPS GET requests. Consumers should pin the network and
genesis in the [protocol parameters](../reference/parameters.md). The
[source](../../explorer-api/README.md) of the API is in this repository.

The base path is `https://siworld.io/chain/testnet/v1`.

## Resources for exchanges and services

These resources can be called from any website.

| Resource | Path | Response |
| --- | --- | --- |
| Status | `/status` | Latest block, latest signed checkpoint, and the time of the data |
| Transactions in a block | `/transactions?height={height}` | Every transaction ID in one block, its confirmations, and whether it is final |
| Supply | `/supply` | SIP issued, burned, in the Holder pool, and locked, as decimal strings |

`/transactions` returns:

| Field | Meaning |
| --- | --- |
| `height`, `hash`, `parent_hash`, `timestamp` | The requested block |
| `confirmations` | `tip_height - height + 1` |
| `final` | True only when a signed checkpoint on the reported chain covers the block |
| `checkpoint_height`, `checkpoint_hash` | The checkpoint used for `final`, or null |
| `tip_height`, `tip_hash` | The chain head used for the whole answer |
| `as_of` | Time of the data, in Unix seconds |
| `slots_including_padding`, `transaction_ids` | Every slot in block order, padding included |

`total` in `/supply` is `issued` minus `burned`.

### Check a deposit

1. Read the amount, the block height, and the transaction ID in your own wallet.
2. Request the block by height. Compare `hash` with your wallet or node, and look
   for the transaction ID in `transaction_ids`.
3. Credit the deposit when `final` is true. Confirmations alone are not enough:
   nodes can replace up to 24 recent blocks.
4. Until then, check again whenever the block hash at that height changes.

Query by height only. The API rejects a transaction ID, so it does not learn
which transaction a caller is checking. A listed ID shows inclusion. It does not
prove who was paid or how much, and padding is listed like a transfer. See the
[exchange integration guide](../guides/exchange-integration.md) for addresses,
deposits, and withdrawals.

## Other resources

| Resource | Path | Response |
| --- | --- | --- |
| Recent canonical blocks | `/explorer` | Snapshot with the canonical tip, recent contiguous block records, and checkpoint and monetary summaries |
| Historical block | `/block?tip={tip}&height={height}` or `/block?tip={tip}&hash={hash}` | One canonical block and the snapshot binding for the requested tip |
| Mining statistics | `/mining-stats` | Rolling 86,400-second canonical counts and block timing, with the next target and the same chain identifiers |
| Block range | `/blocks?tip={tip}&from={height}&limit={1-25}` | Consecutive block records |
| Block receipt | `/receipt?height={height}&hash={hash}` | The public receipt of one block, in binary |
| Headers | `/headers?from={height}&limit={1-128}` | Consecutive 190-byte block headers, in binary |

A block record contains `height`, `hash`, `parent_hash`, `timestamp`,
`target`, `slots_including_padding`, `reward_mode`, and `work`. Slot counts
include padding. They do not describe the count or contents of shielded
transactions.

## Errors and limits

| Status | Meaning |
| --- | --- |
| 400 | The request is not in a documented form |
| 404 | The block does not exist yet, or the hash does not match |
| 429 | Too many requests. The limit is 30 in 10 seconds per address, and 120 for receipts and headers |
| 503 | Fresh, matching data is unavailable. Treat a deposit as neither confirmed nor missing, and retry after 15 seconds |

## Consistency

Check the network and genesis on every resource that reports them. Use the
snapshot tip as the pin for historical queries and supply one selector. Compare
the statistics tip and height to the snapshot before combining observations.
Treat a missing or stale response as unavailable. Evaluate freshness from the
actual tip block timestamp rather than the export time.

The website reports data from a SIWORLD node. It does not verify proof of work,
transaction proofs, or checkpoint signatures for the caller. A settlement
decision requires the receipt and checkpoint evidence described in
[storage and synchronization](../specs/07-storage-and-sync.md).
