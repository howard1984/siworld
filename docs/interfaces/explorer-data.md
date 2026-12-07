# Explorer data API

## Overview

The public Explorer provides read-only chain data through the official
website. Use anonymous HTTPS GET requests with JSON responses. Consumers
should pin the network and genesis in the
[protocol parameters](../reference/parameters.md).

| Resource | Path | Response |
| --- | --- | --- |
| Recent canonical blocks | `/chain/testnet/v1/explorer` | Snapshot containing the canonical tip, recent contiguous block records, and checkpoint and monetary summaries |
| Historical block | `/chain/testnet/v1/block?tip={tip}&height={height}` or `/chain/testnet/v1/block?tip={tip}&hash={hash}` | One canonical block and the snapshot binding for the requested tip |
| Mining statistics | `/chain/testnet/v1/mining-stats` | Rolling 86,400-second canonical counts and block timing, with the next target and the same chain identifiers |

A block record contains `height`, `hash`, `parent_hash`, `timestamp`,
`target`, `slots_including_padding`, `reward_mode`, and `work`. Slot counts
include padding. They do not describe the count or contents of shielded
transactions.

## Consistency

Check the network and genesis on every resource. Use the snapshot tip as
the pin for historical queries and supply one selector. Compare the
statistics tip and height to the snapshot before combining observations.
Treat a missing or stale response as unavailable. Evaluate freshness from
the actual tip block timestamp rather than the export time.

These observations are suitable for chain display. A settlement decision
requires the receipt and checkpoint evidence described in
[storage and synchronization](../specs/07-storage-and-sync.md).
