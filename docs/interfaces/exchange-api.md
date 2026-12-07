# Exchange API

## Overview

This interface describes the exchange wallet pilot. The pilot service runs
inside the exchange's custody boundary. Public testnet read-only synchronization
has been verified. Deposit publication and withdrawal submission require a
qualified deployment of the directory and custody service.

## Requests

Use the independently pinned network and genesis identifiers. Represent SIP
amounts as decimal strings in atoms, with 100,000,000 atoms per SIP. Authenticate
private requests through the operator's configured access policy. Mutating
requests carry an `Idempotency-Key` of 16 to 128 URL-safe ASCII characters.
An identical normalized request reuses the original operation. Changed
parameters with the same key produce HTTP 409.

| Method and path | Behavior |
| --- | --- |
| `POST /wallet/v1/deposit-address-batches` | Accepts `count` from 1 to 128 and an optional private `batch_ref`. A queued request has an `operation_id`. |
| `GET /wallet/v1/deposit-address-batches/{operation_id}` | Shows publication progress, allocated address identifiers, and short addresses once ready. |
| `GET /wallet/v1/deposits/{deposit_address_id}` | Lists currently canonical SIP deposits at a verified head. Entries include output and transaction identifiers, amount, block identifier and height, confirmations, and checkpoint coverage. |
| `GET /wallet/v1/balances` | Reports deposit and withdrawal balances against a common verified head, with spendable, locked, reserved, and checkpoint-covered amounts. Checkpoint coverage overlaps the other categories. |
| `POST /wallet/v1/withdrawals` | Queues a withdrawal with `to_short_address`, `amount_atoms`, `max_fee_atoms`, and optional `priority`. |
| `GET /wallet/v1/withdrawals/{operation_id}` | Shows the operation state, computed fee, native statement identifier, and verified inclusion as each becomes available. |
| `GET /wallet/v1/transactions/{transaction_id}` | Looks up an owned withdrawal or a currently canonical owned deposit by its native statement identifier. |

## Reconciliation

Wait for an address allocation to reach `ready` before assigning its short
address. Keep customer account metadata in the exchange ledger. Page deposits
against one verified head. Restart from the first page if the head changes,
and reconcile provisional records before crediting accounts. Use authenticated
checkpoint coverage for final settlement under the exchange's custody policy.

Persist the withdrawal operation identifier and original packet. Track
`queued`, `prepared`, `submission_unknown`, `pending`, `included`,
`finalized`, `expired`, and `failed` separately. On timeout, poll the original
operation and its native statement identifier. A replacement operation can
conflict with a packet that is still admissible.

See [exchange integration](../guides/exchange-integration.md) and
[short-address directory](short-address-directory.md).
