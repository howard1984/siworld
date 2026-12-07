# Wallet API

## Overview

The node includes a local wallet gateway for reading chain data and submitting
proved transactions. A wallet can use the
[wallet core](../../crates/native-wallet-core/) and
[wallet engine](../../crates/native-wallet-engine/) to derive receiving
addresses, evaluate receipts, and construct transactions within its custody
boundary. The gateway presents chain data and admission results.

## Wallet gateway HTTP

A configured wallet service can expose the following HTTPS routes to wallet
clients. The node-to-service transport is described separately below.

| Method and path | Purpose |
| --- | --- |
| `GET /api/v2/wallet/genesis` | Obtain the canonical network genesis bytes for comparison with the independently pinned identifier. |
| `GET /api/v2/wallet/headers` | Read paginated headers anchored to the selected chain. |
| `GET /api/v2/wallet/receipts/{height}/{block_id}` | Obtain receipt data for a particular block and verify its binding locally. |
| `POST /api/v2/wallet/transactions` | Submit a previously prepared and proved transaction packet for admission. |

Use the endpoints and chain pins agreed with the service operator. Revalidate
the pin when switching services or resuming a paged read. Keep spending
material and transaction construction on the wallet device.

## Local IPC framing

The optional gateway uses an owner-restricted Unix-domain socket. Each request
is one operation byte followed by a four-byte little-endian payload length
and the payload. Each response uses the same framing with a status byte.
Status `0` means success. Status `1` contains a structured error.

| Operation | Request payload | Successful payload |
| --- | --- | --- |
| 0 | Empty | JSON head with `network`, `genesis`, `height`, `compact_available_height`, and `tip` |
| 1 | JSON with `tip`, `from`, and `limit` | A pinned page of up to 128 block identifiers |
| 2 | Exactly 32 raw block identifier bytes | Compact block data |
| 3 | Canonical transaction envelope and its fee sidecar | JSON with `status: "pending"` and `statement_id` |

A submission-only socket accepts operation 3. Keep both sockets inside the
operator's custody boundary and keep private submission payloads out of logs.

## Verification and retries

Pin the network and genesis independently. Read pages against a single tip,
verify chain data under the wallet's local verification policy, and reconcile
a deposit using its authenticated receipt. Persist the original packet and
statement identifier before submission. A pending acknowledgment records
admission. Check canonical inclusion and checkpoint coverage separately. On
an ambiguous failure, reconcile that same statement before retrying.

See [RPC framing](../specs/10-rpc.md), [wallet verification](../specs/09-addresses-and-wallets.md),
and [storage and synchronization](../specs/07-storage-and-sync.md).
