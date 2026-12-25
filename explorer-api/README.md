# Public data API

The source of the read-only API at `https://siworld.io/chain/testnet/v1`. The
endpoints, errors, and limits are described in
[Explorer data API](../docs/interfaces/explorer-data.md). Integrations can call
the official API and do not need to deploy this code.

| Path | Contents |
| --- | --- |
| [`worker.mjs`](worker.mjs) | The API, written for Cloudflare Workers |
| [`wrangler.example.json`](wrangler.example.json) | Example deployment settings |
| [`test/`](test/worker.test.mjs) | Offline tests with one recorded public block |

## What is checked

- A block receipt is opened against the block hash. The API recomputes the
  header hash, the body commitment, and every transaction ID.
- `final` is true only when a signed checkpoint on the reported chain covers the
  block. The number of confirmations never replaces the checkpoint.

The API does not verify proof of work, transaction proofs, or checkpoint
signatures. [Run a node](../docs/guides/run-a-node.md) for complete verification.

## Settings

| Name | Value |
| --- | --- |
| `EXPLORER_ORIGIN` | HTTPS origin that serves the three snapshot resources of a node's public export |
| `WALLET_SERVICES` | Comma-separated HTTPS origins of [wallet services](../docs/interfaces/wallet-api.md), in order of preference |
| `SITE_HOSTS` | Comma-separated host names that may serve the API |
| `EXPLORER_READ`, `RECEIPT_READ` | Rate limit bindings |

## Test

Node.js 22 or later is required. The tests do not use the network.

```sh
node --test explorer-api/test/worker.test.mjs
```
