# Short-address directory

## Overview

A short address is a Bech32m commitment to a version 2 recipient descriptor.
The public-network text starts with `si1p`. The descriptor binds its network
class and genesis to the full recipient material. The full `sivf1` address
remains usable independently of a directory. A deployed directory may offer
the interface below. Support varies by client and deployment.

## Interface

| Method and path | Data |
| --- | --- |
| `GET /directory/v1/addresses/{short_address}` | Chain identifiers and the corresponding short and full receiving addresses |
| `POST /directory/v1/lookup` | Read-only batch lookup by `short_addresses`, with a result per input |
| `POST /directory/v1/registrations` | Idempotent publication of full addresses, with an optional matching short address on each entry |
| `GET /directory/v1/snapshots/latest` | Signed upper bound for a mirror's initial synchronization |
| `GET /directory/v1/changes?after={cursor}&limit={limit}` | Signed contiguous changes. Supply `snapshot` to keep the initial export pinned. |

The registration service sets publication limits. A replica miss may indicate
that publication has yet to reach that replica. Use another configured origin
or request the full address before constructing a transaction.

## Verification and privacy

Decode the full receiving address against the expected network. Rebuild the
version 2 descriptor with the pinned genesis and compare its entire digest
with the short address. Reject missing, malformed, or inconsistent material.
For a mirror, use its separately pinned export verification key, validate
each page's chain and cursor, and persist the records and cursor atomically.

Published records expose the short-to-full mapping, which mirrors may retain.
Authenticate the address source independently and keep customer records outside
the directory. Publication conveys no spending authority.

See [recipient encodings](../specs/09-addresses-and-wallets.md#short-address-and-contact-resolution).
