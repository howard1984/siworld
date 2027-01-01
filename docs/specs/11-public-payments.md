# 11. Public payments

| Field | Value |
| --- | --- |
| Title | 11. Public payments |
| Status | Active |
| Version | 1.0.0 |
| Applies to | SIWORLD public RandomX ruleset |
| Last updated | 2027-01-01 |

## Abstract

Defines an optional wallet feature. The ledger hides who paid whom, how much, and when for every transaction. This feature publishes a separate record, outside the chain, that lets anyone check the asset, amount, and receiving address of one chosen payment.

## Motivation

Some receivers need a payment that others can check, such as shops, donation funds, projects, and exchanges. A wallet can publish a record of one payment on purpose, and every other payment stays private. The ledger does not change: this feature adds no consensus rule, transaction format, proof, address key, or data on the chain.

## Specification

The key words "MUST", "MUST NOT", "REQUIRED", "SHALL", "SHALL NOT", "SHOULD",
"SHOULD NOT", "RECOMMENDED", "NOT RECOMMENDED", "MAY", and "OPTIONAL" are
interpreted as described in BCP 14 (RFC 2119 and RFC 8174) when, and only when,
they appear in all capitals.

### What a record shows

| In the published record | Stays private |
| --- | --- |
| Transaction ID, block, and time | The sender's address and balance |
| Asset and exact amount | The change returned to the sender |
| Full receiving address | Every other payment, including others to the same address |

A block already carries the transaction's encrypted outputs. The sender's
wallet keeps a 32-byte **opening** for each payment: the ML-KEM-768
encapsulation randomness. Publishing the opening lets anyone rebuild the exact
recipient ciphertext, decrypt that one payment, and rebuild the note commitment
that the native proof enforces.

Publishing cannot be undone. The sender or the receiver can do it, and payments
published for the same address can be linked. A wallet MUST tell the user this
before the first use.

### Record

All integers are little-endian. A record is always 1,378 bytes.

| Offset | Bytes | Field |
| ---: | ---: | --- |
| 0 | 8 | ASCII `SWPUBPAY` |
| 8 | 1 | Version, `1` |
| 9 | 32 | Network ID |
| 41 | 32 | Genesis ID |
| 73 | 32 | Transaction ID |
| 105 | 1 | Output index, `0` |
| 106 | 32 | Opening |
| 138 | 1,232 | Receiving address: owner digest (48), ML-KEM-768 key (1,184) |
| 1,370 | 8 | Checksum |

The checksum is the first eight bytes of BLAKE3 derive-key over bytes 0 to
1,369 with context `siworld public payment record checksum v1`.

The text form is `swpay1` followed by lowercase Base32 with alphabet
`abcdefghijklmnopqrstuvwxyz234567`, without padding. Spare bits MUST be zero, so
each record has one spelling. In a web link the text SHOULD follow `#`, because
browsers do not send that part to the server.

A record has no block fields. It stays valid if the transaction moves to another
block. It has no memo or customer number either, because a copied record could be
republished with a different one. To tell payments apart, use a separate receiving
address for each customer or order.

### Verification

Given a record and a block that the verifier selected, a verifier MUST:

1. Check the length, magic, version, output index, checksum, and address encoding.
2. Compare the network and genesis with independently pinned values.
3. Authenticate the block's public data against the body commitment in its header.
4. Find the transaction ID among the transactions of that block.
5. Encapsulate to the address key with the opening, and require a result equal to
   the KEM ciphertext on the chain, byte for byte.
6. Authenticate and decrypt the payment, recompute the note commitment with the
   owner digest from the address, and require it to equal the commitment of
   output 0.
7. Read the asset, amount, and unlock height from the decrypted note.

Any failure rejects the whole record. A verifier MUST NOT show partial facts.

### Accepting a payment

A receiver SHOULD count a payment once, and only when all of these are true:

- The address and the asset are the expected ones. SIP is 32 zero bytes.
- The block is on the selected chain and is covered by a signed checkpoint.
- The unlock height is also covered by that checkpoint.
- The combination of network, transaction ID, and output index has not been
  counted before.

A number of confirmations does not replace [checkpoint
coverage](05-consensus.md).

### Addresses that ask for public payments

A receiver can share the same [receiving address](09-addresses-and-wallets.md)
in a second spelling that asks for a public payment.

| Ordinary | Public | Form |
| --- | --- | --- |
| `sivf1…` | `sivp1…` | Full address |
| `si1p…` | `sipub1p…` | Short address |

The full form is `sivp1` followed by the Base32 encoding of one version byte with
value 1, the 32-byte network identifier, the 1,232-byte receiving address, and an
eight-byte checksum with context `siworld public-only recipient text checksum v1`.

The short form is Bech32m with human-readable part `sipub`, version 1, and the
same 32-byte fingerprint as the ordinary short address. It has 65 characters and is
always lowercase. The [short-address
directory](../interfaces/short-address-directory.md) lists only the ordinary
form. A wallet looks up the `si1p…` address with the same fingerprint and MUST
check that the full address gives this fingerprint.

A wallet that supports these forms MUST publish the payment and MUST say so before
the user sends it. A wallet that does not support them refuses the address, so a
user cannot send a private payment to that receiver by mistake.

Both spellings name the same receiver. A receiver SHOULD keep a separate address
for public payments.

### Lookup service

The public testnet service is [public.siworld.io](https://public.siworld.io/). It
checks each record before it stores it, and returns the record so that a caller can
repeat the check. The API accepts anonymous HTTPS requests from any website.

| Request | Result |
| --- | --- |
| `GET /v1/status` | Network, genesis, latest block, and latest signed checkpoint |
| `GET /v1/payments` | The latest published payments |
| `GET /v1/payments/{transaction_id}` | One published payment |
| `GET /v1/addresses/{address_id}/payments?after={n}&limit={1-100}` | `payments`: final payments to one address after cursor `n`. `pending`: payments that wait for a checkpoint |
| `POST /v1/payments?height={n}` | Publishes a record. The body is the text form, and `n` is the block that contains the transaction |

`address_id` is BLAKE3 derive-key over the network identifier and the 1,232-byte
address, with context `siworld public payment address id v1`, written as 64
hexadecimal characters.

| Code | Meaning |
| --- | --- |
| `201`, `200` | The record was stored now, or was already stored |
| `404` | Not published here. It never means that nothing was paid |
| `409` | The transaction is not in that block yet |
| `429` | Too many requests. Wait for the time in `Retry-After` |
| `503` | The service or its chain data is not available. It says nothing about a payment |

A payment gets its `sequence` once, when a signed checkpoint covers it. To follow
an address, store the returned `next`, send it as `after` in the next request, and
use the transaction ID as the unique key. Count only entries in `payments`. An
entry in `pending` can still be undone.

A block can be replaced, and its transactions can return in a later block. A wallet
SHOULD therefore watch each payment it published until the service reports it as
final, and publish it again if its block changes.

Amounts are decimal strings. `amount_atoms` is authoritative, and 1 SIP is
100,000,000 atoms.

### Wallet support

| Wallet | Support |
| --- | --- |
| Web wallet at siworld.io | Publishes payments and pays `sivp1…` and `sipub1p…` addresses |
| SIVault 0.1.12 | Publishes payments and pays `sivp1…` and `sipub1p…` addresses |
| SIVault 0.1.10 and earlier | Refuse both public forms. Payments sent with these versions cannot be published by the sender |

## Rationale

The opening is the smallest piece of data that connects a payment to its receiver and amount, and it reveals nothing about the sender's other notes. A separate address spelling makes the receiver's request part of the address, so no extra message is needed.

## Security considerations

- **A record does not prove who paid.** The receiver can recover the same opening.
  Never use a record to choose a refund address.
- **A record does not prove who owns the address**, or where the funds came from.
- **A record does not prove that a block is final.** The service reports finality
  from its own node. A caller that relies on nobody checks it with a node of its
  own.
- The protocol has had internal review only. It has not had an independent
  cryptographic audit.

## References

- [Verifier and command-line tool](../../crates/public-payment/)
- [Notes and state](01-notes-and-state.md)
- [Transactions](02-transactions.md)
- [Consensus](05-consensus.md)
- [Addresses and wallets](09-addresses-and-wallets.md)
- [Short-address directory](../interfaces/short-address-directory.md)
- [Explorer data API](../interfaces/explorer-data.md)
- [Protocol parameters](../reference/parameters.md)
- [RFC 2119](https://www.rfc-editor.org/rfc/rfc2119)
- [RFC 8174](https://www.rfc-editor.org/rfc/rfc8174)
