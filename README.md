# SIWORLD

SIWORLD is a data and file protection system built for the post-quantum era.
SIVault, its desktop app, keeps your data and files in encrypted vaults on your
own device. The SIWORLD ledger underneath is a private proof-of-work network
secured with hash-based STARK proofs, ML-KEM-768 and ML-DSA-65.

This repository contains the SIWORLD node, Rust protocol, proof, wallet, and
miner components, and technical documentation.

Status: public testnet.

[![CI](https://github.com/howard1984/siworld/actions/workflows/ci.yml/badge.svg)](https://github.com/howard1984/siworld/actions/workflows/ci.yml)
[![License](https://img.shields.io/badge/License-GPL--3.0--only-blue.svg)](LICENSE)

[Whitepaper](docs/whitepaper.md) · [Protocol specifications](docs/README.md#protocol-specifications) · [Run a node](docs/guides/run-a-node.md) · [Mine on Linux](docs/guides/mine-on-linux.md) · [Exchange integration](docs/guides/exchange-integration.md)

## Protocol features

- **Shielded transfers conceal who paid whom, how much, and when the spent notes were received.**
- **ML-KEM-768 protects recipient data. ML-DSA-65 authenticates signed protocol messages.**
- **Native STARKs prove private state transitions without a trusted setup.**
- **RandomX proof of work runs on general-purpose CPUs.** ASERT adjusts difficulty.
- **Voyager and Holder spread new issuance over time** through distinct subsidy and locking rules.

See the [security model](docs/security/security-model.md) for the protocol's
cryptographic assumptions and observer model.

## Architecture

The diagram shows how participants interact under the public protocol. The
[specifications](docs/README.md#protocol-specifications) define the public
network rules.

```mermaid
flowchart LR
    Wallet["Wallet"] -->|"Shielded transaction and proof"| Node["Validating node"]
    Miner["CPU miner"] -->|"Block and proof of work"| Node
    Node <-->|"Blocks and signed checkpoints"| Peers["Peer network"]
    Node -->|"Verified notes and checkpoints"| Wallet
    Node -->|"Accepted chain updates"| State["Ledger state"]
```

## Build from source

Install Rust through rustup and use the pinned
[toolchain](rust-toolchain.toml). Install a C and C++ toolchain and CMake for
native dependencies. These commands build the checked-out source revision.
From the repository root, build the workspace and the native node library
with its peer and wallet gateway interfaces.

```sh
cargo build --workspace --locked
cargo build --release --locked --manifest-path crates/native-node/Cargo.toml \
  --features native-p2p,wallet-light-gateway --lib
```

See [Contributing](CONTRIBUTING.md#validation) for test and lint commands.

## Repository layout

| Path | Contents |
| --- | --- |
| [`crates/`](crates/) | Rust protocol, proof, node, wallet, and miner components |
| [`crates/native-node/`](crates/native-node/) | Native transaction and block validation, peer services, and state storage |
| [`crates/bench-multi-asset/`](crates/bench-multi-asset/) | Native transaction, issuance, and settlement proof relations |
| [`crates/native-wallet-engine/`](crates/native-wallet-engine/) | Wallet state, transaction construction, and light verification |
| [`docs/`](docs/README.md) | Whitepaper, specifications, operator guides, and parameter reference |
| [`crates/native-proof/`](crates/native-proof/) | Native proof building blocks and recursive proof benchmarks |
| [`scripts/ci/`](scripts/ci/) | Offline validation and check selection |
| [`scripts/bench/`](scripts/bench/) | Benchmark and proof reproduction tools |
| [`tools/explorer/`](tools/explorer/) | Read-only chain explorer |

## Public network

| Item | Availability |
| --- | --- |
| Network ID and address formats | [Protocol parameters](docs/reference/parameters.md) |
| Genesis ID | Published at network launch |
| Downloads and installation packages | Published at network launch |

Release information is available at [siworld.io](https://siworld.io/).

## Security and license

Report vulnerabilities through the [private disclosure process](SECURITY.md).
SIWORLD software is licensed under [GPL-3.0-only](LICENSE). See [NOTICE](NOTICE)
for third-party attribution.
