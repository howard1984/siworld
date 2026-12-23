# SIWORLD

SIWORLD is a data and file protection system built for the post-quantum era.
SIVault, its desktop app, keeps your data and files in encrypted vaults on your
own device. The SIWORLD ledger underneath is a private proof-of-work network
secured with hash-based STARK proofs, ML-KEM-768 and ML-DSA-65.

This repository contains the SIWORLD node, Rust protocol and proof libraries,
the wallet core and engine, and the protocol and interface documentation.

Status: public testnet.

At the publication of these package notes, the public node and library
source was the earlier 0.1.0 snapshot. The package versions below are
distributed separately through the official download page.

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
native dependencies. From the repository root, build the workspace and the
native node executable from the locked dependencies.

```sh
cargo build --workspace --locked
cargo build --release --locked --manifest-path crates/native-node/Cargo.toml \
  --features eng2-runtime,wallet-light-gateway --bin siworld-eng2-node
```

See [Contributing](CONTRIBUTING.md#validation) for test and lint commands.

## Repository layout

| Path | Contents |
| --- | --- |
| [`crates/`](crates/) | Rust protocol, proof, node, and wallet libraries |
| [`crates/native-node/`](crates/native-node/) | Native transaction and block validation, peer services, and state storage |
| [`crates/bench-multi-asset/`](crates/bench-multi-asset/) | Native transaction, issuance, and settlement proof relations |
| [`crates/native-wallet-engine/`](crates/native-wallet-engine/) | Wallet state, transaction construction, and light verification |
| [`docs/`](docs/README.md) | Whitepaper, specifications, operator guides, and parameter reference |
| [`crates/native-proof/`](crates/native-proof/) | Native proof building blocks and recursive proof benchmarks |
| [`scripts/ci/`](scripts/ci/) | Offline validation and check selection |
| [`scripts/bench/`](scripts/bench/) | Benchmark and proof reproduction tools |

## Public network

See [protocol parameters](docs/reference/parameters.md) for the public testnet
network and genesis identifiers and [Run a node](docs/guides/run-a-node.md)
for verification and synchronization.

The public wallets support ordinary SIP transfers using full receiving
addresses. SIVault also supports verified short addresses. Asset issuance is unavailable in the public wallets.

## Downloads

Download packages from the [official downloads page](https://siworld.io/sivault.html).

| Package | SHA-256 |
| --- | --- |
| SIVault 0.1.6 for macOS arm64 | `8597c1a1b675d5357a7edeaefccc7387142e50080dec7f7a4bfc9e993886745b` |
| SIVault 0.1.6 for Windows | `97ce0a4cddcd629d35fd2aa55652490f7d02094160242788056efaf982cd08fd` |
| SIWORLD Miner 0.1.4 for Linux x86-64 baseline | `b60a1f71a8c91db438c0a10b82242aa0a9af9b1f9b8f7d5c903bb2358be59bba` |
| SIWORLD Miner 0.1.4 for Linux x86-64-v3 | `2efe936ad14f2bf3cba54e49207f747b9f1d06cf8fbf14e8457beaef6cece9ca` |
| SIWORLD Miner 0.1.4 for Linux AArch64 | `ca76a50078ff51060f5e8477bd2e0ca1be48e15a07995f09bf3385ec63ca2d2d` |

## Security and license

Report vulnerabilities through the [private disclosure process](SECURITY.md).
SIWORLD software is licensed under [GPL-3.0-only](LICENSE). See [NOTICE](NOTICE)
for third-party attribution.
