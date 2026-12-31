# SIWORLD

SIWORLD is a data and file protection system built for the post-quantum era.
SIVault, its desktop app, keeps your data and files in encrypted vaults on your
own device. The SIWORLD ledger underneath is a private proof-of-work network
secured with hash-based STARK proofs, ML-KEM-768 and ML-DSA-65.

This repository contains the SIWORLD node, the Linux miner, Rust protocol and
proof libraries, the wallet core and engine, and the protocol and interface
documentation. See [what is published](#what-is-published).

Status: public testnet.

The node, library, and Linux miner source here corresponds to SIWORLD Miner
0.1.9 and the engine used by SIVault 0.1.12. Packages are distributed through
the official download page.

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

To build the Linux miner, see its [README](crates/miner-cli/README.md).

See [Contributing](CONTRIBUTING.md#validation) for test and lint commands.

## What is published

| Component | Source in this repository |
| --- | --- |
| Consensus rules, RandomX proof of work, and difficulty adjustment | Yes |
| Node, peer network, checkpoints, and storage | Yes |
| STARK circuits, prover, and verifier | Yes |
| Wallet core and engine | Yes |
| Linux miner command-line program | Yes |
| Public data API | Yes |
| Public payment records and verifier | Yes |
| SIVault desktop application for macOS and Windows | No |
| Web wallet interface and website | No |

Owner-only test harnesses and operating tools are also omitted. The desktop and
web wallets use the engine published here. Their interface source is not
public.

## Integration

| Task | Start here |
| --- | --- |
| Integrate deposits and withdrawals | [Exchange integration guide](docs/guides/exchange-integration.md) |
| Check whether a deposit is final, or read the supply | [Public data API](docs/interfaces/explorer-data.md) |
| Receive payments that anyone can check | [Public payments](docs/specs/11-public-payments.md) |
| Run your own node | [Run a node](docs/guides/run-a-node.md) |
| Validate deposit addresses | [Addresses and wallets](docs/specs/09-addresses-and-wallets.md) |
| Look up the network ID, genesis, and units | [Parameters](docs/reference/parameters.md) |
| Review the exchange wallet pilot | [Exchange API](docs/interfaces/exchange-api.md) |

## Repository layout

| Path | Contents |
| --- | --- |
| [`crates/`](crates/) | Rust protocol, proof, node, and wallet libraries |
| [`crates/native-node/`](crates/native-node/) | Native transaction and block validation, peer services, and state storage |
| [`crates/bench-multi-asset/`](crates/bench-multi-asset/) | Native transaction, issuance, and settlement proof relations |
| [`crates/miner-cli/`](crates/miner-cli/) | Linux miner command-line program |
| [`crates/native-wallet-engine/`](crates/native-wallet-engine/) | Wallet state, transaction construction, and light verification |
| [`crates/public-payment/`](crates/public-payment/) | Records that make one chosen payment public, and their verifier |
| [`explorer-api/`](explorer-api/README.md) | Read-only public data API |
| [`docs/`](docs/README.md) | Whitepaper, specifications, operator guides, and parameter reference |
| [`crates/native-proof/`](crates/native-proof/) | Native proof building blocks and recursive proof benchmarks |
| [`scripts/ci/`](scripts/ci/) | Offline validation and check selection |
| [`scripts/bench/`](scripts/bench/) | Benchmark and proof reproduction tools |

## Public network

See [protocol parameters](docs/reference/parameters.md) for the public testnet
network and genesis identifiers and [Run a node](docs/guides/run-a-node.md)
for verification and synchronization.

The public wallets support ordinary SIP transfers using full receiving
addresses. SIVault also supports verified short addresses, and both can make one chosen payment public. Asset issuance is unavailable in the public wallets.

## Downloads

Download packages from the [official downloads page](https://siworld.io/sivault.html).

| Package | SHA-256 |
| --- | --- |
| SIVault 0.1.12 for macOS arm64 | `5c14d12db0bded30ace4b289aa9977c3ef8a4e44395bd13645de9bce96ad3e0a` |
| SIVault 0.1.12 for Windows | `14c66e15d6405116ba83a591362ff88daa803e828674570fc6843fe237bf92d9` |
| SIWORLD Miner 0.1.9 for Linux x86-64 baseline | `5fe9fe84a27ff882fb258ffe81e4be4f1cabc2918cb87c9a1d8c839d15f41041` |
| SIWORLD Miner 0.1.9 for Linux x86-64-v3 | `1b5323a4bffd8ffbace9967d91026a8dc2b7fc0ada07657f26152e03ab416e54` |
| SIWORLD Miner 0.1.9 for Linux AArch64 | `20bbae840d3ffc5ec5eae1f787a62cfdc925cb4b5499bfb9655d00c509f953aa` |

## Security and license

Report vulnerabilities through the [private disclosure process](SECURITY.md).
SIWORLD software is licensed under [GPL-3.0-only](LICENSE). See [NOTICE](NOTICE)
for third-party attribution.
