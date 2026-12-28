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
0.1.7 and the engine used by SIVault 0.1.9. Packages are distributed through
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
addresses. SIVault also supports verified short addresses. Asset issuance is unavailable in the public wallets.

## Downloads

Download packages from the [official downloads page](https://siworld.io/sivault.html).

| Package | SHA-256 |
| --- | --- |
| SIVault 0.1.9 for macOS arm64 | `904c7e220af152b3967dad2a14b6d8d18faf1ddbf9aba6b71e81b20bdf6fd7ad` |
| SIVault 0.1.9 for Windows | `e1bbb828b6d3b353c67d7161934cf74b2878bb09564eb3583fa24af5aa06fc5d` |
| SIWORLD Miner 0.1.7 for Linux x86-64 baseline | `b4648b33560cf0cb123c874890d4c2468f903c64a3286b9d2283cad2a76cbd57` |
| SIWORLD Miner 0.1.7 for Linux x86-64-v3 | `40577cb87e79ef27d7f06337ee454db4421b722683cf5aca70c54fe30a2d2a62` |
| SIWORLD Miner 0.1.7 for Linux AArch64 | `386c28b18374bd818852d454673b249a9bacaddecf683aa5eaa08a3dc045b7b9` |

## Security and license

Report vulnerabilities through the [private disclosure process](SECURITY.md).
SIWORLD software is licensed under [GPL-3.0-only](LICENSE). See [NOTICE](NOTICE)
for third-party attribution.
