# Changelog

This project follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/)
and uses [Semantic Versioning](https://semver.org/).

## [Unreleased]

### Added

- Numbered protocol specifications, a consensus parameter reference, and a glossary.
- Operator, Linux miner, wallet, and exchange integration guides.
- A security model covering disclosure, proof assumptions, and checkpoint trust.

- Source for the Linux miner command-line program, the short-address directory
  client, and the update policy library.
- A README table of published and unpublished components.
- Source for the public data API, with documentation for the status,
  transactions, supply, and header resources.
- A README integration index.

### Changed

- Updated the node, wallet core, and wallet engine source to the version used by
  SIWORLD Miner 0.1.5 and SIVault 0.1.7.
- Replaced the whitepaper with the current SIWORLD protocol design.
- Reorganized the README around the public protocol and its source layout.
- Streamlined hosted checks to compilation, linting, and bounded offline tests.

### Removed

- Superseded specifications, duplicate documentation, and historical deployment notes.
- Obsolete deployment, resource qualification, and reporting tools.

## Client packages — 2026-12-24

### SIVault 0.1.7 for macOS and Windows

- Continues a wallet scan from a recent saved position after a short network
  fork, instead of starting again from the first block.
- Downloads older blocks from public history files and falls back to the wallet
  services. Every block is still verified on the device.
- Measures the wallet services and uses the fastest one first.
- Uses the same synchronization and mining engine as Linux miner 0.1.5.
- Requires mining to be stopped and SIVault to be closed before an upgrade.

### SIWORLD Miner 0.1.5 for Linux

- Restarts its search for the current chain when it stays behind the network.
- Gives CPU time to a branch switch, so that it also completes on computers with
  limited CPU.

## Client packages — 2026-12-23

### SIVault 0.1.6 for macOS and Windows

- Uses the same synchronization and mining engine as Linux miner 0.1.4.
- Requires mining to be stopped and SIVault to be closed before an upgrade.

### SIWORLD Miner 0.1.4 for Linux

- Keeps mining during short network forks.
- Checks only the new headers of a competing branch.
- Restarts faster when the local chain is already in sync.
- Resumes mining after a temporary shortage of reserved memory.
- Removes chain copies that are no longer needed.

SIVault 0.1.5 and Linux miner 0.1.3, released earlier the same day, synchronize
again from a signed checkpoint when saved data is far behind the network, and
skip synchronization sources that lag behind it.

## Client packages — 2026-12-22

### SIVault 0.1.4 for macOS and Windows

- Preserves scan progress and resumes interrupted synchronization.
- Shows the complete transaction history, grouped by day.
- Supports short-address registration and transfers.
- Includes an updater for later releases. Install this version manually.

### SIWORLD Miner 0.1.2 for Linux

- Batches receipt persistence and contiguous header synchronization.
- Improves checkpoint handling when a node is behind.

Packages and checksums are listed on the [official downloads page](https://siworld.io/sivault.html).
