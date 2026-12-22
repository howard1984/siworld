# Changelog

This project follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/)
and uses [Semantic Versioning](https://semver.org/).

## [Unreleased]

### Added

- Numbered protocol specifications, a consensus parameter reference, and a glossary.
- Operator, Linux miner, wallet, and exchange integration guides.
- A security model covering disclosure, proof assumptions, and checkpoint trust.

### Changed

- Replaced the whitepaper with the current SIWORLD protocol design.
- Reorganized the README around the public protocol and its source layout.
- Streamlined hosted checks to compilation, linting, and bounded offline tests.

### Removed

- Superseded specifications, duplicate documentation, and historical deployment notes.
- Obsolete deployment, resource qualification, and reporting tools.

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
