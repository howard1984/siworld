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
- A specification of optional public payments, their public addresses, and the
  lookup service at public.siworld.io.

### Changed

- Updated the node, wallet core, and wallet engine source to the version used by
  SIWORLD Miner 0.1.9 and SIVault 0.1.12.
- Replaced the whitepaper with the current SIWORLD protocol design.
- Reorganized the README around the public protocol and its source layout.
- Streamlined hosted checks to compilation, linting, and bounded offline tests.

### Removed

- Superseded specifications, duplicate documentation, and historical deployment notes.
- Obsolete deployment, resource qualification, and reporting tools.

## Client packages — 2027-01-01

### SIVault 0.1.12 for macOS and Windows

- Can make a single payment public, for a receiver who needs to check it in the
  public record. Every other payment stays private.
- Offers a short address when a wallet is created, and shows it first on the
  Wallet page. This can be turned off before the wallet is created.
- Shows a public form of the receiving address for payments that others need to
  check.
- On Windows, says on the Mining page why the miner stopped.
- Uses the same synchronization and mining engine as Linux miner 0.1.9.
- Requires mining to be stopped and SIVault to be closed before a manual upgrade.

### SIWORLD Miner 0.1.9 for Linux

- Starts again by itself after its computer was switched off suddenly.
- Finishes a switch to the selected chain when a newer checkpoint arrives
  meanwhile, also right after the first sync.
- Sends a checkpoint to the same peer once a minute at most, which greatly lowers
  the traffic between nodes.

## Client packages — 2026-12-29

### SIVault 0.1.10 for macOS and Windows

- Explains on the Mining page why mining waits, and offers details that can be
  copied for support.
- On Windows, installs the miner's Linux environment again when it has gone
  missing, and says why a setup did not finish.
- On macOS, keeps mining across later automatic updates.
- Uses the same synchronization and mining engine as Linux miner 0.1.8.
- Requires mining to be stopped and SIVault to be closed before a manual upgrade.

### SIWORLD Miner 0.1.8 for Linux

- Gets recent blocks from public files during the first sync, and when it falls
  behind, from public files as well as from peers. Every block is verified
  locally.
- Starts again by itself when it has not followed the network for a long time.
- Needs less memory to verify signed checkpoints.

## Client packages — 2026-12-28

### SIVault 0.1.9 for macOS and Windows

- Keeps the block receipts and recent blocks that a miner's first sync has
  already downloaded. The sync continues from there after a restart and when the
  network moves to a newer checkpoint.
- Uses the same synchronization and mining engine as Linux miner 0.1.7.
- Requires mining to be stopped and SIVault to be closed before a manual upgrade.

### SIWORLD Miner 0.1.7 for Linux

- Reads finalized block receipts from public files first and asks peers for the
  rest. Each receipt is checked against a verified block header.
- Continues an unfinished first sync with the data it has already verified.
- Tries again by itself after a failed first sync.
- Stops every process of its data directory, also between two starts and from an
  earlier version.

## Client packages — 2026-12-27

### SIVault 0.1.8 for macOS and Windows

- Holds up to 10 receiving addresses per account, with the same addresses and
  order as the web wallet for the same recovery words.
- Sends any amount up to the available balance as one payment. Smaller notes are
  combined first when needed.
- Lists a payment in the transaction history as soon as it is confirmed, with
  the step it has reached.
- Can install later signed updates while it is not in use. Updates are verified
  before installation, and the option can be turned off in Settings.
- Shows the account and address that receive mining rewards.
- Uses the same synchronization and mining engine as Linux miner 0.1.6.
- Requires mining to be stopped and SIVault to be closed before an upgrade.

### SIWORLD Miner 0.1.6 for Linux

- Follows signed checkpoints again when a saved checkpoint record is older than
  the imported chain data.
- Gives checkpoint verification its own 2 GiB memory limit.
- Waits longer between repeated reconnection attempts.
- Keeps the block time current while it searches for a block.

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
