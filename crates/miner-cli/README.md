# SIWORLD Miner for Linux

The command-line miner runs RandomX and an embedded validating node in one
process. See [Mine on Linux](../../docs/guides/mine-on-linux.md) for hardware
requirements and operation.

## Build

Install the pinned Rust toolchain, a C and C++ toolchain, and CMake. From the
repository root, run:

```sh
cargo build --release --locked --manifest-path crates/miner-cli/Cargo.toml \
  --features linux-resident --bin siworld-miner
```

This build has no updater. Official packages enable `linux-update-production`,
which requires the approved release inputs described in the
[update root notes](../../release/README.md).

## Network profile

`src/linux/public-network.json` contains the public testnet identifier, genesis,
checkpoint public keys, and three pinned bootstrap nodes. It is the profile
embedded in the official Linux packages. Check it in your build with:

```sh
siworld-miner config verify-network
```
