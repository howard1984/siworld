# Public payments

Implements the [public payments specification](../../docs/specs/11-public-payments.md):
the record, its verifier, and a lookup service that listens on the local computer
only. Wallets write records and public addresses with
[`native-wallet-core`](../native-wallet-core/src/public_payment.rs).

```sh
cargo build --release --locked --manifest-path crates/public-payment/Cargo.toml
```

The library also builds for WebAssembly, so a website can repeat each check on the
visitor's device.
