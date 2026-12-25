# Update trust root

Production update clients take the same exact two-line Minisign public key
and independent SHA-256 approval for its decoded 42-byte envelope. Pass the
sealed public and approval files as absolute paths in
`SIWORLD_UPDATE_ROOT_PUBLIC_FILE` and `SIWORLD_UPDATE_ROOT_APPROVAL_FILE`.
Release integration pins the independently approved fingerprint in
`release/update-root.sha256` in the frozen release tree. Both copies of the
approval contain the same lowercase 64-hex value followed by one LF. The
owner approves the public source and fingerprint before freezing that tree.
The build fails if either input or the frozen pin is missing.

Enable `desktop-update-production` for production desktop packaging. Use
`desktop-update-fixture` only with the isolated update fixture application
identifier and a synthetic key. The two features are mutually exclusive.
The macOS release identifier requires the production updater.
Selecting the shared updater alone fails the build. Production rejects
desktop test, development wallet, recovery review, and mesh observer
features in the effective Cargo feature set.

Enable `linux-update-production` for formal Linux miner builds, including
the baseline ELF when it is bundled as an independently updating WSL
consumer. `linux-updater` alone fails the build. The production feature
cannot be combined with `linux-update-fixture`, which requires an
unoptimized test build and accepts no release root inputs. A resident-only
build has no updater and is unsuitable for a release that includes one.

For each production desktop build, set `SIWORLD_BUILD_COMMIT` and
`SIWORLD_BUILD_TREE` from the verified checkout. Set
`SIWORLD_UPDATE_ROOT_BUILD_FREEZE_FILE` to the absolute path of the approved
target record. Its JSON fields are `mode` (`production`), `target`
(`darwin-aarch64` or `windows-x86_64`), `rust_target`, `features` (the
sorted effective Cargo features), `source_sha256` (the public key file hash),
`fingerprint` (the decoded envelope hash), `commit`, and `tree`.

The build script checks the complete target record and writes
`siworld-update-root-build.json` to its active Cargo output directory. Retain
that receipt for each package and inspect the final packaged executable
separately.

The Linux build uses the same inputs. The target freeze also supplies
`target_cpu`, `rustflags` (the exact `CARGO_ENCODED_RUSTFLAGS` string with
U+001F argument separators),
and `payload` (`bin/siworld-miner`). The Linux target names are
`linux-x86_64-baseline`, `linux-x86_64-v3`, and `linux-aarch64`, with explicit
CPU flags `x86-64`, `x86-64-v3`, and `generic`, respectively. The Linux
hook emits `BUILD-UPDATE-ROOT.json` into its active Cargo output directory.
Verify each final tar member against its standalone ELF and match the
updating WSL guest ELF to the verified baseline.

Node signing and wallet keys are independent of this trust root.

The updater uses the public envelope inside its embedded artifact readback
frame. The frame starts with `SIWORLD:UPDATE:ROOT:v1` and a NUL, followed by a
big-endian u16 value of 42, the 42-byte envelope, and its 32-byte SHA-256.
Verify the same approved frame in the actual Mach-O, packaged NSIS PE
member, and each approved Linux ELF after packaging.
