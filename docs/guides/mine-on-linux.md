# Mine on Linux

## Overview

SIWORLD Miner runs RandomX and a validating node on the same host. The node
accepts inbound peers on TCP port 40201 unless you turn this off with
`siworld-miner config inbound off`. It synchronizes verified chain state before producing work. The miner
uses a receiving address for its protocol rewards. Keep wallet credentials
inside your wallet.

The source is in [`crates/miner-cli/`](../../crates/miner-cli/README.md).

## Requirements

- Ubuntu 24.04 LTS on an x86-64-v3 or AArch64 CPU. The public package
  uses the Debian 12 system library build baseline. On x86-64 with glibc, run
  `/lib64/ld-linux-x86-64.so.2 --help` and check for
  `x86-64-v3 (supported, searched)`.
- A matching package and checksum from the
  [official downloads page](https://siworld.io/sivault.html), plus `tar`,
  `sha256sum`, and `install`.
- Sufficient memory for the embedded node, the RandomX working set, and
  the proofs created during block production.

| RandomX mode | Minimum effective available memory | Recommended installed RAM |
| --- | --- | --- |
| Fast | 12 GiB | 16 GiB |
| Light | 10 GiB | 12 GiB |

Automatic mode selects Fast when enough memory is available and Light
otherwise. A mode still requires its minimum memory. A separately running
node increases the total memory needed.

## Steps

1. Create or open your wallet and copy its complete `sivf1` receiving address.
2. Download the matching Linux archive and its `.sha256` file into the same
   directory. Set `ARCHIVE` to the archive's filename.
3. Verify the download and the archive's internal checksums before installation.

   ```sh
   sha256sum -c "$ARCHIVE.sha256" &&
   tar -xzf "$ARCHIVE" &&
   cd "${ARCHIVE%.tar.gz}" &&
   sha256sum -c SHA256SUMS &&
   install -Dm755 bin/siworld-miner "$HOME/.local/bin/siworld-miner" &&
   "$HOME/.local/bin/siworld-miner" config verify-network
   ```

4. Run `"$HOME/.local/bin/siworld-miner" start`. Explicitly select Voyager
   or Holder, enter the receiving address, and confirm the configuration.
   Holder requires an additional acknowledgement of its lock schedule.
5. Wait for the embedded node to synchronize over its authenticated bootstrap
   connections. Use `siworld-miner status` once the command is on your path.

The miner first reads finalized block receipts over HTTPS from fixed files at
`history.siworld.io` and asks its peers for the rest. The files are not trusted.
Each receipt must match a block header that the miner has already verified. A
miner that uses `--pinned-peers` does not contact this service. If the sync is
interrupted, it continues with the data it has already downloaded.

To select a RandomX mode manually, stop the miner and use
`siworld-miner config randomx-mode fast` or
`siworld-miner config randomx-mode light`. A saved change applies to the
next run. See [monetary policy](../specs/06-monetary-policy.md#allocation-and-miner-modes)
for mode-specific lock rules.

### Optional user service

After configuring the miner, install the bundled `systemd/siworld-miner.service`
under `~/.config/systemd/user/`. Reload and enable the user service.

```sh
systemctl --user daemon-reload
systemctl --user enable --now siworld-miner.service
journalctl --user -u siworld-miner.service
```

Starting before login requires an enabled lingering user manager and a running
Linux system.

## Verification

Compare the network verification output with the
[public testnet parameters](../reference/parameters.md). Confirm synchronization,
then inspect `siworld-miner status` or `siworld-miner status --watch`. The panel
shows current search rate and active-search averages over one minute and ten
minutes in H/s. It indicates when samples are still being collected or the
latest value is stale.

## Troubleshooting

| Symptom | Check |
| --- | --- |
| Architecture admission fails | Match the archive to the CPU architecture and check x86-64-v3 support. |
| Automatic mode or startup differs from expectations | Inspect effective available memory. |
| No search rates appear | Check synchronization and sample collection. |
| The chain or genesis check fails | Use the matching release and a separate state directory for the selected chain. |
