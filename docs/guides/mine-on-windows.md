# Mine on Windows

Windows mining is coming soon. The guide below covers the Linux miner in WSL 2.

## Overview

Windows users can run the Linux miner in a supported WSL 2 distribution.
Check the [official downloads page](https://siworld.io/sivault.html) for
currently published SIVault packages and their checksums.

## Requirements

Use WSL 2 with Ubuntu 24.04 LTS and enough effective available memory inside
the Linux environment. Choose the archive for its CPU architecture and check
the features required by the [Linux miner guide](mine-on-linux.md#requirements).

## Steps

Check the WSL version with `wsl --list --verbose`. In the Linux shell, run
`uname -m`, verify the archive in the Linux home directory, and follow the
[Linux miner guide](mine-on-linux.md).

## Verification

Check the package's network verification output before starting and review
the miner status after synchronization.

## Troubleshooting

Check the WSL distribution's CPU and memory allocation if automatic RandomX
mode or startup differs from the host's available resources.
