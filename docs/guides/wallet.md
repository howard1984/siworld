# Use a wallet

## Overview

Use a SIWORLD wallet to receive and send private transfers. The wallet
discovers its notes by decrypting the authenticated outputs locally and
uses the chosen network and genesis to verify payment status.

SIVault Desktop independently verifies block work and checkpoints on the
device. The web wallet checks continuity, difficulty and receipts using its
configured service. It relies on that service for work validation. Use
SIVault Desktop for larger transfers or longer-term custody.

Use the full `sivf1…` address for transfers between SIVault Desktop and
the web wallet. The [short-address directory](../interfaces/short-address-directory.md)
documents a protocol interface for compatible integrations. Sending in the
web wallet requires a desktop browser. Asset issuance is unavailable in the
public wallets.

## Requirements

- A wallet from the trusted release channel and its matching network
  configuration. Start from [siworld.io](https://siworld.io/).
- A secure device and an offline place to record recovery words. If
  recovering, use the original phrase and its matching network.
- The recipient's full receiving address when sending a transfer.

## Steps

1. **Select the network.** Confirm the displayed network and genesis
   against the release manifest before creating or restoring an account.
2. **Create or restore the wallet.** Use its recovery flow. Protect the
   recovery words offline and keep signing material on the wallet device.
   Synchronize until authenticated history covers the account's activity.
   SIVault Desktop verifies the header history on first sync. Progress is
   visible and can resume after interruption. Later sessions verify new
   headers from the saved verified state.
3. **Receive.** Share the full `sivf1…` receiving address and inspect incoming
   notes in the wallet. The full address can be created before synchronization.
4. **Send.** Verify the recipient, asset, amount, and fee tier. Review the
   selected inputs and change, then authorize the payment on your device.
5. **Check payment status.** Treat admission as pending and inclusion in the
   chain tail as provisional. Use checkpoint coverage for finality. Check
   a locked note's verified height before attempting to spend it.

## Verification

Compare the selected network, account address, and last verified height
with the expected values after restoring. For a payment, check the asset
and amount, inclusion, and checkpoint coverage in the wallet. Public data
alone cannot verify a recipient's decrypted contents. See
[wallet verification](../specs/09-addresses-and-wallets.md#wallet-verification).

## Troubleshooting

| Symptom | Check | Action |
| --- | --- | --- |
| Restored account has no activity | Network, account, and available authenticated history | Verify the recovery inputs and complete synchronization. |
| Short address is rejected | Full contact, network, genesis, and matching descriptor | Request a verified full address. |
| Payment remains provisional | Checkpoint coverage and selected branch | Wait for authenticated coverage and verify status again. |
| Note remains locked | Verified height and note unlock height | Wait until the required height is reached. |
