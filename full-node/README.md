# Ki Wallet

A plug-and-play wallet for **Kindelia (Ki)**: create a wallet, back it up with 24 words, send and receive Ki, and mine with one switch. It runs on your own computer and opens in your browser.

> Kindelia's mainnet has not launched yet. Until it does, Ki Wallet runs on a local **test network** and the coins have no value. When the official network values are published, paste them into Settings > Node and network.

## Install

**Windows (WSL)**, **Linux** or **macOS**. You need Python 3.8+, git and a C compiler (on Ubuntu/WSL: `sudo apt-get install -y python3 git build-essential`).

```sh
sh install.sh
```

This copies the wallet to `~/kindelia-wallet`, builds the official `kindelia` client from GitHub, and creates a `kiwallet` command. On WSL it also puts a **Ki Wallet** shortcut on your Windows desktop.

Start it by double-clicking the shortcut (Windows) or running `~/kindelia-wallet/kiwallet`. It opens http://127.0.0.1:8422/.

## What it does

| | |
|---|---|
| **Create / restore** | A new wallet comes with a 24-word recovery phrase that you confirm before continuing. Restore from the 24 words, or import a `wallet.key` you made with `kindelia key` (its record of used keys is brought along). |
| **Password lock** | The secret is encrypted on disk (scrypt + HMAC-SHA256) and locks itself after 15 minutes (adjustable). |
| **Balance and activity** | Payments in and out, payments still waiting for a block, and mining rewards grouped by day. |
| **Send** | Address or contact, amount (with Max), fee, a review screen, then the official client signs it. |
| **Receive** | Your address with a QR code and a copy button. |
| **Mining** | One switch, plus how many CPU threads to use. Rewards go straight to the wallet; you can see earnings for the last hour, the last day and all time. |
| **Contacts** | Name your frequent addresses. |
| **Node** | Uses a node that's already running at 127.0.0.1:8420, or starts its own. Network and peers can be set for mainnet. |

## Safety notes

- **Your 24 words are the wallet.** Anyone with them can spend your Ki. The password only protects this computer's copy.
- Kindelia uses **one-time (Winternitz) signatures**: each key may sign once, and the wallet moves to the next key after every payment. Ki Wallet lets the official `kindelia` client do the signing and key rotation. On top of that it signs only one payment at a time, and it **refuses to sign while a payment from your address that it didn't sign is still pending** (for example one sent from another device or with `kindelia send`). That's the only case where one key could sign twice.
- **After a restore** (or importing a `wallet.key` without its `.sent` file), if the account has sent payments the wallet has no record of, it asks you to confirm that nothing from this wallet is still pending elsewhere, and it watches the network for 10 minutes before it signs. SPEC.md section 7 requires this: "a wallet restored from its seed must not sign while an old Tx may still land".
- Kindelia has no light clients. Ki Wallet runs its own full node, or uses one you name in Settings (Node address). A remote node sees your address and decides what you're shown, so use one you trust.
- **Use one recovery phrase on one device at a time.** After importing a `wallet.key`, send from Ki Wallet only, not with `kindelia send`.
- The secret is written in clear only to `~/.kindelia-wallet/wallet.key` for the moment it takes to sign, and is then overwritten and deleted. Keep the `wallet.key.*.sent` files in that folder: they record which one-time keys were used. Removing the wallet in Settings keeps them.
- The wallet page only answers on 127.0.0.1, checks the Host header and needs a per-session token, so other websites can't drive it.

## Files

`~/kindelia-wallet/` holds the program. `~/.kindelia-wallet/` holds your data: `vault.json` (the encrypted secret), `*.sent` (used keys), `settings.json`, `addresses.json`, the chain of its own node, and `node.log`.

The recovery phrase is the 32-byte `wallet.key` written as 24 words from the BIP-39 English list (with a checksum). It is an encoding of the file the command-line client uses, not a BIP-39 seed derivation. Settings > Show recovery phrase also shows the raw hex for `kindelia`.

## Options

```
kiwallet [--port 8422] [--data ~/.kindelia-wallet] [--kindelia PATH] [--no-browser]
```

Licences: `qrcodegen.py` is by Project Nayuki (MIT). `bip39-english.txt` is the BIP-39 word list.
