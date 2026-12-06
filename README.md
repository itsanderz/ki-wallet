# Ki Wallet

A wallet for **Kindelia (Ki)** that works like the wallets people already know: a 24-word recovery phrase, a password lock, balance and history, send and receive with QR codes. You don't have to download the blockchain to use it.

> Kindelia's mainnet has not launched yet. Until it does, everything here runs against test networks and the coins have no value.

## What's in this repo

| Path | What it is |
|---|---|
| `crates/ki-core` | The wallet core in Rust: keys, recovery phrase, password vault, payment signing, one-time key rotation and its safety checks. Tested **byte for byte** against the official `kindelia` client. |
| `crates/ki-wasm` | `ki-core` compiled to WebAssembly for the web wallet, the browser extension and the desktop webview. The seed stays inside WebAssembly memory. |
| `crates/ki-gateway` | The server for **light mode**. It sits in front of a Kindelia node and adds browser access (CORS), per-address history (a SQLite index of the chain) and rate limits. |
| `app/` | The wallet engine in JavaScript, on top of `ki-wasm`, plus the user interface that the web wallet, desktop app and extension share. |
| `full-node/` | The first Ki Wallet: a local Python app that runs its own node and mines. |
| `reference/` | The first JavaScript and Python prototypes, kept as a second implementation to test against. |

## How light mode works

```
 wallet (web / desktop / extension)          our server
 ┌──────────────────────────────┐   HTTPS   ┌──────────────┐     ┌───────────────┐
 │ ki-wasm: keys never leave    │ ───────▶ │  ki-gateway  │ ──▶ │ kindelia node │
 │ signs payments locally       │ ◀─────── │  CORS, index │     │  (full chain) │
 └──────────────────────────────┘           └──────────────┘     └───────────────┘
```

Kindelia has no light clients, so a wallet either runs a full node or asks one. In light mode the wallet asks our gateway for balances and history, signs on the device, and sends only the signed payment. **The gateway never sees a key and can't spend anyone's coins.** It could still show a wrong balance or hold a payment back, so the wallet lets you point it at your own node and gateway, or use full-node mode.

## One-time keys

Kindelia uses Winternitz one-time signatures: each key may sign only once. The wallet does what the official client does. It keeps a permanent record of every payment it signed, and picks the next key from that record and from the key the account holds on chain. On top of that, it:

- signs one payment at a time, across browser tabs too (Web Locks);
- refuses to sign while a payment from your address that it didn't sign is still pending;
- after a restore, if the chain shows payments it has no record of, asks you to confirm and watches the network for 10 minutes before signing (SPEC.md section 7).

## Build and test

```sh
# Rust core and gateway; with KINDELIA set, also checks signed bytes against the real client
KINDELIA=/path/to/kindelia KIWALLET_PY=$PWD/full-node cargo test --release --workspace

# WebAssembly
wasm-pack build crates/ki-wasm --release --target web    --out-dir ../../pkg/web
wasm-pack build crates/ki-wasm --release --target nodejs --out-dir ../../pkg/node

# End to end: test network + gateway + wallet engine sending real payments
cargo build --release -p ki-gateway && KINDELIA=/path/to/kindelia scripts/e2e.sh
```

Web wallet, desktop app and browser extension:

```sh
npm ci
node scripts/build-app.mjs --gateway https://kindeliascan.com/wallet/api   # dist/web
node scripts/build-extension.mjs                                    # dist/extension (Chrome, Edge, Brave)
npx tauri build --config desktop/src-tauri/tauri.conf.json           # desktop installers
```

To try the extension, open `chrome://extensions`, turn on Developer mode, choose
"Load unpacked" and pick `dist/extension`. The toolbar button opens the wallet in a tab.
The page has no inline scripts or handlers (the build moves scripts into files and
the UI uses delegated `data-act` handlers), so it runs under Manifest V3's CSP.

Run the gateway next to a node:

```sh
ki-gateway --node 127.0.0.1:8420 --listen 127.0.0.1:8430 --db /var/lib/ki-gateway/index.sqlite
```

## Licence

MIT. The BIP-39 word list is from the Bitcoin BIPs repository. `full-node/qrcodegen.py` is by Project Nayuki (MIT).
