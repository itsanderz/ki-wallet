#!/bin/sh
# End-to-end: a private Kindelia test network, the Rust gateway in front of
# it, and the wallet engine (Rust core via WebAssembly) sending real
# payments through it. Needs: KINDELIA (path to the kindelia binary),
# target/release/ki-gateway and pkg/node (wasm-pack --target nodejs).
set -eu
ROOT=$(cd "$(dirname "$0")/.." && pwd)
W=$(mktemp -d)
trap 'kill $(cat "$W"/pids 2>/dev/null) 2>/dev/null || true' EXIT
NET="$(date +%s):21"
SEED=$(node -e 'console.log(require("crypto").randomBytes(32).toString("hex"))')
ADDR=$(node -e '
  const k = require(process.argv[1]); const r = k.Keyring.fromPhrase(process.argv[2]);
  console.log(r.address(+process.argv[3], 21));' "$ROOT/pkg/node/ki_wasm.js" "$SEED" "${NET%:*}")
"$KINDELIA" node --dir "$W/chain" --net "$NET" --http 18430 --port 42930 --mine "$ADDR" --threads 2 >"$W/node.log" 2>&1 &
echo $! >> "$W/pids"
"$ROOT/target/release/ki-gateway" --node 127.0.0.1:18430 --listen 127.0.0.1:18431 --db "$W/g.sqlite" >"$W/gw.log" 2>&1 &
echo $! >> "$W/pids"
# Wait for 100 Ki.
i=0
until curl -sf "http://127.0.0.1:18431/entry/$ADDR" | grep -q '"coin":[0-9]\{9,\}'; do
  i=$((i+1)); [ $i -gt 240 ] && { echo "no coins mined"; cat "$W/node.log"; exit 1; }; sleep 0.5
done
GATEWAY=http://127.0.0.1:18431 SEED="$SEED" node "$ROOT/app/test/engine.mjs"
