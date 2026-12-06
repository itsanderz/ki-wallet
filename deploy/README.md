# Deploying light mode on the node server

On our server the explorer already owns `https://kindeliascan.com/api/`, so the
wallet lives under `/wallet`:

| URL | Serves |
|---|---|
| `https://kindeliascan.com/wallet/` | the web wallet (`/srv/kind/wallet`) |
| `https://kindeliascan.com/wallet/api/` | `ki-gateway` on `127.0.0.1:8430`, in front of the node on `127.0.0.1:8420` |

`deploy-wallet.sh` installs the gateway service and the web files. On that server the
nginx blocks go into the kindeliascan.com HTTPS server in the `kind-suite` site (see the
`location /wallet/api/` and `location /wallet/` blocks in the script's snippet).
Apps built from this repo use `https://kindeliascan.com/wallet/api` by default; build with
`--gateway URL` or `KI_GATEWAY` to point elsewhere.
