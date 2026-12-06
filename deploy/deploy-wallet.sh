#!/usr/bin/env bash
# Ki Wallet light mode on the node server:
#   ki-gateway (Rust) on 127.0.0.1:8430 next to the node's HTTP API on 127.0.0.1:8420
#   https://kindeliascan.com/api/     -> ki-gateway
#   https://kindeliascan.com/wallet/  -> the web wallet (static files)
# Run as root in the folder holding ki-gateway-linux-x86_64 and ki-wallet-web.zip:
#   sudo bash deploy-wallet.sh
# Safe to run again for upgrades. The node, the explorer at / and the other sites are untouched.
set -euo pipefail
cd "$(dirname "$0")"
log() { echo "== $*"; }

log "checks"
[ "$(id -u)" = 0 ] || { echo "run as root"; exit 1; }
curl -fsS -m 5 http://127.0.0.1:8420/info >/dev/null || { echo "node HTTP API is not answering on 127.0.0.1:8420"; exit 1; }
SITE=/etc/nginx/sites-available/kindeliascan
[ -f "$SITE" ] || { echo "$SITE missing: run domains.sh first"; exit 1; }

log "gateway binary"
install -m 755 ki-gateway-linux-x86_64 /usr/local/bin/ki-gateway.new
/usr/local/bin/ki-gateway.new --help >/dev/null || { echo "binary does not run here (needs glibc 2.34+)"; rm -f /usr/local/bin/ki-gateway.new; exit 1; }
mv -f /usr/local/bin/ki-gateway.new /usr/local/bin/ki-gateway

log "service user and data"
id ki-gateway >/dev/null 2>&1 || useradd --system --home /var/lib/ki-gateway --shell /usr/sbin/nologin ki-gateway
install -d -o ki-gateway -g ki-gateway -m 750 /var/lib/ki-gateway

cat > /etc/systemd/system/ki-gateway.service <<'UNIT'
[Unit]
Description=Ki Wallet gateway (light mode API in front of the Kindelia node)
After=network-online.target kindelia-node.service
Wants=network-online.target

[Service]
User=ki-gateway
Group=ki-gateway
ExecStart=/usr/local/bin/ki-gateway --node 127.0.0.1:8420 --listen 127.0.0.1:8430 --db /var/lib/ki-gateway/index.sqlite
Restart=always
RestartSec=3
NoNewPrivileges=true
ProtectSystem=strict
ProtectHome=true
PrivateTmp=true
PrivateDevices=true
ReadWritePaths=/var/lib/ki-gateway
RestrictAddressFamilies=AF_INET AF_INET6 AF_UNIX
CapabilityBoundingSet=
MemoryMax=512M

[Install]
WantedBy=multi-user.target
UNIT
systemctl daemon-reload
systemctl enable ki-gateway >/dev/null 2>&1
systemctl restart ki-gateway

log "web wallet"
rm -rf /srv/kind/wallet.new && install -d -m 755 /srv/kind/wallet.new
python3 -m zipfile -e ki-wallet-web.zip /srv/kind/wallet.new
chmod -R a+rX /srv/kind/wallet.new
rm -rf /srv/kind/wallet.old; [ -d /srv/kind/wallet ] && mv /srv/kind/wallet /srv/kind/wallet.old
mv /srv/kind/wallet.new /srv/kind/wallet

log "nginx"
cat > /etc/nginx/snippets/ki-wallet.conf <<'NGX'
# Ki Wallet: light-mode API and web wallet (installed by deploy-wallet.sh)
location /api/ {
    client_max_body_size 256k;
    limit_except GET HEAD POST OPTIONS { deny all; }
    proxy_pass http://127.0.0.1:8430/;
    proxy_set_header Host $host;
    proxy_set_header X-Real-IP $remote_addr;
    proxy_read_timeout 30s;
}
location = /wallet { return 301 /wallet/; }
location /wallet/ {
    alias /srv/kind/wallet/;
    index index.html;
    types { text/html html; application/javascript js; application/wasm wasm; }
    add_header X-Content-Type-Options nosniff always;
    add_header Referrer-Policy no-referrer always;
    add_header X-Frame-Options DENY always;
    add_header Cache-Control "no-cache" always;
}
NGX
cp -a "$SITE" "/root/kindeliascan.nginx.bak.$(date +%s)"
grep -q 'snippets/ki-wallet.conf' "$SITE" || \
  sed -i 's#^\(\s*\)server_name kindeliascan.com www.kindeliascan.com;#&\n\1include snippets/ki-wallet.conf;#' "$SITE"
nginx -t
systemctl reload nginx

log "verify"
for i in $(seq 1 20); do curl -fsS -m 3 http://127.0.0.1:8430/health >/dev/null && break; sleep 1; done
echo "gateway:  $(curl -fsS -m 5 http://127.0.0.1:8430/health)"
for scheme in https http; do
  port=443; [ $scheme = http ] && port=80
  code=$(curl -s -o /dev/null -w '%{http_code}' -m 5 --resolve kindeliascan.com:$port:127.0.0.1 $scheme://kindeliascan.com/api/info || true)
  wcode=$(curl -s -o /dev/null -w '%{http_code}' -m 5 --resolve kindeliascan.com:$port:127.0.0.1 $scheme://kindeliascan.com/wallet/ || true)
  echo "$scheme: /api/info $code, /wallet/ $wcode"
done
systemctl --no-pager --lines=5 status ki-gateway | head -12
echo DEPLOY-WALLET-DONE
