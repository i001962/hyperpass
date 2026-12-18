#!/usr/bin/env bash
# Hypersnap Auth VPS install. Touches only: /opt/hypersnap-auth-card,
# one new container on 127.0.0.1:4471, and an auth.castrater.xyz block
# appended to /etc/caddy/Caddyfile (backed up first) + caddy reload.
# Does not touch the Hypersnap node or any other container.
set -euo pipefail
cd "$(dirname "$0")"
touch bundles.json xverify.json
docker compose up -d --build
sleep 3
curl -s http://127.0.0.1:4471/api/registration-info
echo
if ! grep -q "auth.castrater.xyz" /etc/caddy/Caddyfile; then
  cp /etc/caddy/Caddyfile "/etc/caddy/Caddyfile.bak.$(date +%s)"
  printf '\nauth.castrater.xyz {\n\treverse_proxy 127.0.0.1:4471\n}\n' >> /etc/caddy/Caddyfile
  caddy validate --config /etc/caddy/Caddyfile --adapter caddyfile
  systemctl reload caddy
  echo "caddy block added + reloaded"
else
  echo "caddy block already present"
fi
sleep 2
curl -s https://auth.castrater.xyz/api/registration-info || true
echo
echo "done: https://auth.castrater.xyz/index.html"
