#!/bin/bash
# Idempotent. Puts Caddy (internal CA) in front of the dps UI on :443 and sets the public URL
# that Okta redirects back to. Required for Okta sign-in.
# Prereqs: DisplayCTL installed (DMG or install.sh);  brew install caddy  (as your normal user).
# Usage:   sudo install-https.sh --hostname HOST [IP]     (IP default: en0 address)
#          HOST = the stable DNS name users open, e.g. dispctl-nyc.example.com
set -euo pipefail
HOST=""
while [ $# -gt 0 ]; do
  case "$1" in
    --hostname) [ $# -ge 2 ] || { echo "--hostname needs a value"; exit 2; }; HOST=$2; shift 2;;
    -*) echo "bad arg $1"; exit 2;;
    *) break;;
  esac
done
if [ -n "$HOST" ] && ! [[ "$HOST" =~ ^[A-Za-z0-9]([A-Za-z0-9.-]{0,251}[A-Za-z0-9])?$ ]]; then
  echo "bad --hostname: $HOST"; exit 2
fi
HOST=$(printf '%s' "$HOST" | tr '[:upper:]' '[:lower:]')
SRC="$(cd "$(dirname "$0")" && pwd)"
render() {  # render IP PORT -> Caddyfile on stdout
  local sites="https://$1, https://localhost"
  [ -n "$HOST" ] && sites="https://$HOST, $sites"
  sed -e "s|__SITES__|$sites|g" -e "s|__PORT__|$2|g" "$SRC/Caddyfile.tmpl"
}
if [ "${DPS_RENDER_ONLY:-}" = 1 ]; then render "${1:-127.0.0.1}" "${DPS_RENDER_PORT:-8000}"; exit 0; fi
[ "$(id -u)" = 0 ] || { echo "run with sudo"; exit 1; }
CONF=/usr/local/etc/caddy; DATA=/usr/local/var/caddy
PLIST=/Library/LaunchDaemons/com.faire.dps-caddy.plist
export DPS_CONFIG=/usr/local/etc/dps/config.json
CADDY=$(command -v caddy || ls /opt/homebrew/bin/caddy /usr/local/bin/caddy 2>/dev/null | head -1 || true)
[ -n "$CADDY" ] || { echo "caddy not found. As your normal user: brew install caddy"; exit 1; }
CADDY=$(cd "$(dirname "$CADDY")" && pwd -P)/$(basename "$CADDY")   # resolve for the plist
dscl . -read /Users/_dps >/dev/null 2>&1 || { echo "run deploy/macos/install.sh first"; exit 1; }
IP=${1:-$(ipconfig getifaddr en0 || true)}
[ -n "$IP" ] || { echo "could not detect IP; pass it as an argument"; exit 1; }
PORT=$(/usr/local/bin/dps check-config | sed -n 's/.*port \([0-9]*\),.*/\1/p')

mkdir -p "$CONF" "$DATA"
render "$IP" "$PORT" > "$CONF/Caddyfile"
"$CADDY" validate --config "$CONF/Caddyfile" --adapter caddyfile >/dev/null
chown -R _dps:staff "$DATA"; chmod 700 "$DATA"

launchctl bootout system "$PLIST" 2>/dev/null || true
sed "s|__CADDY__|$CADDY|" "$SRC/com.faire.dps-caddy.plist" > "$PLIST"
chown root:wheel "$PLIST"; chmod 644 "$PLIST"
launchctl bootstrap system "$PLIST"; launchctl enable system/com.faire.dps-caddy

for i in $(seq 1 20); do curl -ksf -m 3 "https://localhost/healthz" >/dev/null && ok=1 && break; sleep 1; done
[ "${ok:-}" = 1 ] || { echo "!! HTTPS check failed; see $DATA/caddy.log"; exit 1; }
echo "HTTPS OK: https://${HOST:-$IP}/"

# Only after HTTPS works: make the plain-HTTP listener loopback-only.
/usr/local/bin/dps set-port "$PORT" --bind 127.0.0.1 >/dev/null
chown _dps:staff "$DPS_CONFIG"
launchctl kickstart -k system/com.faire.dps
echo "dps now bound to 127.0.0.1:$PORT (plain HTTP no longer reachable from the network)."
echo "Distribute this root cert to clients via MDM:  $DATA/pki/authorities/local/root.crt"
if [ -n "$HOST" ]; then
  /usr/local/bin/dps public-url "https://$HOST" >/dev/null
  chown _dps:staff "$DPS_CONFIG"
  echo "Public URL: https://$HOST"
  echo "Register this sign-in redirect URI in the Okta app: https://$HOST/auth/callback"
  echo "Then (if not done yet): sudo dps set-oidc --issuer https://faire.okta.com --client-id <id> && sudo dps set-oidc-secret"
else
  echo "!! No --hostname given: Okta sign-in needs one. Re-run: sudo $0 --hostname <dns-name> [IP]"
fi
