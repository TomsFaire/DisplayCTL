#!/bin/bash
# Idempotent. Run from the repo root:  sudo deploy/macos/install.sh
# Then for Okta sign-in: deploy/macos/install-https.sh --hostname <dns-name>, dps set-oidc, dps set-oidc-secret.
set -euo pipefail
[ "$(id -u)" = 0 ] || { echo "run with sudo"; exit 1; }
SRC="$(cd "$(dirname "$0")/../.." && pwd)"
PLIST=/Library/LaunchDaemons/com.faire.dps.plist
CONF=/usr/local/etc/dps; DATA=/usr/local/var/dps

# dedicated non-admin service user (hidden, no login)
if ! dscl . -read /Users/_dps >/dev/null 2>&1; then
  UID_NEW=$(( $(dscl . -list /Users UniqueID | awk '$2>=300 && $2<400 {print $2}' | sort -n | tail -1 || echo 299) + 1 ))
  [ "$UID_NEW" -lt 300 ] && UID_NEW=300
  dscl . -create /Users/_dps
  dscl . -create /Users/_dps UserShell /usr/bin/false
  dscl . -create /Users/_dps UniqueID "$UID_NEW"
  dscl . -create /Users/_dps PrimaryGroupID 20
  dscl . -create /Users/_dps NFSHomeDirectory /var/empty
  dscl . -create /Users/_dps IsHidden 1
fi

mkdir -p /opt/dps "$CONF" "$DATA"
PY=${PYTHON:-$(command -v python3.13 || command -v python3.12 || command -v python3.11 || command -v python3)}
[ -d /opt/dps/venv ] || "$PY" -m venv /opt/dps/venv
/opt/dps/venv/bin/pip install --quiet --upgrade --force-reinstall --no-deps "$SRC"
mkdir -p /opt/dps/bin /usr/local/bin; ln -sf /opt/dps/venv/bin/dps /opt/dps/bin/dps; ln -sf /opt/dps/bin/dps /usr/local/bin/dps

[ -f "$CONF/config.json" ] || { DPS_CONFIG="$CONF/config.json" /opt/dps/venv/bin/dps check-config >/dev/null; DPS_CONFIG="$CONF/config.json" /opt/dps/venv/bin/dps set-port auto; }   # fresh install: pick a free port (8000, 8001, ...)
chown -R _dps:staff "$CONF" "$DATA"; chmod 700 "$CONF"; chmod 600 "$CONF/config.json"
if [ -f "$CONF/secrets.json" ]; then chmod 600 "$CONF/secrets.json"; fi
export DPS_CONFIG="$CONF/config.json"

launchctl bootout system "$PLIST" 2>/dev/null || true
install -m 644 -o root -g wheel "$SRC/deploy/macos/com.faire.dps.plist" "$PLIST"
launchctl bootstrap system "$PLIST"
launchctl enable system/com.faire.dps
PORT=$(dps check-config | sed -n 's/.*port \([0-9]*\),.*/\1/p')
echo "Installed. UI: http://$(hostname):$PORT"
case "$(dps check-config 2>&1 || true)" in
  *"auth: oidc"*) ;;
  *) echo "!! Okta sign-in not configured yet. Run: sudo deploy/macos/install-https.sh --hostname <dns-name>; sudo dps set-oidc --issuer https://faire.okta.com --client-id <id>; sudo dps set-oidc-secret";;
esac
