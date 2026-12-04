<p align="center"><img src="assets/icon.png" width="128" alt="DisplayCTL icon"></p>

# DisplayCTL (dps) — display power scheduler, MVP

Turns conference-room displays (Samsung MDC, LG signage) on/off on a weekly schedule, with a web UI and an SSH-friendly CLI.
Standard library only — no third-party runtime dependencies.

![DisplayCTL dashboard](docs/screenshots/dashboard.png)
*Web UI with demo data: per-display On/Off/Test, bulk actions, weekly schedule and activity log.*

## Install (macOS, recommended): DMG from a release
Download `DisplayCTL-<version>-arm64.dmg` (Apple silicon) or `-x86_64.dmg` (Intel) from the
[latest release](https://github.com/TomsFaire/DisplayCTL/releases/latest) (`uname -m` tells you which), open it and double-click the `.pkg`.
Python is bundled; nothing needs to be pre-installed. Builds are **unsigned/not notarized**: right-click > Open, or allow via MDM.
Then set the PIN: `sudo DPS_CONFIG=/usr/local/etc/dps/config.json dps set-pin`. Details in "macOS installer (DMG)" below.

## Install from source (macOS / Linux)

```
sudo deploy/macos/install.sh <PIN>       # <PIN> = 4-12 digit UI PIN (omit to set later)
```
Creates a hidden `_dps` user, installs to `/opt/dps`, config in `/usr/local/etc/dps/config.json`, logs in `/usr/local/var/dps/`,
and registers a LaunchDaemon (`com.faire.dps`) with RunAtLoad + KeepAlive. Linux: `sudo deploy/linux/install.sh <PIN>`.

Open `http://<mac-hostname>:<port>`, enter the PIN. The installer picks the first free port starting at 8000 (so it won't collide with e.g. Bitfocus Companion); the installer prints it, or check `dps check-config`.

## Web UI
* **Displays** — room, IP, power state, status, last action; On / Off / Test (shows raw TX/RX bytes) / Edit / remove; All On / All Off.
* **Add display** — room name + IP (+ driver, port, Display/Set ID, MAC for LG Wake-on-LAN).
* **Weekly schedule** — enable/disable and on/off time for each day of the week.
* **Activity** — recent scheduler and manual actions.

## CLI (over SSH). Use `sudo` so it can edit the service config; set `DPS_CONFIG=/usr/local/etc/dps/config.json` or `--config`.
```
dps set-pin [PIN]                 # change UI PIN (live immediately)
dps set-port 8090 [--bind ADDR]   # then: sudo launchctl kickstart -k system/com.faire.dps
dps add "Hudson 4A" 10.20.70.31 [--driver lg_signage --display-id 1 --mac AA:BB:..]
dps list | remove "Hudson 4A"
dps status [all|NAME|ID|IP]
dps power on|off NAME|all
dps schedule                      # show
dps schedule --set --days weekdays --on 06:00 --off 20:00
dps schedule --set off-all --days sat,sun
dps probe --driver samsung_mdc --host 10.20.70.31 --id 0    # ad-hoc test, no config
dps set-timezone [auto|ZONE]      # schedule timezone; new installs follow the Mac's system timezone
dps automation [on|off]           # show / resume / pause ALL scheduled actions (manual control still works)
dps source-ip [IP|auto]           # show/set the local IP used to reach displays
dps check-config
```
`dps set-port auto` picks the first free port from 8000 upward (a fresh install does this automatically; upgrades keep the configured port).
Port can also be set by `dps run --port N`, `DPS_PORT`, or `web.port` in the config. Config edits (file or UI) hot-reload; port/bind changes need a restart.

## How scheduling works
Every 15 s the service computes whether displays *should* be on (per-day window, site timezone) and sends explicit ON/OFF only when that
changes — and once at startup, so a 07:10 reboot still turns displays ON. Failed commands are retried (bounded) and shown as FAILED.
Manual On/Off holds until the next scheduled change.
**Pause automation** (UI button or `dps automation off`) stops the scheduler from sending anything, e.g. during AV work; resume the same way.
After a power command the service polls status to confirm the display really changed state; **Check all** in the UI queries every display.

## Commissioning checklist (every item is `# VERIFY`)
- Samsung: enable **Network Standby** so IP power-on works. Newer firmware may require secured MDC (TLS+PIN) — **not implemented in MVP**.
- Samsung Display ID (often 0 or 1); LG Set ID (usually 1). LG TCP port 9761 assumed; many LG panels need Wake-on-LAN to power on (enter MAC).
- Use **Test** in the UI / `dps probe` on each model before relying on the schedule.
- macOS: allow incoming connections for the Python binary if the Application Firewall prompts; confirm outbound access to displays after a reboot with nobody logged in; keep NTP on.
- Global Caché serial adapters and per-day exceptions/holidays are **not in the MVP**.

## Multi-homed hosts / subnet changes
Set `network.source_ip` in the config (or `dps source-ip <ip>`, or env `DPS_SOURCE_IP`) to force the address used to reach displays (e.g. when a display's netmask excludes the host's primary IP).

## macOS installer (DMG)
Each release has `DisplayCTL-<version>-arm64.dmg` and `-x86_64.dmg` (pick the one matching the Mac; `uname -m`). Open the DMG, double-click the `.pkg`.
It bundles Python (pinned in `deploy/macos/bundled-python.env`, checksum-verified at build time), so nothing needs to be pre-installed, and does what
`install.sh` does: `_dps` user, `/opt/dps`, config in `/usr/local/etc/dps`, LaunchDaemon `com.faire.dps`. Upgrading keeps config, PIN and data.
After a first install run `sudo DPS_CONFIG=/usr/local/etc/dps/config.json dps set-pin`; optional HTTPS: `sudo /opt/dps/share/install-https.sh`.
Builds are **unsigned/not notarized**: use right-click > Open, or allow it via MDM. Uninstall: `sudo /opt/dps/share/uninstall.sh [--purge]`.

Releasing: the release tag is the version (there is no version to bump in the code). Local builds should pass `--version`, otherwise they are labelled `0.0.0.dev0`.
- **In `Faire/it-eng-python` (`projects/dispctl`):** tags are `dispctl_vX.Y.Z` only. Bare `vX.Y.Z` tags there belong to other projects and are rejected.
  `.github/workflows/dispctl-installer.yml` builds both DMGs and attaches them, plus `SHA256SUMS`, to the existing `dispctl_vX.Y.Z` release.
- **In `TomsFaire/DisplayCTL` (until the move):** merge, then `git tag vX.Y.Z && git push origin vX.Y.Z`. `.github/workflows/release.yml` reads the version
  from the tag, runs tests, builds both DMGs (`deploy/macos/build-pkg.sh`, also runnable locally), and attaches them plus `SHA256SUMS` to the release.
  To rebuild for an existing tag (v0.3.0 or later): Actions > release > Run workflow.

## HTTPS on :443 (Caddy, self-signed internal CA)
```
brew install caddy                          # as your normal user
sudo deploy/macos/install.sh <PIN>          # redeploys the app (needed once for proxy-header support)
sudo deploy/macos/install-https.sh [IP]     # default IP = en0; serves https://IP/ and https://localhost/
```
Caddy runs as `_dps` (`com.faire.dps-caddy`), terminates TLS, and proxies to `127.0.0.1:<web.port>`. Once HTTPS answers, the script rebinds dps to
loopback so plain HTTP is no longer reachable from the network. dps trusts `X-Forwarded-For/-Proto` **only from loopback** (per-client lockout,
`allowed_cidrs`, `Secure` cookie). Distribute `/usr/local/var/caddy/pki/authorities/local/root.crt` to clients via MDM to avoid the browser warning.
The cert is tied to the IP — give the host a DHCP reservation, or re-run `install-https.sh <new-ip>`.

## Security notes
PIN login (scrypt-hashed, 5 attempts/min/IP lockout), signed HttpOnly session cookie, CSRF header on all writes, optional `web.allowed_cidrs`.
Plain HTTP — put it behind TLS/Caddy if the network isn't trusted. `/healthz` is unauthenticated and returns no secrets.

## Dependencies / updates
Runtime has none. Dev deps and GitHub Actions are kept current by Dependabot (`.github/dependabot.yml`).
