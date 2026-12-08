# Okta sign-in rollout, per Mac mini

DisplayCTL 0.4.0 replaces the PIN with Okta sign-in in one step. A Mac mini upgraded to 0.4.0 has **no web sign-in until the steps below are done**. Its display schedule keeps running throughout, and the local CLI still works. Only the web UI waits.

Do steps 1–3 before installing the DMG, so the gap is a few minutes or, with the pre-seed, none.

## 1. Before the install (once per Mac mini)
1. **Hostname.** Give the Mac mini a DHCP reservation and a DNS name, for example `dispctl-nyc.example.com`. Okta needs an exact `https` redirect URI, so this name must not change.
2. **Okta redirect URI.** Ask the Okta admins to add `https://<dns-name>/auth/callback` to the DisplayCTL Okta app (settings in [okta-app-settings.md](okta-app-settings.md)).
   - QM test Mac mini: the Okta Preview app (`https://faire.oktapreview.com`).
   - Office Mac minis: the prod app (`https://faire.okta.com`).
3. **Network.** The Mac mini must reach the Okta host on TCP 443 (discovery and token exchange are server-side). Users' browsers must reach both Okta and the Mac mini.
4. **Optional, no gap at all: MDM pre-seed.** Push `/usr/local/etc/dps/oidc.json`, mode 600, owned by root, before the DMG:
   ```json
   {"issuer": "https://faire.okta.com", "client_id": "<client id>", "client_secret": "<secret>",
    "public_url": "https://dispctl-nyc.example.com"}
   ```
   The installer imports it into `config.json` and `secrets.json` and deletes it. If anything in it is invalid, nothing is imported, the file stays, and the installer says why.

## 2. Install the DMG
Double-click the `.pkg`. On an upgrade it keeps `config.json`, `secrets.json` and the logs. Without OIDC settings it prints the next steps.

## 3. HTTPS and sign-in (skip what the pre-seed already did)
```
brew install caddy                                                        # as your normal user, first time only
sudo /opt/dps/share/install-https.sh --hostname dispctl-nyc.example.com   # cert for the name + IP; sets the public URL
sudo dps set-oidc --issuer https://faire.okta.com --client-id <client id>
sudo dps set-oidc-secret                                                  # prompts twice, never echoed
```
`install-https.sh` prints the redirect URI. It must match what was registered in step 1.2 character for character.

## 4. Check
```
dps check-config --probe-oidc      # auth: oidc ..., discovery OK, clock OK
python3 tools/oidc_smoke.py --app https://dispctl-nyc.example.com --cafile /usr/local/var/caddy/pki/authorities/local/root.crt
```
- `--probe-oidc` fails if Okta is unreachable, the issuer is wrong, or the clock is more than 60 s off (fix NTP).
- `oidc_smoke.py` needs a repo checkout, or a copy of the one file. Every line must be PASS or SKIP.

Then in a browser:
1. Open `https://<dns-name>/`. It should go to Okta and come back signed in.
2. The header shows your name and role. Controls above your role are hidden.
3. Confirm the old PIN login is gone: `curl -sk -X POST https://<dns-name>/api/login` returns 401 (and 404 with a session).
4. Run the checklist in [sso-validation.md](sso-validation.md) for one user per group.

## Break-glass
No sign-in is needed on the Mac itself: `sudo dps power off all`, `sudo dps automation off`, `sudo dps schedule ...`. Each CLI change is logged with the OS user.

## Revoking access
Sessions last 8 hours and are not stored on the Mac mini. Removing someone from the Okta groups takes effect at their next sign-in. To end every session now, for example after someone leaves or a laptop is lost, run:

```
sudo dps rotate-session-secret
```

Everyone signs in again with Okta.

## Rolling back
Reinstall the previous DMG (0.3.x). Its PIN login needs `sudo dps set-pin` again: 0.4.0 removed the old `pin_hash` from `config.json` the first time it saved the config.

## Troubleshooting
| Symptom | Likely cause |
|---|---|
| UI shows "Sign-in is not configured" | `set-oidc`, `set-oidc-secret` or `public-url` not done; `dps check-config` says which |
| Setup page says "Cannot read .../secrets.json" | File isn't owned by the service user (e.g. copied in by hand): `sudo chown _dps /usr/local/etc/dps/secrets.json` |
| "Can't reach the identity provider" (502) | Mac mini can't reach Okta on 443; run `dps check-config --probe-oidc` |
| Okta error page: redirect URI mismatch | Registered URI differs from `https://<public URL>/auth/callback` |
| "You are not in a DisplayCTL group" | User isn't in `dispctl-viewers` / `-operators` / `-admins`, or the groups claim filter isn't set on the app |
| "Sign-in failed: id_token iat is in the future" | Mac's clock is wrong (NTP) |
| Signed in, then immediately sent back to Okta | Browser is on the IP or plain HTTP; use `https://<dns-name>/` |
