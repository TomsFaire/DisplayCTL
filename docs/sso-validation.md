# SSO validation checklist

Run this at every rung of the validation ladder (plan: ROADMAP Phase 2b). The app code doesn't change between rungs; only the `auth.oidc` settings and secrets do.

| Rung | IdP | Where | Status |
|---|---|---|---|
| 1 | Fake OIDC provider in the tests (`tests/oidc_fake.py`) | CI | **Done**: `python -m unittest discover -s tests` |
| 2 | mock-oauth2-server | laptop / homelab | To do (setup below) |
| 3 | Keycloak with a test realm | homelab | To do: realm export not written yet |
| 4 | Personal Okta Integrator Free org | homelab Mac mini | To do: produces `okta-app-settings.md` |
| 5 | Faire Okta Preview | QM test Mac mini | Needs Okta admins and IT Security sign-off |
| 6 | Faire prod Okta | one office Mac mini, then all | After rung 5 |

## Rung 2: mock-oauth2-server
Its login page lets you type any subject and a JSON claims blob, so you can be admin, operator, viewer or no-group without creating users.
```
docker run --rm -p 8080:8080 ghcr.io/navikt/mock-oauth2-server:<pinned tag>
export DPS_OIDC_INSECURE_TEST=1        # the mock serves plain http on loopback; never set this on a real install
dps --config /tmp/dps-mock/config.json public-url http://localhost:8000
dps --config /tmp/dps-mock/config.json set-oidc --issuer http://localhost:8080/default --client-id dispctl
dps --config /tmp/dps-mock/config.json set-oidc-secret       # any value
dps --config /tmp/dps-mock/config.json run --port 8000
```
At its login form, use claims like `{"email":"admin@test","name":"Admin","groups":["dispctl-admins"]}`.

## Checklist (once per identity: admin, operator, viewer, no group)
- [ ] `/` goes to the IdP and comes back to the dashboard.
- [ ] The header shows the name and role. Controls above the role are hidden:
  - viewer: no buttons except Sign out
  - operator: power, test and pause controls
  - admin: everything
- [ ] Calls above the role return 403. Copy the session cookie from the browser, then:
  ```
  curl -sk -b '__Host-dps=<cookie>' -H 'X-DPS: 1' -H 'Content-Type: application/json' -d '{}' https://<host>/api/schedule
  ```
- [ ] The no-group user gets the "not in a DisplayCTL group" page, and the log has an `auth.denied` line with their email.
- [ ] Sign out clears the session and lands on the IdP's logout page; `/` then signs in again.
  - `# VERIFY` at rung 4: Okta may require `id_token_hint`. If it rejects the logout URL, record what it needs.
- [ ] The session ends after 8 h (or set a short TTL in a test build).
- [ ] The Activity table and `dps.log` show the user's email for each action they took.
- [ ] Nothing secret is in the logs:
  ```
  grep -E '<client secret>|code=|state=|__Host-dps=' /usr/local/var/dps/*.log
  ```
  It must print nothing.
- [ ] `tools/oidc_smoke.py --app <url>` passes.
- [ ] Rung 3 and later also:
  - wrong client secret gives "Sign-in failed: token exchange failed"
  - removing a user from a group takes effect at their next sign-in
  - rotating the session secret signs everyone out (delete `session_secret` from `secrets.json`, run `set-oidc-secret`)

## Offline-display events (any rung, with the QM)
- [ ] Unplug the QM's network. Within a minute the log has one `display.offline` line, then a `display.unreachable` line each minute with a growing `offline_for_s`.
- [ ] Plug it back in. One `display.recovered` line follows.
- [ ] With `DPS_LOG_FORMAT=json`, the lines match the queries in `deploy/datadog/monitors.json`.
