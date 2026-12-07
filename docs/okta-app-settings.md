# DisplayCTL Okta app: settings to request

This is what DisplayCTL expects from Okta. It's a draft until rung 4 of the validation ladder confirms each line against a personal Okta Integrator org. Fill in the "Confirmed at rung 4" column then, and hand this page to Faire's Okta admins.

Precedent: Netbox already signs in to Okta from inside the app, with read-only users by default and the app scoped to IT.

| Setting | Value | Confirmed at rung 4 |
|---|---|---|
| App type | OIDC **Web application** (confidential client) | |
| Grant type | Authorization Code only | |
| PKCE | Required (S256) | |
| Client authentication | Client secret, `client_secret_basic` | |
| Sign-in redirect URIs | `https://<mac-mini-dns-name>/auth/callback`, one per Mac mini (later the cloud URL) | |
| Sign-out redirect URIs | `https://<mac-mini-dns-name>/` for each Mac mini | |
| Scopes | `openid email profile groups` | |
| Groups claim | Name `groups`, on the **ID token**, filter *Starts with* `dispctl-` | |
| Groups (assigned to the app) | `dispctl-admins`, `dispctl-operators`, `dispctl-viewers` | |
| Authorization server | Org server: issuer `https://faire.okta.com` (Preview: `https://faire.oktapreview.com`) | |
| Assignments | The three groups only | |
| Logout | `end_session_endpoint` with `client_id` + `post_logout_redirect_uri`. `# VERIFY`: Okta may require `id_token_hint` | |

## Tenants
- **Okta Preview** (`faire.oktapreview.com`): the QM test Mac mini, with test group memberships (rung 5).
- **Prod** (`faire.okta.com`): the office Mac minis (rung 6), and later the Nomad deployment (Phase 2c/8). That can be the same app or a separate one; decide with the admins.

## For IT Security
DisplayCTL doesn't verify the ID token's signature. It gets the token directly from Okta's token endpoint over TLS with certificate verification on, as a confidential client, which OIDC Core §3.1.3.7 allows.

It does check `iss`, `aud`, `azp`, `exp`, `iat` (±5 min) and `nonce`.

If JWKS signature verification is required, it can be added as an optional dependency without changing the sign-in flow.
