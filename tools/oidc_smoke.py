#!/usr/bin/env python3
"""Headless checks of a running DisplayCTL's sign-in surface, against whichever IdP it is set up with.

Run at every rung of the SSO validation ladder (mock server, Keycloak, Okta dev org, Okta Preview,
prod). Stdlib only. Exit 1 if any check fails.

    python3 tools/oidc_smoke.py --app https://dispctl-nyc.example.com [--cafile root.crt] [--issuer URL]

Checks that need a real interactive sign-in (replaying a used code, omitting the PKCE verifier) are
reported as SKIP; tests/test_auth.py covers them against a fake IdP.
"""

import argparse
import json
import ssl
import sys
import urllib.error
import urllib.request
from urllib.parse import parse_qs, urlsplit


def derive_issuer(authorize_url):
    """Best guess at the issuer from an authorize URL (pass --issuer to be exact).

    Okta org server  /oauth2/v1/authorize          -> origin
    Okta custom      /oauth2/<id>/v1/authorize     -> origin/oauth2/<id>
    Keycloak         /realms/<r>/protocol/openid-connect/auth -> origin/realms/<r>
    anything else                                  -> origin
    """
    u = urlsplit(authorize_url)
    origin, path = f"{u.scheme}://{u.netloc}", u.path
    if path.endswith("/protocol/openid-connect/auth"):
        return origin + path.rsplit("/protocol/openid-connect/auth", 1)[0]
    if path.endswith("/v1/authorize"):
        base = path.rsplit("/v1/authorize", 1)[0]
        return origin + ("" if base == "/oauth2" else base)
    return origin


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *a, **k):
        return None


class Smoke:
    def __init__(self, app, cafile=None, issuer=None, insecure_test=False):
        self.app = app.rstrip("/")
        self.https = self.app.startswith("https://")
        self.issuer = issuer
        self.insecure = insecure_test
        ctx = ssl.create_default_context(cafile=cafile)
        self.opener = urllib.request.build_opener(
            NoRedirect,
            urllib.request.HTTPSHandler(context=ctx),
            urllib.request.ProxyHandler({}),
        )
        self.failed = 0

    # -- helpers
    def get(self, path, headers=None, method="GET", data=None):
        url = path if "://" in path else self.app + path
        req = urllib.request.Request(
            url, data=data, headers=headers or {}, method=method
        )
        try:
            r = self.opener.open(req, timeout=10)
            return r.status, r.headers, r.read()
        except urllib.error.HTTPError as e:
            return e.code, e.headers, e.read()

    def ok(self, name, cond, why=""):
        if cond:
            print(f"PASS {name}")
        else:
            self.failed += 1
            print(f"FAIL {name}: {why}")
        return cond

    @staticmethod
    def skip(name, why):
        print(f"SKIP {name}: {why}")

    # -- checks
    def healthz(self):
        st, h, body = self.get("/healthz")
        try:
            j = json.loads(body)
        except ValueError:
            j = None
        self.ok(
            "healthz exposes only {ok} and identifies dispctl",
            st == 200 and j == {"ok": True} and h.get("X-DPS-Service") == "dispctl",
            f"status {st}, body {body[:80]!r}, X-DPS-Service {h.get('X-DPS-Service')!r}",
        )

    def headers(self):
        _, h, _ = self.get("/healthz")
        csp = h.get("Content-Security-Policy", "")
        missing = [
            p
            for p in (
                "default-src 'self'",
                "frame-ancestors 'none'",
                "object-src 'none'",
            )
            if p not in csp
        ]
        self.ok("headers: CSP", not missing, f"CSP missing {missing}")
        self.ok(
            "headers: nosniff + no-referrer",
            h.get("X-Content-Type-Options") == "nosniff"
            and h.get("Referrer-Policy") == "no-referrer",
            "missing X-Content-Type-Options / Referrer-Policy",
        )
        if self.https:
            self.ok(
                "headers: HSTS",
                bool(h.get("Strict-Transport-Security")),
                "no Strict-Transport-Security",
            )

    def login(self):
        st, h, _ = self.get("/auth/login")
        if not self.ok(
            "login redirects to the IdP",
            st == 302 and h.get("Location"),
            f"status {st}",
        ):
            return None, None
        loc = h["Location"]
        q = {k: v[0] for k, v in parse_qs(urlsplit(loc).query).items()}
        need = (
            "response_type",
            "client_id",
            "redirect_uri",
            "state",
            "nonce",
            "code_challenge",
        )
        self.ok(
            "authorize request uses code + PKCE S256 with state and nonce",
            q.get("response_type") == "code"
            and q.get("code_challenge_method") == "S256"
            and all(q.get(k) for k in need),
            f"query keys {sorted(q)}",
        )
        self.ok(
            "redirect_uri is on this app",
            q.get("redirect_uri", "").startswith(self.app + "/"),
            f"redirect_uri {q.get('redirect_uri')!r} vs app {self.app}",
        )
        raw = [c for c in h.get_all("Set-Cookie") or [] if c.startswith("dps_oidc=")]
        attrs_ok = bool(raw) and all(
            a in raw[0] for a in ("HttpOnly", "SameSite=Lax", "Path=/auth")
        )
        if self.https:
            attrs_ok = attrs_ok and "Secure" in raw[0]
        self.ok(
            "state cookie is HttpOnly, SameSite=Lax, Path=/auth"
            + (", Secure" if self.https else ""),
            attrs_ok,
            f"{raw[:1]}",
        )
        cookie = raw[0].split(";", 1)[0] if raw else ""
        return loc, cookie

    def discovery(self, authorize_url):
        issuer = self.issuer or derive_issuer(authorize_url)
        st, _, body = self.get(issuer.rstrip("/") + "/.well-known/openid-configuration")
        try:
            d = json.loads(body)
        except ValueError:
            d = {}
        if not self.ok(
            "discovery reachable", st == 200 and d, f"status {st} at {issuer}"
        ):
            return
        self.ok(
            "discovery issuer matches",
            str(d.get("issuer", "")).rstrip("/") == issuer.rstrip("/"),
            f"{d.get('issuer')!r} vs {issuer!r}",
        )
        eps = [d.get("authorization_endpoint", ""), d.get("token_endpoint", "")]
        self.ok(
            "discovery endpoints use https",
            self.insecure or all(e.startswith("https://") for e in eps),
            f"{eps}",
        )
        self.ok(
            "discovery supports PKCE S256",
            "S256" in (d.get("code_challenge_methods_supported") or []),
            f"{d.get('code_challenge_methods_supported')}",
        )
        if "groups" not in (d.get("scopes_supported") or []) + (
            d.get("claims_supported") or []
        ):
            print(
                "WARN discovery lists no 'groups' scope/claim: check the Okta groups claim is configured"
            )

    def callbacks(self, cookie):
        st, h, _ = self.get(
            "/auth/callback?code=smoke-test&state=forged", {"Cookie": cookie}
        )
        sess = [
            c
            for c in h.get_all("Set-Cookie") or []
            if c.startswith(("dps=", "__Host-dps=")) and "Max-Age=0" not in c
        ]
        self.ok(
            "callback with a bad state is rejected",
            st == 400 and not sess,
            f"status {st}, cookies {sess}",
        )
        st, h, _ = self.get("/auth/callback?code=smoke-test&state=x")
        self.ok(
            "callback without the state cookie is rejected",
            st in (400, 429),
            f"status {st}",
        )
        self.skip(
            "replayed code / missing PKCE verifier",
            "needs an interactive sign-in; covered by tests/test_auth.py",
        )

    def sessions(self):
        forged = "eyJyb2xlIjoiYWRtaW4iLCJleHAiOjk5OTk5OTk5OTl9.forged"
        st, _, _ = self.get(
            "/api/state", {"Cookie": f"dps={forged}; __Host-dps={forged}"}
        )
        self.ok("forged session cookie is rejected", st == 401, f"status {st}")
        st, _, _ = self.get("/api/state")
        self.ok("API without a session is 401", st == 401, f"status {st}")
        st, _, _ = self.get(
            "/api/automation",
            {"X-DPS": "1", "Content-Type": "application/json"},
            method="POST",
            data=b'{"enabled": false}',
        )
        self.ok("write without a session is 401", st == 401, f"status {st}")

    def run(self):
        self.healthz()
        self.headers()
        loc, cookie = self.login()
        if loc:
            self.discovery(loc)
            self.callbacks(cookie)
        self.sessions()
        print(f"\n{'FAILED' if self.failed else 'OK'}: {self.failed} check(s) failed")
        return 1 if self.failed else 0


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    ap.add_argument(
        "--app",
        required=True,
        help="DisplayCTL public URL, e.g. https://dispctl-nyc.example.com",
    )
    ap.add_argument(
        "--issuer", help="IdP issuer (default: derived from the authorize URL)"
    )
    ap.add_argument(
        "--cafile", help="CA bundle for the app (e.g. Caddy's internal root.crt)"
    )
    ap.add_argument(
        "--insecure-test",
        action="store_true",
        help="allow http IdP endpoints (local fakes only)",
    )
    a = ap.parse_args(argv)
    return Smoke(a.app, a.cafile, a.issuer, a.insecure_test).run()


if __name__ == "__main__":
    sys.exit(main())
