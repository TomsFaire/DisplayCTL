"""A tiny OIDC provider on loopback for tests: discovery, authorize (PKCE), token, logout.

Not a test module (no test_ prefix). Tests set `fake.claims` / `fake.groups` before signing in,
and can tamper with what the token endpoint returns via `fake.overrides`.
"""

import base64
import hashlib
import json
import secrets
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlencode, urlsplit


def b64url(b):
    return base64.urlsafe_b64encode(b).rstrip(b"=").decode()


def make_jwt(claims):
    head = b64url(json.dumps({"alg": "RS256", "kid": "fake"}).encode())
    body = b64url(json.dumps(claims).encode())
    return f"{head}.{body}.{b64url(b'not-a-real-signature')}"


class FakeOIDC:
    def __init__(self, client_id="dispctl-test", client_secret="s3cret"):
        self.client_id, self.client_secret = client_id, client_secret
        self.email, self.groups = "pat@example.com", ["dispctl-admins"]
        self.overrides = {}  # extra/changed ID-token claims
        self.discovery_overrides = {}
        self.codes = {}  # code -> dict(challenge, nonce, redirect_uri, used)
        self.token_requests = []
        fake = self

        class H(BaseHTTPRequestHandler):
            def log_message(self, *a):
                pass

            def _json(self, code, obj):
                b = json.dumps(obj).encode()
                self.send_response(code)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(b)))
                self.end_headers()
                self.wfile.write(b)

            def do_GET(self):
                u = urlsplit(self.path)
                q = {k: v[0] for k, v in parse_qs(u.query).items()}
                if u.path == "/.well-known/openid-configuration":
                    return self._json(200, fake.discovery())
                if u.path == "/authorize":
                    code = secrets.token_urlsafe(16)
                    fake.codes[code] = {
                        "challenge": q.get("code_challenge"),
                        "method": q.get("code_challenge_method"),
                        "nonce": q.get("nonce"),
                        "redirect_uri": q.get("redirect_uri"),
                        "client_id": q.get("client_id"),
                        "used": False,
                    }
                    fake.last_authorize = q
                    loc = (
                        q["redirect_uri"]
                        + "?"
                        + urlencode({"code": code, "state": q.get("state", "")})
                    )
                    self.send_response(302)
                    self.send_header("Location", loc)
                    self.end_headers()
                    return
                if u.path == "/logout" and q.get("post_logout_redirect_uri"):
                    self.send_response(302)
                    self.send_header("Location", q["post_logout_redirect_uri"])
                    self.end_headers()
                    return
                self._json(404, {"error": "not_found"})

            def do_POST(self):
                n = int(self.headers.get("Content-Length") or 0)
                form = {
                    k: v[0] for k, v in parse_qs(self.rfile.read(n).decode()).items()
                }
                fake.token_requests.append(
                    {"form": form, "auth": self.headers.get("Authorization", "")}
                )
                if urlsplit(self.path).path != "/token":
                    return self._json(404, {"error": "not_found"})
                want = (
                    "Basic "
                    + base64.b64encode(
                        f"{fake.client_id}:{fake.client_secret}".encode()
                    ).decode()
                )
                if self.headers.get("Authorization") != want:
                    return self._json(401, {"error": "invalid_client"})
                c = fake.codes.get(form.get("code"))
                if not c or c["used"] or form.get("redirect_uri") != c["redirect_uri"]:
                    return self._json(400, {"error": "invalid_grant"})
                c["used"] = True
                verifier = form.get("code_verifier", "")
                if (
                    c["method"] != "S256"
                    or b64url(hashlib.sha256(verifier.encode()).digest())
                    != c["challenge"]
                ):
                    return self._json(400, {"error": "invalid_grant", "why": "pkce"})
                now = int(time.time())
                claims = {
                    "iss": fake.issuer,
                    "sub": "00u" + fake.email.split("@")[0],
                    "aud": fake.client_id,
                    "iat": now,
                    "exp": now + 3600,
                    "nonce": c["nonce"],
                    "email": fake.email,
                    "name": "Pat Example",
                    "groups": fake.groups,
                }
                claims.update(fake.overrides)
                claims = {k: v for k, v in claims.items() if v is not None}
                return self._json(
                    200,
                    {
                        "token_type": "Bearer",
                        "access_token": "at-" + secrets.token_hex(8),
                        "id_token": make_jwt(claims),
                        "expires_in": 3600,
                    },
                )

        self.srv = ThreadingHTTPServer(("127.0.0.1", 0), H)
        self.issuer = f"http://127.0.0.1:{self.srv.server_address[1]}"
        threading.Thread(
            target=self.srv.serve_forever, kwargs={"poll_interval": 0.02}, daemon=True
        ).start()

    def discovery(self):
        d = {
            "issuer": self.issuer,
            "authorization_endpoint": self.issuer + "/authorize",
            "token_endpoint": self.issuer + "/token",
            "end_session_endpoint": self.issuer + "/logout",
            "jwks_uri": self.issuer + "/keys",
            "response_types_supported": ["code"],
            "code_challenge_methods_supported": ["S256"],
            "scopes_supported": ["openid", "email", "profile", "groups"],
        }
        d.update(self.discovery_overrides)
        return d

    def close(self):
        self.srv.shutdown()
        self.srv.server_close()
