"""Okta / OIDC sign-in, stdlib only: authorization code + PKCE (S256), confidential client.

ID token signatures are not checked: the token comes straight from the token endpoint over
verified TLS to a confidential client (OIDC Core 3.1.3.7). IT Security must sign this off;
the fallback is JWKS verification behind `_claims()` as an optional extra.
"""

import base64
import hashlib
import hmac
import json
import os
import re
import secrets
import ssl
import time
import urllib.error
import urllib.request
from urllib.parse import quote, urlencode, urlsplit

ROLES = ("viewer", "operator", "admin")
STATE_TTL_S = 600
SESSION_S = 8 * 3600
SKEW_S = 300
HTTP_TIMEOUT_S = 10


class AuthError(Exception):
    """Sign-in failed. The message is safe to log: never a code, token or secret."""


class NotInGroup(AuthError):
    def __init__(self, email):
        super().__init__("signed-in user is not in any DisplayCTL group")
        self.email = email


def _b64(b):
    return base64.urlsafe_b64encode(b).rstrip(b"=").decode()


def _unb64(s):
    return base64.urlsafe_b64decode(s + "=" * (-len(s) % 4))


def _key(secret, purpose):
    return hmac.new(secret.encode(), purpose.encode(), hashlib.sha256).digest()


def sign(secret, purpose, payload, ttl):
    body = _b64(json.dumps({**payload, "exp": int(time.time()) + ttl}).encode())
    sig = _b64(hmac.new(_key(secret, purpose), body.encode(), hashlib.sha256).digest())
    return f"{body}.{sig}"


def unsign(secret, purpose, tok, ttl=None):
    """Payload dict if `tok` was signed for `purpose` and has not expired, else None."""
    try:
        body, sig = tok.split(".")
        good = _b64(
            hmac.new(_key(secret, purpose), body.encode(), hashlib.sha256).digest()
        )
        if not hmac.compare_digest(sig, good):
            return None
        d = json.loads(_unb64(body))
        if not isinstance(d, dict) or int(d["exp"]) <= time.time():
            return None
        return d
    except Exception:
        return None


def make_session(secret, who, ttl=SESSION_S):
    keep = {k: who.get(k, "") for k in ("sub", "email", "name", "role")}
    return sign(secret, "session", {**keep, "iat": int(time.time())}, ttl)


def read_session(secret, tok):
    d = unsign(secret, "session", tok or "")
    return d if d and d.get("role") in ROLES else None


def role_at_least(role, need):
    return role in ROLES and ROLES.index(role) >= ROLES.index(need)


def role_for(groups, role_groups):
    have = set(groups or [])
    for role in reversed(ROLES):
        if have & set(role_groups.get(role, [])):
            return role
    return None


def _insecure_ok():
    return os.environ.get("DPS_OIDC_INSECURE_TEST") == "1"


class Provider:
    def __init__(self, settings):
        self.s = settings
        self.issuer = settings["issuer"].rstrip("/")
        self._disco = None
        self._ctx = ssl.create_default_context()

    # -- HTTP
    def _open(self, req):
        url = req if isinstance(req, str) else req.full_url
        if urlsplit(url).scheme not in (
            "https",
            "http",
        ):  # http only reaches here for loopback tests
            raise AuthError("identity provider URLs must be https")
        # issuer and endpoints are validated https (http only under DPS_OIDC_INSECURE_TEST)
        return urllib.request.urlopen(  # nosec B310
            req, timeout=HTTP_TIMEOUT_S, context=self._ctx
        )

    def _https(self, url, what):
        if urlsplit(url or "").scheme != "https" and not _insecure_ok():
            raise AuthError(f"{what} must use https")

    # -- discovery
    def discover(self):
        if self._disco:
            return self._disco
        self._https(self.issuer, "issuer")
        url = self.issuer + "/.well-known/openid-configuration"
        try:
            with self._open(url) as r:
                d = json.loads(r.read().decode())
        except (urllib.error.URLError, OSError, ValueError) as e:
            raise AuthError(f"OIDC discovery failed for {self.issuer}: {e}") from None
        if str(d.get("issuer", "")).rstrip("/") != self.issuer:
            raise AuthError("discovery issuer does not match the configured issuer")
        for k in ("authorization_endpoint", "token_endpoint"):
            if not d.get(k):
                raise AuthError(f"discovery has no {k}")
            self._https(d[k], k)
        if "S256" not in (d.get("code_challenge_methods_supported") or []):
            raise AuthError("identity provider does not support PKCE S256")
        self._disco = d
        return d

    # -- login
    def login_redirect(self):
        """(authorize URL, value for the short-lived signed state cookie)."""
        d = self.discover()
        state, nonce = secrets.token_urlsafe(24), secrets.token_urlsafe(24)
        verifier = secrets.token_urlsafe(48)
        challenge = _b64(hashlib.sha256(verifier.encode()).digest())
        q = {
            "response_type": "code",
            "client_id": self.s["client_id"],
            "redirect_uri": self.s["redirect_uri"],
            "scope": " ".join(self.s["scopes"]),
            "state": state,
            "nonce": nonce,
            "code_challenge": challenge,
            "code_challenge_method": "S256",
        }
        cookie = sign(
            self.s["session_secret"],
            "oidc-state",
            {"state": state, "nonce": nonce, "verifier": verifier},
            STATE_TTL_S,
        )
        return d["authorization_endpoint"] + "?" + urlencode(q), cookie

    def complete(self, state_cookie, query):
        """Finish the callback. Returns {sub, email, name, role}; raises AuthError / NotInGroup."""
        st = unsign(self.s["session_secret"], "oidc-state", state_cookie or "")
        if not st:
            raise AuthError("sign-in state missing or expired; start again")
        if query.get("error"):
            err = re.sub(r"[^a-z_]", "", str(query["error"]).lower())[:40]
            raise AuthError(f"identity provider returned {err or 'an error'}")
        if not hmac.compare_digest(str(query.get("state", "")), st["state"]):
            raise AuthError("sign-in state does not match; start again")
        code = query.get("code")
        if not code:
            raise AuthError("callback has no code")
        tokens = self._token(code, st["verifier"])
        if not isinstance(tokens, dict):
            raise AuthError("token response is not a JSON object")
        c = self._claims(tokens.get("id_token", ""), st["nonce"])
        role = role_for(c.get("groups"), self.s["role_groups"])
        who = {
            "sub": str(c.get("sub", "")),
            "email": str(c.get("email") or c.get("preferred_username") or ""),
            "name": str(c.get("name") or ""),
            "role": role,
        }
        if not role:
            raise NotInGroup(who["email"])
        return who

    def _token(self, code, verifier):
        d = self.discover()
        body = urlencode(
            {
                "grant_type": "authorization_code",
                "code": code,
                "redirect_uri": self.s["redirect_uri"],
                "code_verifier": verifier,
            }
        ).encode()
        basic = base64.b64encode(
            f"{quote(self.s['client_id'], safe='')}:{quote(self.s['client_secret'], safe='')}".encode()
        ).decode()
        req = urllib.request.Request(
            d["token_endpoint"],
            data=body,
            headers={
                "Authorization": "Basic " + basic,
                "Content-Type": "application/x-www-form-urlencoded",
                "Accept": "application/json",
            },
        )
        try:
            with self._open(req) as r:
                return json.loads(r.read().decode())
        except urllib.error.HTTPError as e:
            try:
                err = str(json.loads(e.read().decode()).get("error", ""))
            except Exception:
                err = ""
            err = re.sub(r"[^a-z_]", "", err.lower())[:40]
            raise AuthError(
                f"token exchange failed: HTTP {e.code} {err}".strip()
            ) from None
        except (urllib.error.URLError, OSError, ValueError) as e:
            raise AuthError(f"token exchange failed: {e}") from None

    def _claims(self, id_token, nonce):
        try:
            c = json.loads(_unb64(id_token.split(".")[1]))
        except Exception:
            raise AuthError("token response has no usable id_token") from None
        if not isinstance(c, dict):
            raise AuthError("id_token payload is not a JSON object")
        now = time.time()
        if str(c.get("iss", "")).rstrip("/") != self.issuer:
            raise AuthError("id_token iss does not match the issuer")
        aud = c.get("aud")
        auds = aud if isinstance(aud, list) else [aud]
        cid = self.s["client_id"]
        if cid not in auds:
            raise AuthError("id_token aud is not this client")
        if (len(auds) > 1 or "azp" in c) and c.get("azp") != cid:
            raise AuthError("id_token azp is not this client")
        try:
            exp, iat = float(c["exp"]), float(c.get("iat", now))
        except (KeyError, TypeError, ValueError):
            raise AuthError("id_token has no valid exp") from None
        if exp <= now:
            raise AuthError("id_token expired")
        if iat > now + SKEW_S:
            raise AuthError("id_token iat is in the future (check the clock)")
        if not hmac.compare_digest(str(c.get("nonce", "")), nonce):
            raise AuthError("id_token nonce does not match")
        return c

    # -- logout
    def logout_url(self, post_logout_redirect):
        """Okta's end-session URL, or None if the provider has none. # VERIFY at rung 4: Okta may need id_token_hint."""
        try:
            end = self.discover().get("end_session_endpoint")
        except AuthError:
            return None
        if not end:
            return None
        q = {
            "client_id": self.s["client_id"],
            "post_logout_redirect_uri": post_logout_redirect,
        }
        return end + "?" + urlencode(q)
