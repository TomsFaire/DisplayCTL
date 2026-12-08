"""dps.auth against a fake OIDC provider: PKCE login, callback checks, roles, sessions."""

import base64
import hashlib
import json
import os
import time
import unittest
import urllib.request
from unittest import mock
from urllib.parse import parse_qs, urlsplit

from dps import auth

try:
    from tests.oidc_fake import FakeOIDC
except ImportError:  # unittest discover -s tests
    from oidc_fake import FakeOIDC

SECRET = "k" * 64
REDIRECT = "http://127.0.0.1:9/auth/callback"


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *a, **k):
        return None


def follow(url):
    """GET the authorize URL and return the callback query the IdP redirects to."""
    opener = urllib.request.build_opener(NoRedirect)
    try:
        opener.open(url)
    except urllib.error.HTTPError as e:
        assert e.code == 302, e.code
        q = urlsplit(e.headers["Location"]).query
        return {k: v[0] for k, v in parse_qs(q).items()}
    raise AssertionError("no redirect")


class AuthTestBase(unittest.TestCase):
    def setUp(self):
        p = mock.patch.dict(os.environ, {"DPS_OIDC_INSECURE_TEST": "1"})
        p.start()
        self.addCleanup(p.stop)
        self.fake = FakeOIDC()
        self.addCleanup(self.fake.close)
        self.settings = {
            "issuer": self.fake.issuer,
            "client_id": self.fake.client_id,
            "client_secret": self.fake.client_secret,
            "redirect_uri": REDIRECT,
            "scopes": ["openid", "email", "profile", "groups"],
            "role_groups": {
                "admin": ["dispctl-admins"],
                "operator": ["dispctl-operators"],
                "viewer": ["dispctl-viewers"],
            },
            "session_secret": SECRET,
        }
        self.p = auth.Provider(self.settings)

    def sign_in(self, tamper_query=None):
        url, cookie = self.p.login_redirect()
        q = follow(url)
        if tamper_query:
            q.update(tamper_query)
        return self.p.complete(cookie, q)


class DiscoveryTests(AuthTestBase):
    def test_discovery_ok(self):
        d = self.p.discover()
        self.assertEqual(d["token_endpoint"], self.fake.issuer + "/token")

    def test_issuer_mismatch(self):
        self.fake.discovery_overrides = {"issuer": "https://evil.example.com"}
        with self.assertRaisesRegex(auth.AuthError, "issuer"):
            self.p.discover()

    def test_pkce_s256_required(self):
        self.fake.discovery_overrides = {"code_challenge_methods_supported": ["plain"]}
        with self.assertRaisesRegex(auth.AuthError, "S256"):
            self.p.discover()

    def test_missing_endpoint(self):
        self.fake.discovery_overrides = {"token_endpoint": None}
        with self.assertRaisesRegex(auth.AuthError, "token_endpoint"):
            self.p.discover()

    def test_https_endpoints_required_outside_tests(self):
        with mock.patch.dict(os.environ, {"DPS_OIDC_INSECURE_TEST": ""}):
            with self.assertRaisesRegex(auth.AuthError, "https"):
                auth.Provider(self.settings).discover()

    def test_unreachable(self):
        s = {**self.settings, "issuer": "http://127.0.0.1:1"}
        with self.assertRaisesRegex(auth.AuthError, "discovery"):
            auth.Provider(s).discover()


class LoginRedirectTests(AuthTestBase):
    def test_authorize_url_and_state_cookie(self):
        url, cookie = self.p.login_redirect()
        u = urlsplit(url)
        q = {k: v[0] for k, v in parse_qs(u.query).items()}
        self.assertEqual(u.path, "/authorize")
        self.assertEqual(q["response_type"], "code")
        self.assertEqual(q["client_id"], self.fake.client_id)
        self.assertEqual(q["redirect_uri"], REDIRECT)
        self.assertEqual(q["scope"], "openid email profile groups")
        self.assertEqual(q["code_challenge_method"], "S256")
        st = auth.unsign(SECRET, "oidc-state", cookie, auth.STATE_TTL_S)
        self.assertEqual(st["state"], q["state"])
        self.assertEqual(st["nonce"], q["nonce"])
        want = (
            base64.urlsafe_b64encode(hashlib.sha256(st["verifier"].encode()).digest())
            .rstrip(b"=")
            .decode()
        )
        self.assertEqual(q["code_challenge"], want)
        self.assertGreaterEqual(len(st["verifier"]), 43)

    def test_each_login_is_unique(self):
        a, b = self.p.login_redirect(), self.p.login_redirect()
        self.assertNotEqual(a[0], b[0])


class CallbackTests(AuthTestBase):
    def test_happy_path_admin(self):
        who = self.sign_in()
        self.assertEqual(who["email"], "pat@example.com")
        self.assertEqual(who["name"], "Pat Example")
        self.assertEqual(who["role"], "admin")
        self.assertTrue(who["sub"])
        req = self.fake.token_requests[-1]
        self.assertTrue(req["auth"].startswith("Basic "))
        self.assertEqual(req["form"]["grant_type"], "authorization_code")
        self.assertNotIn("client_secret", req["form"])

    def test_roles_from_groups(self):
        for groups, role in (
            (["dispctl-operators"], "operator"),
            (["dispctl-viewers"], "viewer"),
            (["dispctl-viewers", "dispctl-admins", "other"], "admin"),
        ):
            self.fake.groups = groups
            self.assertEqual(self.sign_in()["role"], role, groups)

    def test_no_group_is_denied(self):
        self.fake.groups = ["everyone"]
        with self.assertRaises(auth.NotInGroup) as cm:
            self.sign_in()
        self.assertEqual(cm.exception.email, "pat@example.com")
        self.fake.overrides = {"groups": None}
        with self.assertRaises(auth.NotInGroup):
            self.sign_in()

    def test_state_mismatch(self):
        with self.assertRaisesRegex(auth.AuthError, "state"):
            self.sign_in({"state": "forged"})

    def test_missing_or_tampered_state_cookie(self):
        url, cookie = self.p.login_redirect()
        q = follow(url)
        for bad in ("", "garbage", cookie[:-2] + "xx"):
            with self.assertRaisesRegex(auth.AuthError, "state"):
                self.p.complete(bad, q)

    def test_expired_state_cookie(self):
        url, cookie = self.p.login_redirect()
        q = follow(url)
        with mock.patch("time.time", return_value=time.time() + auth.STATE_TTL_S + 5):
            with self.assertRaisesRegex(auth.AuthError, "state"):
                self.p.complete(cookie, q)

    def test_idp_error_param(self):
        url, cookie = self.p.login_redirect()
        with self.assertRaisesRegex(auth.AuthError, "access_denied"):
            self.p.complete(cookie, {"error": "access_denied", "state": "x"})

    def test_nonce_mismatch(self):
        self.fake.overrides = {"nonce": "other"}
        with self.assertRaisesRegex(auth.AuthError, "nonce"):
            self.sign_in()

    def test_wrong_audience(self):
        self.fake.overrides = {"aud": "someone-else"}
        with self.assertRaisesRegex(auth.AuthError, "aud"):
            self.sign_in()

    def test_multi_audience_needs_azp(self):
        self.fake.overrides = {"aud": [self.fake.client_id, "other"]}
        with self.assertRaisesRegex(auth.AuthError, "azp"):
            self.sign_in()
        self.fake.overrides["azp"] = self.fake.client_id
        self.assertEqual(self.sign_in()["role"], "admin")

    def test_wrong_issuer_claim(self):
        self.fake.overrides = {"iss": "https://evil.example.com"}
        with self.assertRaisesRegex(auth.AuthError, "iss"):
            self.sign_in()

    def test_expired_token(self):
        self.fake.overrides = {"exp": int(time.time()) - 10}
        with self.assertRaisesRegex(auth.AuthError, "expired"):
            self.sign_in()

    def test_iat_from_the_future(self):
        self.fake.overrides = {"iat": int(time.time()) + auth.SKEW_S + 60}
        with self.assertRaisesRegex(auth.AuthError, "iat"):
            self.sign_in()

    def test_replayed_code(self):
        url, cookie = self.p.login_redirect()
        q = follow(url)
        self.p.complete(cookie, q)
        with self.assertRaisesRegex(auth.AuthError, "token"):
            self.p.complete(cookie, q)

    def test_wrong_client_secret(self):
        p = auth.Provider({**self.settings, "client_secret": "nope"})
        url, cookie = p.login_redirect()
        with self.assertRaisesRegex(auth.AuthError, "token"):
            p.complete(cookie, follow(url))

    def test_pkce_verifier_mismatch_is_rejected(self):
        url, _ = self.p.login_redirect()
        code = follow(url)["code"]
        with self.assertRaisesRegex(auth.AuthError, "token"):
            self.p._token(code, "wrong-verifier-" + "x" * 40)

    def test_errors_never_carry_the_code(self):
        url, cookie = self.p.login_redirect()
        q = follow(url)
        q["state"] = "forged"
        try:
            self.p.complete(cookie, q)
        except auth.AuthError as e:
            self.assertNotIn(q["code"], str(e))


class SessionTests(unittest.TestCase):
    who = {"sub": "00u1", "email": "pat@example.com", "name": "Pat", "role": "operator"}

    def test_round_trip(self):
        tok = auth.make_session(SECRET, self.who)
        got = auth.read_session(SECRET, tok)
        self.assertEqual({k: got[k] for k in self.who}, self.who)

    def test_tampered_or_wrong_key(self):
        tok = auth.make_session(SECRET, self.who)
        body, sig = tok.rsplit(".", 1)
        forged = (
            base64.urlsafe_b64encode(
                json.dumps({**self.who, "role": "admin", "exp": 9e9}).encode()
            )
            .rstrip(b"=")
            .decode()
        )
        self.assertIsNone(auth.read_session(SECRET, forged + "." + sig))
        self.assertIsNone(auth.read_session("z" * 64, tok))
        self.assertIsNone(auth.read_session(SECRET, "nonsense"))

    def test_expired(self):
        tok = auth.make_session(SECRET, self.who, ttl=1)
        with mock.patch("time.time", return_value=time.time() + 5):
            self.assertIsNone(auth.read_session(SECRET, tok))

    def test_state_cookie_is_not_a_session(self):
        tok = auth.sign(SECRET, "oidc-state", {**self.who}, 600)
        self.assertIsNone(auth.read_session(SECRET, tok))

    def test_role_order(self):
        self.assertTrue(auth.role_at_least("admin", "operator"))
        self.assertTrue(auth.role_at_least("viewer", "viewer"))
        self.assertFalse(auth.role_at_least("viewer", "operator"))
        self.assertFalse(auth.role_at_least("bogus", "viewer"))


class LogoutTests(AuthTestBase):
    def test_logout_url(self):
        u = urlsplit(self.p.logout_url("https://h.example.com/"))
        q = {k: v[0] for k, v in parse_qs(u.query).items()}
        self.assertEqual(u.path, "/logout")
        self.assertEqual(q["client_id"], self.fake.client_id)
        self.assertEqual(q["post_logout_redirect_uri"], "https://h.example.com/")

    def test_no_end_session_endpoint(self):
        self.fake.discovery_overrides = {"end_session_endpoint": None}
        self.assertIsNone(auth.Provider(self.settings).logout_url("https://h/"))


if __name__ == "__main__":
    unittest.main()
