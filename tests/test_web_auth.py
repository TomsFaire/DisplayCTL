"""Web sign-in through a fake Okta: /auth/login, /auth/callback, sessions, role table, no PIN."""

import http.client
import json
import os
import re
import shutil
import socket
import tempfile
import threading
import unittest
import urllib.request
from http.cookies import SimpleCookie
from pathlib import Path
from unittest import mock
from urllib.parse import urlsplit

from dps import config as C, service as S, web

try:
    from tests.oidc_fake import FakeOIDC
except ImportError:  # unittest discover -s tests
    from oidc_fake import FakeOIDC

ROOT = Path(__file__).resolve().parent.parent


def free_port():
    with socket.socket() as t:
        t.bind(("127.0.0.1", 0))
        return t.getsockname()[1]


class Browser:
    """Minimal cookie-keeping client for the dps server (no redirects followed)."""

    def __init__(self, port):
        self.port, self.jar = port, {}

    def req(self, method, path, body=None, headers=None):
        h = dict(headers or {})
        if self.jar:
            h["Cookie"] = "; ".join(f"{k}={v}" for k, v in self.jar.items())
        if method == "POST":
            h.setdefault("X-DPS", "1")
            h.setdefault("Content-Type", "application/json")
        c = http.client.HTTPConnection("127.0.0.1", self.port)
        c.request(method, path, None if body is None else json.dumps(body), h)
        r = c.getresponse()
        r.body = r.read()
        c.close()
        for raw in r.headers.get_all("Set-Cookie") or []:
            sc = SimpleCookie(raw)
            for k, m in sc.items():
                if m.value == "" or m["max-age"] == "0":
                    self.jar.pop(k, None)
                else:
                    self.jar[k] = m.value
        return r

    def json(self, method, path, body=None, headers=None):
        r = self.req(method, path, body, headers)
        return r.status, json.loads(r.body or b"null")


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *a, **k):
        return None


def idp_redirect(url):
    try:
        urllib.request.build_opener(NoRedirect).open(url)
    except urllib.error.HTTPError as e:
        return e.headers["Location"]
    raise AssertionError("IdP did not redirect")


class ServerBase(unittest.TestCase):
    configure_oidc = True

    def setUp(self):
        env = {k: v for k, v in os.environ.items() if not k.startswith("DPS_")}
        env["DPS_OIDC_INSECURE_TEST"] = "1"
        p = mock.patch.dict(os.environ, env, clear=True)
        p.start()
        self.addCleanup(p.stop)
        self.tmp = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, self.tmp, True)
        self.fake = FakeOIDC()
        self.addCleanup(self.fake.close)
        self.port = free_port()
        self.cfg_path = self.tmp / "config.json"
        cfg = C.default_config()
        cfg["web"]["public_url"] = f"http://127.0.0.1:{self.port}"
        if self.configure_oidc:
            cfg["auth"]["oidc"].update(
                issuer=self.fake.issuer, client_id=self.fake.client_id
            )
            C.save_secrets(
                self.cfg_path,
                {
                    "oidc_client_secret": self.fake.client_secret,
                    "session_secret": "k" * 64,
                },
            )
        C.save(self.cfg_path, cfg)
        self.svc = S.Service(self.cfg_path)
        srv = web.serve(self.svc, "127.0.0.1", self.port)
        threading.Thread(
            target=srv.serve_forever, kwargs={"poll_interval": 0.02}, daemon=True
        ).start()
        self.addCleanup(srv.server_close)
        self.addCleanup(srv.shutdown)
        self.b = Browser(self.port)

    def sign_in(self, groups=("dispctl-admins",), b=None):
        b = b or self.b
        self.fake.groups = list(groups)
        r = b.req("GET", "/auth/login")
        self.assertEqual(r.status, 302)
        cb = urlsplit(idp_redirect(r.getheader("Location")))
        return b.req("GET", cb.path + "?" + cb.query)


class NotConfiguredTests(ServerBase):
    configure_oidc = False

    def test_root_shows_setup_page(self):
        r = self.b.req("GET", "/", headers={"Host": f"127.0.0.1:{self.port}"})
        self.assertEqual(r.status, 200)
        self.assertIn(b"Sign-in is not configured", r.body)
        self.assertIn(b"dps set-oidc", r.body)

    def test_api_is_unavailable(self):
        self.assertEqual(self.b.req("GET", "/api/state").status, 503)
        self.assertEqual(self.b.req("GET", "/auth/login").status, 503)

    def test_healthz_still_ok(self):
        self.assertEqual(self.b.req("GET", "/healthz").status, 200)

    def test_scheduler_still_runs(self):
        self.svc.tick()
        self.assertIsNotNone(self.svc.last_tick)


class SignInTests(ServerBase):
    def test_login_redirects_with_lax_state_cookie(self):
        r = self.b.req("GET", "/auth/login")
        self.assertEqual(r.status, 302)
        self.assertTrue(
            r.getheader("Location").startswith(self.fake.issuer + "/authorize?")
        )
        raw = r.getheader("Set-Cookie")
        self.assertIn("dps_oidc=", raw)
        for attr in ("HttpOnly", "SameSite=Lax", "Path=/auth", "Max-Age=600"):
            self.assertIn(attr, raw)

    def test_full_sign_in_then_state(self):
        r = self.sign_in()
        self.assertEqual(r.status, 302)
        self.assertEqual(r.getheader("Location"), "/")
        self.assertIn("dps", self.b.jar)
        self.assertNotIn("dps_oidc", self.b.jar)  # state cookie cleared
        raw = [c for c in r.headers.get_all("Set-Cookie") if c.startswith("dps=")][0]
        for attr in ("HttpOnly", "SameSite=Strict", "Path=/"):
            self.assertIn(attr, raw)
        st, body = self.b.json("GET", "/api/state")
        self.assertEqual(st, 200)
        self.assertEqual(
            body["me"],
            {"email": "pat@example.com", "name": "Pat Example", "role": "admin"},
        )

    def test_https_uses_host_prefixed_secure_cookie(self):
        self.fake.groups = ["dispctl-admins"]
        h = {"X-Forwarded-Proto": "https", "X-Forwarded-For": "10.0.0.5"}
        r = self.b.req("GET", "/auth/login", headers=h)
        self.assertIn("Secure", r.getheader("Set-Cookie"))
        cb = urlsplit(idp_redirect(r.getheader("Location")))
        r = self.b.req("GET", cb.path + "?" + cb.query, headers=h)
        raw = [
            c for c in r.headers.get_all("Set-Cookie") if c.startswith("__Host-dps=")
        ]
        self.assertTrue(raw, r.headers.get_all("Set-Cookie"))
        self.assertIn("Secure", raw[0])
        self.assertEqual(self.b.json("GET", "/api/state", headers=h)[0], 200)

    def test_no_group_gets_403_page_and_no_session(self):
        r = self.sign_in(groups=["everyone"])
        self.assertEqual(r.status, 403)
        self.assertIn(b"not in a DisplayCTL group", r.body)
        self.assertNotIn("dps", self.b.jar)
        self.assertTrue(
            any(e["action"] == "auth.denied" for e in self.svc.events), self.svc.events
        )

    def test_bad_state_gets_400_page_and_no_session(self):
        self.b.req("GET", "/auth/login")
        r = self.b.req("GET", "/auth/callback?code=abc&state=forged")
        self.assertEqual(r.status, 400)
        self.assertIn(b"Sign-in failed", r.body)
        self.assertNotIn(b"abc", r.body)
        self.assertNotIn("dps", self.b.jar)

    def test_idp_unreachable_is_a_clear_502(self):
        self.fake.close()
        r = self.b.req("GET", "/auth/login")
        self.assertEqual(r.status, 502)
        self.assertIn(b"identity provider", r.body)

    def test_unauthenticated_api_is_401(self):
        self.assertEqual(self.b.req("GET", "/api/state").status, 401)
        self.assertEqual(self.b.req("POST", "/api/automation", {}).status, 401)

    def test_forged_session_cookie_is_401(self):
        self.b.jar["dps"] = "eyJyb2xlIjoiYWRtaW4ifQ.forged"
        self.assertEqual(self.b.req("GET", "/api/state").status, 401)

    def test_root_serves_the_app_shell_without_login_form(self):
        r = self.b.req("GET", "/", headers={"Host": f"127.0.0.1:{self.port}"})
        self.assertEqual(r.status, 200)
        self.assertNotIn(b'id="pin"', r.body)
        self.assertIn(b"/auth/login", r.body)

    def test_logout_clears_session_and_returns_idp_logout(self):
        self.sign_in()
        st, body = self.b.json("POST", "/api/logout", {})
        self.assertEqual(st, 200)
        self.assertTrue(body["logout_url"].startswith(self.fake.issuer + "/logout?"))
        self.assertNotIn("dps", self.b.jar)
        self.assertEqual(self.b.req("GET", "/api/state").status, 401)

    def test_post_needs_csrf_header(self):
        self.sign_in()
        r = self.b.req("POST", "/api/automation", {"enabled": True}, {"X-DPS": "0"})
        self.assertEqual(r.status, 403)

    def test_pin_login_route_is_gone(self):
        # signed out: 401 before routing, like every other API path; signed in: no such route
        self.assertEqual(self.b.req("POST", "/api/login", {"pin": "1234"}).status, 401)
        self.sign_in()
        self.assertEqual(self.b.req("POST", "/api/login", {"pin": "1234"}).status, 404)

    def test_sign_in_is_audited_with_email(self):
        self.sign_in()
        e = [e for e in self.svc.events if e["action"] == "auth.login"]
        self.assertEqual(e[0]["actor"], "pat@example.com")


class RoleTableTests(ServerBase):
    def setUp(self):
        super().setUp()
        cfg = C.load(self.cfg_path)
        cfg["displays"].append(
            C.make_display(cfg, {"name": "Lobby", "ip": "127.0.0.1", "port": 1})
        )
        C.save(self.cfg_path, cfg)
        self.svc.maybe_reload()

    def status(self, role, method, path, body=None):
        b = Browser(self.port)
        self.sign_in(groups=[f"dispctl-{role}s"], b=b)
        return b.req(method, path, body).status

    def test_viewer(self):
        self.assertEqual(self.status("viewer", "GET", "/api/state"), 200)
        for path in (
            "/api/automation",
            "/api/displays/lobby/on",
            "/api/displays/lobby/status",
        ):
            self.assertEqual(
                self.status("viewer", "POST", path, {"enabled": True}), 403, path
            )

    def test_operator(self):
        self.assertEqual(
            self.status("operator", "POST", "/api/automation", {"enabled": True}), 200
        )
        from dps import drivers

        ok = drivers.Result(ok=True, power="OFF", verified=True)
        with mock.patch.object(drivers, "set_power", return_value=ok):
            self.assertEqual(
                self.status("operator", "POST", "/api/displays/lobby/off", {}), 200
            )
        for path in (
            "/api/schedule",
            "/api/displays",
            "/api/displays/lobby/delete",
            "/api/displays/lobby/update",
        ):
            self.assertEqual(self.status("operator", "POST", path, {}), 403, path)

    def test_admin(self):
        self.assertEqual(self.status("admin", "POST", "/api/schedule", {}), 200)
        self.assertEqual(
            self.status("admin", "POST", "/api/displays/lobby/delete", {}), 200
        )

    def test_unknown_api_route(self):
        self.assertEqual(self.b.req("GET", "/api/nope").status, 401)
        self.sign_in()
        self.assertEqual(self.b.req("GET", "/api/nope").status, 404)

    def test_every_route_has_a_role(self):
        for method, pattern, role in web.ROUTES:
            self.assertIn(role, ("viewer", "operator", "admin"), pattern)
        self.assertEqual(len(web.ROUTES), len({(m, p) for m, p, _ in web.ROUTES}))


class PinRemovedTests(unittest.TestCase):
    def test_legacy_pin_and_session_secret_are_dropped_on_save(self):
        tmp = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, tmp, True)
        p = tmp / "config.json"
        legacy = C.default_config()
        legacy["pin_hash"] = "scrypt$aa$bb"
        legacy["session_secret"] = "old"
        p.write_text(json.dumps(legacy))
        cfg = C.load(p)
        C.save(p, cfg)
        on_disk = json.loads(p.read_text())
        self.assertNotIn("pin_hash", on_disk)
        self.assertNotIn("session_secret", on_disk)

    def test_set_pin_command_is_gone(self):
        from dps import cli

        with self.assertRaises(SystemExit):
            with (
                mock.patch("sys.argv", ["dps", "set-pin", "1234"]),
                mock.patch("sys.stderr"),
            ):
                cli.main()

    def test_no_pin_code_left(self):
        for f in ("dps/config.py", "dps/web.py", "dps/cli.py", "dps/ui.html"):
            text = (ROOT / f).read_text()
            self.assertIsNone(
                re.search(r"pin_hash|check_pin|hash_pin|set-pin|/api/login", text), f
            )


if __name__ == "__main__":
    unittest.main()
