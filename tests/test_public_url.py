"""web.public_url: the one origin users, cookies and (later) the Okta redirect URI agree on."""

import argparse
import http.client
import io
import json
import os
import shutil
import socket
import tempfile
import threading
import unittest
from contextlib import redirect_stdout
from pathlib import Path
from unittest import mock

from dps import cli, config as C, service as S, web

try:
    from tests.oidc_fake import FakeOIDC
except ImportError:  # unittest discover -s tests
    from oidc_fake import FakeOIDC


class PublicUrlConfigTests(unittest.TestCase):
    def test_default_is_empty(self):
        self.assertEqual(C.default_config()["web"]["public_url"], "")

    def test_validate_accepts_https_origins(self):
        for url in ("", "https://dispctl-nyc.example.com", "https://10.1.2.3:8443"):
            cfg = C.default_config()
            cfg["web"]["public_url"] = url
            C.validate(cfg)

    def test_validate_allows_plain_http_only_for_loopback(self):
        cfg = C.default_config()
        cfg["web"]["public_url"] = "http://localhost:8000"
        C.validate(cfg)
        cfg["web"]["public_url"] = "http://dispctl.example.com"
        with self.assertRaisesRegex(ValueError, "public_url"):
            C.validate(cfg)

    def test_validate_rejects_paths_queries_and_garbage(self):
        for url in (
            "https://h.example.com/dps",
            "https://h.example.com/?x=1",
            "https://h.example.com#f",
            "dispctl.example.com",
            "ftp://h.example.com",
            "https://",
            "https://user@h.example.com",
        ):
            cfg = C.default_config()
            cfg["web"]["public_url"] = url
            with self.assertRaisesRegex(ValueError, "public_url", msg=url):
                C.validate(cfg)

    def test_trailing_slash_is_normalized(self):
        self.assertEqual(
            C.normalize_public_url("https://H.example.com/"), "https://h.example.com"
        )

    def test_env_override_wins_and_is_not_saved(self):
        tmp = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, tmp, True)
        p = tmp / "config.json"
        C.save(p, C.default_config())
        with mock.patch.dict(os.environ, {"DPS_PUBLIC_URL": "https://env.example.com"}):
            cfg = C.load(p)
            self.assertEqual(C.public_url(cfg), "https://env.example.com")
            C.save(p, cfg)
        self.assertEqual(json.loads(p.read_text())["web"]["public_url"], "")

    def test_bad_env_override_fails_fast(self):
        cfg = C.default_config()
        with mock.patch.dict(os.environ, {"DPS_PUBLIC_URL": "http://evil.example.com"}):
            with self.assertRaisesRegex(ValueError, "DPS_PUBLIC_URL"):
                C.public_url(cfg)


class PublicUrlCliTests(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, self.tmp, True)
        self.p = self.tmp / "config.json"
        C.save(self.p, C.default_config())

    def run_cmd(self, url):
        out = io.StringIO()
        with redirect_stdout(out):
            cli.cmd_public_url(argparse.Namespace(config=str(self.p), url=url))
        return out.getvalue()

    def test_set_and_clear(self):
        self.run_cmd("https://dispctl-nyc.example.com/")
        self.assertEqual(
            C.load(self.p)["web"]["public_url"], "https://dispctl-nyc.example.com"
        )
        self.run_cmd("none")
        self.assertEqual(C.load(self.p)["web"]["public_url"], "")

    def test_show(self):
        self.run_cmd("https://dispctl-nyc.example.com")
        self.assertIn("https://dispctl-nyc.example.com", self.run_cmd(None))

    def test_rejects_bad_url(self):
        with self.assertRaises(SystemExit):
            self.run_cmd("http://dispctl.example.com")
        self.assertEqual(C.load(self.p)["web"]["public_url"], "")

    def test_check_config_reports_public_url(self):
        self.run_cmd("https://dispctl-nyc.example.com")
        out = io.StringIO()
        with redirect_stdout(out):
            cli.cmd_check(argparse.Namespace(config=str(self.p)))
        self.assertIn("public URL https://dispctl-nyc.example.com", out.getvalue())


class PublicUrlWebTests(unittest.TestCase):
    def start(self, public_url):
        tmp = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, tmp, True)
        p = tmp / "c.json"
        cfg = C.default_config()
        cfg["web"]["public_url"] = public_url
        env = mock.patch.dict(os.environ, {"DPS_OIDC_INSECURE_TEST": "1"})
        env.start()
        self.addCleanup(env.stop)
        fake = FakeOIDC()
        self.addCleanup(fake.close)
        cfg["auth"]["oidc"].update(issuer=fake.issuer, client_id=fake.client_id)
        if not public_url:
            cfg["auth"]["oidc"]["redirect_uri"] = "http://127.0.0.1/auth/callback"
        C.save(p, cfg)
        C.save_secrets(
            p, {"oidc_client_secret": fake.client_secret, "session_secret": "k" * 64}
        )
        svc = S.Service(p)
        with socket.socket() as t:
            t.bind(("127.0.0.1", 0))
            self.port = t.getsockname()[1]
        srv = web.serve(svc, "127.0.0.1", self.port)
        threading.Thread(target=srv.serve_forever, daemon=True).start()
        self.addCleanup(srv.server_close)
        self.addCleanup(srv.shutdown)

    def req(self, method, path, headers=None, body=None):
        c = http.client.HTTPConnection("127.0.0.1", self.port)
        c.request(method, path, body, headers or {})
        r = c.getresponse()
        r.read()
        c.close()
        return r

    def login(self, headers=None):
        """Start sign-in; its state cookie carries the same Secure rule as the session."""
        return self.req("GET", "/auth/login", {**(headers or {})})

    def test_https_public_url_forces_secure_cookie(self):
        self.start("https://dispctl-nyc.example.com")
        ck = self.login({"Host": "dispctl-nyc.example.com"}).getheader("Set-Cookie")
        self.assertIn("Secure", ck)

    def test_no_public_url_keeps_proxy_proto_behavior(self):
        self.start("")
        self.assertNotIn("Secure", self.login().getheader("Set-Cookie"))
        ck = self.login({"X-Forwarded-Proto": "https"}).getheader("Set-Cookie")
        self.assertIn("Secure", ck)

    def test_root_on_other_host_redirects_to_public_url(self):
        self.start("https://dispctl-nyc.example.com")
        r = self.req("GET", "/", {"Host": "10.1.2.3"})
        self.assertEqual(r.status, 302)
        self.assertEqual(r.getheader("Location"), "https://dispctl-nyc.example.com/")

    def test_root_on_public_host_is_served(self):
        self.start("https://dispctl-nyc.example.com")
        self.assertEqual(
            self.req("GET", "/", {"Host": "dispctl-nyc.example.com"}).status, 200
        )
        self.assertEqual(
            self.req("GET", "/", {"Host": "DISPCTL-NYC.example.com"}).status, 200
        )

    def test_public_url_with_port_matches_host_with_port(self):
        self.start("https://10.1.2.3:8443")
        self.assertEqual(self.req("GET", "/", {"Host": "10.1.2.3:8443"}).status, 200)
        self.assertEqual(self.req("GET", "/", {"Host": "10.1.2.3"}).status, 302)

    def test_healthz_and_api_are_never_redirected(self):
        self.start("https://dispctl-nyc.example.com")
        self.assertEqual(self.req("GET", "/healthz", {"Host": "10.1.2.3"}).status, 200)
        self.assertEqual(
            self.req("GET", "/api/state", {"Host": "10.1.2.3"}).status, 401
        )

    def test_no_public_url_never_redirects(self):
        self.start("")
        self.assertEqual(self.req("GET", "/", {"Host": "anything"}).status, 200)


if __name__ == "__main__":
    unittest.main()
