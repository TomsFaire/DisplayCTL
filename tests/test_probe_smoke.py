"""dps check-config --probe-oidc, and tools/oidc_smoke.py against a running server."""

import argparse
import email.utils
import importlib.util
import io
import time
import unittest
from contextlib import redirect_stdout
from unittest import mock

from dps import cli, config as C

try:
    from tests.support import ROOT, ServerBase
except ImportError:  # unittest discover -s tests
    from support import ROOT, ServerBase


def load_smoke():
    spec = importlib.util.spec_from_file_location(
        "oidc_smoke", ROOT / "tools" / "oidc_smoke.py"
    )
    m = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(m)
    return m


class ProbeTests(ServerBase):
    def probe(self):
        out = io.StringIO()
        with redirect_stdout(out):
            try:
                cli.cmd_check(
                    argparse.Namespace(config=str(self.cfg_path), probe_oidc=True)
                )
                code = 0
            except SystemExit as e:
                code = e.code
        return code, out.getvalue()

    def test_reachable_provider(self):
        code, out = self.probe()
        self.assertEqual(code, 0, out)
        self.assertIn("auth: oidc", out)
        self.assertIn("discovery OK", out)
        self.assertIn("clock OK", out)

    def test_unreachable_provider_fails(self):
        self.fake.close()
        code, out = self.probe()
        self.assertNotEqual(code, 0)
        self.assertIn("discovery FAILED", out)

    def test_issuer_mismatch_fails(self):
        self.fake.discovery_overrides = {"issuer": "https://evil.example.com"}
        code, out = self.probe()
        self.assertNotEqual(code, 0)
        self.assertIn("issuer", out)

    def test_clock_skew_warns_and_fails(self):
        skewed = email.utils.formatdate(time.time() + 600, usegmt=True)
        with mock.patch.object(cli, "_server_date", return_value=skewed):
            code, out = self.probe()
        self.assertNotEqual(code, 0)
        self.assertIn("clock is off by", out)

    def test_not_configured_fails(self):
        cfg = C.load(self.cfg_path)
        cfg["auth"]["oidc"].update(issuer="", client_id="")
        C.save(self.cfg_path, cfg)
        code, out = self.probe()
        self.assertNotEqual(code, 0)


class DeriveIssuerTests(unittest.TestCase):
    def test_okta_shapes(self):
        d = load_smoke().derive_issuer
        self.assertEqual(
            d("https://faire.okta.com/oauth2/v1/authorize?x=1"),
            "https://faire.okta.com",
        )
        self.assertEqual(
            d("https://faire.okta.com/oauth2/default/v1/authorize"),
            "https://faire.okta.com/oauth2/default",
        )
        self.assertEqual(d("http://127.0.0.1:5000/authorize"), "http://127.0.0.1:5000")
        self.assertEqual(
            d("https://kc.example.com/realms/test/protocol/openid-connect/auth"),
            "https://kc.example.com/realms/test",
        )


class SmokeTests(ServerBase):
    def run_smoke(self):
        smoke = load_smoke()
        out = io.StringIO()
        with redirect_stdout(out):
            code = smoke.main(
                ["--app", f"http://127.0.0.1:{self.port}", "--insecure-test"]
            )
        return code, out.getvalue()

    def test_passes_against_a_correct_server(self):
        code, out = self.run_smoke()
        self.assertEqual(code, 0, out)
        self.assertNotIn("FAIL", out)
        for check in (
            "discovery",
            "S256",
            "state cookie",
            "bad state",
            "forged session",
            "healthz",
            "headers",
        ):
            self.assertIn(check, out)

    def test_fails_when_the_app_leaks_healthz_details(self):
        from dps import web

        real = web.make_handler

        def leaky(svc):
            H = real(svc)
            orig = H._dispatch

            def _dispatch(self, method):
                if self.path == "/healthz":
                    return self._send(
                        200,
                        {"ok": True, "last_tick": "x"},
                        headers=[("X-DPS-Service", "dispctl")],
                    )
                return orig(self, method)

            H._dispatch = _dispatch
            return H

        # restart the server with the leaky handler
        self.doCleanups()
        with mock.patch.object(web, "make_handler", leaky):
            ServerBase.setUp(self)
        code, out = self.run_smoke()
        self.assertNotEqual(code, 0)
        self.assertIn("FAIL healthz", out)


if __name__ == "__main__":
    unittest.main()
