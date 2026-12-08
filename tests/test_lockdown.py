"""Unauthenticated surface: minimal /healthz, security headers + CSP, Origin checks, callback limit."""

import base64
import hashlib
import http.server
import json
import re
import threading
import unittest
from unittest import mock

from dps import config as C, service as S, web

try:
    from tests.support import ROOT, Browser, ServerBase
except ImportError:  # unittest discover -s tests
    from support import ROOT, Browser, ServerBase

UI = (ROOT / "dps" / "ui.html").read_text()


class HealthzTests(ServerBase):
    def test_exposes_only_ok_and_identifies_the_service(self):
        r = self.b.req("GET", "/healthz")
        self.assertEqual(r.status, 200)
        self.assertEqual(json.loads(r.body), {"ok": True})
        self.assertEqual(r.getheader("X-DPS-Service"), "dispctl")

    def test_stale_scheduler_is_503(self):
        self.svc.clock = lambda: 1_000.0
        self.svc.last_tick_at = 1_000.0 - 3 * S.TICK_S - 1
        r = self.b.req("GET", "/healthz")
        self.assertEqual(r.status, 503)
        self.assertEqual(json.loads(r.body), {"ok": False})

    def test_fresh_tick_is_ok(self):
        self.svc.tick()
        self.assertEqual(self.b.req("GET", "/healthz").status, 200)

    def test_state_still_has_last_tick_for_signed_in_users(self):
        self.svc.tick()
        self.sign_in()
        self.assertTrue(self.b.json("GET", "/api/state")[1]["last_tick"])

    def test_is_dps_uses_the_header(self):
        self.assertTrue(C.is_dps(self.port))

    def test_is_dps_rejects_lookalikes(self):
        class H(http.server.BaseHTTPRequestHandler):
            def do_GET(self):
                b = json.dumps({"ok": True, "last_tick": "x"}).encode()
                self.send_response(200)
                self.send_header("Content-Length", str(len(b)))
                self.end_headers()
                self.wfile.write(b)

            def log_message(self, *a):
                pass

        srv = http.server.HTTPServer(("127.0.0.1", 0), H)
        threading.Thread(
            target=srv.serve_forever, kwargs={"poll_interval": 0.02}, daemon=True
        ).start()
        self.addCleanup(srv.server_close)
        self.addCleanup(srv.shutdown)
        self.assertFalse(C.is_dps(srv.server_address[1]))


class HeaderTests(ServerBase):
    def check(self, r, https=False):
        csp = r.getheader("Content-Security-Policy") or ""
        for part in (
            "default-src 'self'",
            "frame-ancestors 'none'",
            "form-action 'self'",
            "base-uri 'none'",
            "object-src 'none'",
        ):
            self.assertIn(part, csp)
        self.assertEqual(r.getheader("X-Content-Type-Options"), "nosniff")
        self.assertEqual(r.getheader("Referrer-Policy"), "no-referrer")
        self.assertEqual(bool(r.getheader("Strict-Transport-Security")), https)

    def test_every_kind_of_response_carries_headers(self):
        host = {"Host": f"127.0.0.1:{self.port}"}
        for method, path in (
            ("GET", "/"),
            ("GET", "/healthz"),
            ("GET", "/api/state"),
            ("GET", "/nope"),
        ):
            self.check(self.b.req(method, path, headers=host))
        self.check(self.b.req("GET", "/auth/login"))

    def test_hsts_only_over_https(self):
        r = self.b.req("GET", "/healthz", headers={"X-Forwarded-Proto": "https"})
        self.check(r, https=True)

    def test_csp_allows_exactly_the_ui_script(self):
        scripts = re.findall(r"<script>(.*?)</script>", UI, re.S)
        self.assertEqual(len(scripts), 1)
        want = base64.b64encode(hashlib.sha256(scripts[0].encode()).digest()).decode()
        r = self.b.req("GET", "/", headers={"Host": f"127.0.0.1:{self.port}"})
        csp = r.getheader("Content-Security-Policy")
        self.assertIn(f"script-src 'sha256-{want}'", csp)
        self.assertNotIn(
            "unsafe-inline' ;", csp.split("script-src", 1)[1].split(";")[0] + " ;"
        )

    def test_ui_has_no_inline_handlers_or_js_urls(self):
        self.assertIsNone(
            re.search(r"\son[a-z]+\s*=", UI), "inline event handler in ui.html"
        )
        self.assertNotIn("javascript:", UI)


class OriginTests(ServerBase):
    def setUp(self):
        super().setUp()
        self.sign_in()
        self.origin = f"http://127.0.0.1:{self.port}"

    def post(self, headers):
        return self.b.req("POST", "/api/automation", {"enabled": True}, headers).status

    def test_same_origin_ok(self):
        self.assertEqual(self.post({"Origin": self.origin}), 200)
        self.assertEqual(self.post({"Sec-Fetch-Site": "same-origin"}), 200)

    def test_foreign_origin_rejected(self):
        self.assertEqual(self.post({"Origin": "https://evil.example.com"}), 403)
        self.assertEqual(self.post({"Origin": "null"}), 403)

    def test_cross_site_fetch_rejected(self):
        self.assertEqual(self.post({"Sec-Fetch-Site": "cross-site"}), 403)
        self.assertEqual(self.post({"Sec-Fetch-Site": "same-site"}), 403)

    def test_non_browser_client_without_either_header_is_ok(self):
        self.assertEqual(self.post({}), 200)


class CallbackLimitTests(ServerBase):
    def test_callback_rate_limited_per_ip(self):
        h = {"X-Forwarded-For": "10.9.9.9"}
        codes = [
            self.b.req("GET", "/auth/callback?code=x&state=y", headers=h).status
            for _ in range(web.CALLBACK_LIMIT + 1)
        ]
        self.assertEqual(codes[:-1], [400] * web.CALLBACK_LIMIT)
        self.assertEqual(codes[-1], 429)
        other = self.b.req(
            "GET",
            "/auth/callback?code=x&state=y",
            headers={"X-Forwarded-For": "10.9.9.10"},
        )
        self.assertEqual(other.status, 400)

    def test_limit_resets_after_the_window(self):
        h = {"X-Forwarded-For": "10.9.9.11"}
        for _ in range(web.CALLBACK_LIMIT):
            self.b.req("GET", "/auth/callback?code=x&state=y", headers=h)
        with mock.patch.object(
            web.time, "time", return_value=web.time.time() + web.CALLBACK_WINDOW_S + 1
        ):
            self.assertEqual(
                self.b.req("GET", "/auth/callback?code=x&state=y", headers=h).status,
                400,
            )


class UnauthenticatedSurfaceTests(ServerBase):
    def test_only_four_paths_answer_without_a_session(self):
        for path in ("/nope", "/api/state", "/ui.html", "/static/x.js"):
            self.assertEqual(self.b.req("GET", path).status, 401, path)


if __name__ == "__main__":
    unittest.main()
