"""Shared test helpers: a cookie-keeping client and a dps server signed in through FakeOIDC.

No test_ prefix and no test methods, so nothing here is collected twice.
"""

import http.client
import json
import os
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
