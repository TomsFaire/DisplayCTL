"""Installer pieces: oidc.json pre-seed import, install-https --hostname rendering, no PIN leftovers."""

import argparse
import io
import json
import os
import shutil
import stat
import subprocess
import tempfile
import unittest
from contextlib import redirect_stdout
from pathlib import Path
from unittest import mock

from dps import cli, config as C

ROOT = Path(__file__).resolve().parent.parent
MAC = ROOT / "deploy" / "macos"
OKTA = "https://faire.okta.com"


class ImportOidcTests(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, self.tmp, True)
        self.p = self.tmp / "config.json"
        C.save(self.p, C.default_config())
        self.seed = self.tmp / "oidc.json"
        env = {k: v for k, v in os.environ.items() if not k.startswith("DPS_")}
        patcher = mock.patch.dict(os.environ, env, clear=True)
        patcher.start()
        self.addCleanup(patcher.stop)

    def run_import(self):
        out = io.StringIO()
        with redirect_stdout(out):
            cli.cmd_import_oidc(
                argparse.Namespace(config=str(self.p), file=str(self.seed))
            )
        return out.getvalue()

    def write(self, **d):
        self.seed.write_text(json.dumps(d))

    def test_happy_path_imports_and_deletes_the_file(self):
        self.write(
            issuer=OKTA,
            client_id="0oa123",
            client_secret="TOPSECRET",
            public_url="https://dispctl-nyc.example.com",
        )
        out = self.run_import()
        self.assertNotIn("TOPSECRET", out)
        self.assertIn("https://dispctl-nyc.example.com/auth/callback", out)
        self.assertFalse(self.seed.exists())
        cfg = C.load(self.p)
        self.assertEqual(cfg["auth"]["oidc"]["issuer"], OKTA)
        self.assertEqual(cfg["web"]["public_url"], "https://dispctl-nyc.example.com")
        sec = C.load_secrets(self.p)
        self.assertEqual(sec["oidc_client_secret"], "TOPSECRET")
        self.assertGreaterEqual(len(sec["session_secret"]), 64)
        self.assertIsNotNone(C.oidc_settings(cfg, sec))
        self.assertNotIn("TOPSECRET", self.p.read_text())

    def test_missing_secret_keeps_file_and_config(self):
        self.write(issuer=OKTA, client_id="0oa123", public_url="https://h.example.com")
        with self.assertRaises(SystemExit):
            self.run_import()
        self.assertTrue(self.seed.exists())
        self.assertEqual(C.load(self.p)["auth"]["oidc"]["issuer"], "")
        self.assertEqual(C.load_secrets(self.p), {})

    def test_invalid_values_keep_file_and_config(self):
        self.write(issuer="http://evil.example.com", client_id="x", client_secret="s")
        with self.assertRaises(SystemExit):
            self.run_import()
        self.assertTrue(self.seed.exists())
        self.assertEqual(C.load(self.p)["auth"]["oidc"]["issuer"], "")

    def test_unknown_keys_are_rejected(self):
        self.write(issuer=OKTA, client_id="x", client_secret="s", pin="1234")
        with self.assertRaises(SystemExit):
            self.run_import()
        self.assertTrue(self.seed.exists())

    def test_existing_session_secret_is_kept(self):
        C.save_secrets(self.p, {"session_secret": "z" * 64})
        self.write(
            issuer=OKTA,
            client_id="x",
            client_secret="s",
            public_url="https://h.example.com",
        )
        self.run_import()
        self.assertEqual(C.load_secrets(self.p)["session_secret"], "z" * 64)


class InstallHttpsRenderTests(unittest.TestCase):
    def render(self, *args):
        env = {**os.environ, "DPS_RENDER_ONLY": "1", "DPS_RENDER_PORT": "8001"}
        return subprocess.run(
            ["bash", str(MAC / "install-https.sh"), *args],
            env=env,
            capture_output=True,
            text=True,
            timeout=20,
        )

    def test_hostname_and_ip_sites(self):
        r = self.render("--hostname", "dispctl-nyc.example.com", "10.1.2.3")
        self.assertEqual(r.returncode, 0, r.stderr)
        first = [l for l in r.stdout.splitlines() if l.startswith("https://")][0]
        self.assertIn("https://dispctl-nyc.example.com", first)
        self.assertIn("https://10.1.2.3", first)
        self.assertIn("reverse_proxy 127.0.0.1:8001", r.stdout)

    def test_without_hostname_keeps_ip_only(self):
        r = self.render("10.1.2.3")
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertIn("https://10.1.2.3, https://localhost", r.stdout)

    def test_bad_hostname_rejected(self):
        r = self.render("--hostname", "bad host;rm", "10.1.2.3")
        self.assertNotEqual(r.returncode, 0)

    def test_sets_public_url_and_prints_redirect(self):
        text = (MAC / "install-https.sh").read_text()
        self.assertIn('dps public-url "https://$HOST"', text)
        self.assertIn("/auth/callback", text)


class ScriptTests(unittest.TestCase):
    SCRIPTS = [
        MAC / "install.sh",
        MAC / "install-https.sh",
        MAC / "uninstall.sh",
        MAC / "build-pkg.sh",
        MAC / "pkg" / "scripts" / "postinstall",
        ROOT / "deploy" / "linux" / "install.sh",
    ]

    def test_scripts_parse(self):
        for s in self.SCRIPTS:
            r = subprocess.run(["bash", "-n", str(s)], capture_output=True, text=True)
            self.assertEqual(r.returncode, 0, f"{s}: {r.stderr}")

    def test_no_pin_left_in_installers_or_docs(self):
        files = self.SCRIPTS + [
            MAC / "pkg" / "resources" / "conclusion.html",
            ROOT / "README.md",
        ]
        for f in files:
            text = f.read_text()
            self.assertNotIn("set-pin", text, f)
            self.assertNotIn("PIN set", text, f)

    def test_postinstall_imports_preseed_and_secures_secrets(self):
        text = (MAC / "pkg" / "scripts" / "postinstall").read_text()
        self.assertIn("import-oidc", text)
        self.assertIn('chmod 600 "$CONF/secrets.json"', text)
        self.assertIn(
            "set-oidc", text
        )  # tells the admin what to run when not configured

    def test_postinstall_is_executable(self):
        mode = (MAC / "pkg" / "scripts" / "postinstall").stat().st_mode
        self.assertTrue(mode & stat.S_IXUSR)


if __name__ == "__main__":
    unittest.main()
