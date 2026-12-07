"""Regression tests for the Phase 2b security review findings."""

import argparse
import io
import json
import os
import re
import shutil
import stat
import tempfile
import unittest
from contextlib import redirect_stdout
from pathlib import Path
from unittest import mock
from urllib.parse import urlsplit

from dps import auth, cli, config as C, logs

try:
    from tests.support import ROOT, Browser, ServerBase, idp_redirect
except ImportError:  # unittest discover -s tests
    from support import ROOT, Browser, ServerBase, idp_redirect


class SecretsOwnershipTests(unittest.TestCase):
    """Finding 1: `sudo dps set-oidc-secret` must not leave a root-only secrets.json."""

    def test_new_file_takes_the_owner_of_config_json(self):
        tmp = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, tmp, True)
        cfg = tmp / "config.json"
        C.save(cfg, C.default_config())
        st = cfg.stat()
        with mock.patch("os.chown") as chown:
            C.save_secrets(cfg, {"oidc_client_secret": "s"})
        self.assertTrue(chown.called)
        self.assertEqual(chown.call_args[0][1:], (st.st_uid, st.st_gid))


class UnreadableSecretsTests(ServerBase):
    @unittest.skipIf(os.geteuid() == 0, "root can read anything")
    def test_unreadable_secrets_show_the_setup_page_not_500(self):
        f = C.secrets_path(self.cfg_path)
        f.chmod(0)
        self.addCleanup(f.chmod, 0o600)
        r = self.b.req("GET", "/", headers={"Host": f"127.0.0.1:{self.port}"})
        self.assertEqual(r.status, 200)
        self.assertIn(b"secrets.json", r.body)
        self.assertEqual(self.b.req("GET", "/auth/login").status, 503)


class RoleRemapTests(ServerBase):
    """Finding 2: a role_groups change applies to the next sign-in without a restart."""

    def test_remap_takes_effect(self):
        self.assertEqual(self.sign_in().status, 302)
        self.assertEqual(self.b.json("GET", "/api/state")[1]["me"]["role"], "admin")
        self.svc.mutate(
            lambda c: c["auth"]["oidc"]["role_groups"].update(
                admin=["new-admins"], viewer=["dispctl-admins"]
            )
        )
        b2 = Browser(self.port)
        self.sign_in(b=b2)
        self.assertEqual(b2.json("GET", "/api/state")[1]["me"]["role"], "viewer")


class CliAuditLocationTests(unittest.TestCase):
    """Finding 3: under sudo DPS_LOG_DIR is gone; CLI audit lines must still reach the service log."""

    def test_system_config_logs_to_the_service_log_dir(self):
        self.assertEqual(
            logs.log_dir("/usr/local/etc/dps/config.json", {}),
            Path("/usr/local/var/dps"),
        )
        self.assertEqual(logs.log_dir("/etc/dps/config.json", {}), Path("/var/lib/dps"))
        self.assertEqual(logs.log_dir("/tmp/x/config.json", {}), Path("/tmp/x"))
        self.assertEqual(
            logs.log_dir("/tmp/x/config.json", {"DPS_LOG_DIR": "/l"}), Path("/l")
        )
        self.assertEqual(logs.log_dir("/tmp/x/config.json", {"DPS_LOG_DIR": ""}), None)

    def test_sudo_user_is_recorded(self):
        tmp = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, tmp, True)
        env = {"DPS_LOG_DIR": str(tmp), "DPS_LOG_FORMAT": "json", "SUDO_USER": "pat"}
        logs.cli_audit(C.default_config(), tmp / "config.json", "ON", "Lobby", env=env)
        line = json.loads((tmp / "dps.log").read_text().strip())
        self.assertEqual(line["actor"]["user"], "pat")
        self.assertEqual(line["actor"]["type"], "cli")
        self.assertTrue(line["actor"]["sudo"])


class ActivityEscapingTests(unittest.TestCase):
    """Finding 4: every server value in the Activity table goes through esc()."""

    def test_no_raw_event_fields(self):
        ui = (ROOT / "dps" / "ui.html").read_text()
        raw = re.findall(r"\$\{e\.(\w+)\}", ui)
        self.assertEqual(raw, [], f"unescaped event fields: {raw}")


class ParallelSignInTests(ServerBase):
    """Finding 5: several tabs signing in at once must all succeed."""

    def test_two_logins_in_flight(self):
        self.fake.groups = ["dispctl-admins"]
        r1 = self.b.req("GET", "/auth/login")
        r2 = self.b.req("GET", "/auth/login")
        cb1 = urlsplit(idp_redirect(r1.getheader("Location")))
        cb2 = urlsplit(idp_redirect(r2.getheader("Location")))
        self.assertEqual(self.b.req("GET", cb1.path + "?" + cb1.query).status, 302)
        self.assertEqual(self.b.req("GET", cb2.path + "?" + cb2.query).status, 302)

    def test_failed_callback_does_not_clear_other_state_cookies(self):
        r1 = self.b.req("GET", "/auth/login")
        self.b.req("GET", "/auth/callback?code=x&state=forged")
        cb1 = urlsplit(idp_redirect(r1.getheader("Location")))
        self.assertEqual(self.b.req("GET", cb1.path + "?" + cb1.query).status, 302)


class RotateSessionSecretTests(ServerBase):
    """Finding 6: a way to revoke every session at once."""

    def test_rotation_logs_everyone_out_and_keeps_the_client_secret(self):
        self.sign_in()
        self.assertEqual(self.b.req("GET", "/api/state").status, 200)
        before = C.load_secrets(self.cfg_path)
        with redirect_stdout(io.StringIO()):
            cli.cmd_rotate_session_secret(argparse.Namespace(config=str(self.cfg_path)))
        after = C.load_secrets(self.cfg_path)
        self.assertEqual(after["oidc_client_secret"], before["oidc_client_secret"])
        self.assertNotEqual(after["session_secret"], before["session_secret"])
        self.assertEqual(self.b.req("GET", "/api/state").status, 401)


class OddTokenResponseTests(unittest.TestCase):
    """Finding 7: non-object JSON from the IdP is a clean AuthError, not a 500."""

    def setUp(self):
        self.p = auth.Provider(
            {
                "issuer": "https://idp.example.com",
                "client_id": "c",
                "client_secret": "s",
                "redirect_uri": "https://h/auth/callback",
                "scopes": ["openid"],
                "role_groups": {"admin": ["a"]},
                "session_secret": "k" * 64,
            }
        )

    def test_id_token_payload_not_an_object(self):
        tok = "e30." + auth._b64(b"[1, 2]") + ".sig"
        with self.assertRaises(auth.AuthError):
            self.p._claims(tok, "n")

    def test_token_response_not_an_object(self):
        cookie = auth.sign(
            "k" * 64, "oidc-state", {"state": "s", "nonce": "n", "verifier": "v"}, 600
        )
        with mock.patch.object(self.p, "_token", return_value=["not", "a", "dict"]):
            with self.assertRaises(auth.AuthError):
                self.p.complete(cookie, {"state": "s", "code": "c"})


if __name__ == "__main__":
    unittest.main()
