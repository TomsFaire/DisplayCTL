"""auth.oidc config block, secrets.json, and the set-oidc / set-oidc-secret commands."""

import argparse
import io
import json
import os
import shutil
import stat
import tempfile
import unittest
from contextlib import redirect_stdout
from pathlib import Path
from unittest import mock

from dps import cli, config as C

OKTA = "https://faire.oktapreview.com"


class TmpCfg(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, self.tmp, True)
        self.p = self.tmp / "config.json"
        C.save(self.p, C.default_config())
        env = {k: v for k, v in os.environ.items() if not k.startswith("DPS_")}
        patcher = mock.patch.dict(os.environ, env, clear=True)
        patcher.start()
        self.addCleanup(patcher.stop)


class OidcConfigTests(TmpCfg):
    def test_default_is_unconfigured_with_faire_groups(self):
        o = C.default_config()["auth"]["oidc"]
        self.assertEqual((o["issuer"], o["client_id"]), ("", ""))
        self.assertEqual(o["scopes"], ["openid", "email", "profile", "groups"])
        self.assertEqual(
            o["role_groups"],
            {
                "admin": ["dispctl-admins"],
                "operator": ["dispctl-operators"],
                "viewer": ["dispctl-viewers"],
            },
        )
        self.assertIsNone(C.oidc_settings(C.default_config(), {}))

    def test_auth_block_survives_load(self):
        cfg = C.load(self.p)
        cfg["auth"]["oidc"].update(issuer=OKTA, client_id="abc")
        C.save(self.p, cfg)
        self.assertEqual(C.load(self.p)["auth"]["oidc"]["client_id"], "abc")

    def test_issuer_must_be_https(self):
        cfg = C.default_config()
        cfg["auth"]["oidc"].update(issuer="http://faire.okta.com", client_id="abc")
        with self.assertRaisesRegex(ValueError, "auth.oidc.issuer"):
            C.validate(cfg)

    def test_loopback_http_issuer_only_with_test_flag(self):
        cfg = C.default_config()
        cfg["auth"]["oidc"].update(issuer="http://127.0.0.1:9999", client_id="abc")
        with self.assertRaisesRegex(ValueError, "auth.oidc.issuer"):
            C.validate(cfg)
        with mock.patch.dict(os.environ, {"DPS_OIDC_INSECURE_TEST": "1"}):
            C.validate(cfg)

    def test_issuer_needs_client_id(self):
        cfg = C.default_config()
        cfg["auth"]["oidc"]["issuer"] = OKTA
        with self.assertRaisesRegex(ValueError, "client_id"):
            C.validate(cfg)

    def test_scopes_must_include_openid(self):
        cfg = C.default_config()
        cfg["auth"]["oidc"]["scopes"] = ["email"]
        with self.assertRaisesRegex(ValueError, "openid"):
            C.validate(cfg)

    def test_role_groups_shape(self):
        cfg = C.default_config()
        cfg["auth"]["oidc"]["role_groups"] = {"admin": "dispctl-admins"}
        with self.assertRaisesRegex(ValueError, "role_groups"):
            C.validate(cfg)
        cfg["auth"]["oidc"]["role_groups"] = {"root": ["x"]}
        with self.assertRaisesRegex(ValueError, "role_groups"):
            C.validate(cfg)

    def test_redirect_uri_defaults_to_public_url(self):
        cfg = C.default_config()
        cfg["web"]["public_url"] = "https://dispctl-nyc.example.com"
        cfg["auth"]["oidc"].update(issuer=OKTA, client_id="abc")
        s = C.oidc_settings(
            cfg, {"oidc_client_secret": "s", "session_secret": "x" * 64}
        )
        self.assertEqual(
            s["redirect_uri"], "https://dispctl-nyc.example.com/auth/callback"
        )
        self.assertEqual(s["issuer"], OKTA)
        self.assertEqual(s["client_secret"], "s")

    def test_settings_need_a_redirect_uri_and_secret(self):
        cfg = C.default_config()
        cfg["auth"]["oidc"].update(issuer=OKTA, client_id="abc")
        sec = {"oidc_client_secret": "s", "session_secret": "x" * 64}
        with self.assertRaisesRegex(ValueError, "public_url"):
            C.oidc_settings(cfg, sec)  # no public_url and no redirect_uri
        cfg["web"]["public_url"] = "https://h.example.com"
        with self.assertRaisesRegex(ValueError, "client secret"):
            C.oidc_settings(cfg, {"session_secret": "x" * 64})
        with self.assertRaisesRegex(ValueError, "session secret"):
            C.oidc_settings(cfg, {"oidc_client_secret": "s", "session_secret": "short"})

    def test_env_overrides(self):
        cfg = C.default_config()
        env = {
            "DPS_OIDC_ISSUER": OKTA,
            "DPS_OIDC_CLIENT_ID": "envid",
            "DPS_OIDC_REDIRECT_URI": "https://env.example.com/auth/callback",
        }
        with mock.patch.dict(os.environ, env):
            s = C.oidc_settings(
                cfg, {"oidc_client_secret": "s", "session_secret": "x" * 64}
            )
        self.assertEqual(s["client_id"], "envid")
        self.assertEqual(s["redirect_uri"], "https://env.example.com/auth/callback")


class SecretsTests(TmpCfg):
    def test_missing_file_is_empty(self):
        self.assertEqual(C.load_secrets(self.p), {})

    def test_save_is_private_and_beside_config(self):
        C.save_secrets(self.p, {"oidc_client_secret": "s"})
        f = self.tmp / "secrets.json"
        self.assertEqual(stat.S_IMODE(f.stat().st_mode), 0o600)
        self.assertEqual(C.load_secrets(self.p), {"oidc_client_secret": "s"})

    def test_env_overrides_file_and_is_not_saved(self):
        C.save_secrets(self.p, {"oidc_client_secret": "file"})
        with mock.patch.dict(
            os.environ,
            {"DPS_OIDC_CLIENT_SECRET": "env", "DPS_SESSION_SECRET": "e" * 40},
        ):
            s = C.load_secrets(self.p)
        self.assertEqual(s["oidc_client_secret"], "env")
        self.assertEqual(s["session_secret"], "e" * 40)
        on_disk = json.loads((self.tmp / "secrets.json").read_text())
        self.assertEqual(on_disk, {"oidc_client_secret": "file"})

    def test_secrets_never_land_in_config_json(self):
        C.save_secrets(self.p, {"oidc_client_secret": "TOPSECRET"})
        cfg = C.load(self.p)
        C.save(self.p, cfg)
        self.assertNotIn("TOPSECRET", self.p.read_text())


class OidcCliTests(TmpCfg):
    def run_cli(self, fn, **kw):
        out = io.StringIO()
        with redirect_stdout(out):
            fn(argparse.Namespace(config=str(self.p), **kw))
        return out.getvalue()

    def test_set_oidc(self):
        self.run_cli(
            cli.cmd_set_oidc,
            issuer=OKTA + "/",
            client_id="abc",
            redirect_uri=None,
            clear=False,
        )
        o = C.load(self.p)["auth"]["oidc"]
        self.assertEqual((o["issuer"], o["client_id"]), (OKTA, "abc"))

    def test_set_oidc_rejects_http_issuer(self):
        with self.assertRaises(SystemExit):
            self.run_cli(
                cli.cmd_set_oidc,
                issuer="http://x.example.com",
                client_id="abc",
                redirect_uri=None,
                clear=False,
            )
        self.assertEqual(C.load(self.p)["auth"]["oidc"]["issuer"], "")

    def test_set_oidc_clear(self):
        self.run_cli(
            cli.cmd_set_oidc, issuer=OKTA, client_id="a", redirect_uri=None, clear=False
        )
        self.run_cli(
            cli.cmd_set_oidc, issuer=None, client_id=None, redirect_uri=None, clear=True
        )
        self.assertEqual(C.load(self.p)["auth"]["oidc"]["issuer"], "")

    def test_set_oidc_secret_prompts_and_never_echoes(self):
        with mock.patch(
            "getpass.getpass", side_effect=["s3cret-value", "s3cret-value"]
        ):
            out = self.run_cli(cli.cmd_set_oidc_secret)
        self.assertNotIn("s3cret-value", out)
        sec = C.load_secrets(self.p)
        self.assertEqual(sec["oidc_client_secret"], "s3cret-value")
        self.assertGreaterEqual(len(sec["session_secret"]), 64)

    def test_set_oidc_secret_keeps_existing_session_secret(self):
        C.save_secrets(self.p, {"session_secret": "k" * 64})
        with mock.patch("getpass.getpass", side_effect=["a", "a"]):
            self.run_cli(cli.cmd_set_oidc_secret)
        self.assertEqual(C.load_secrets(self.p)["session_secret"], "k" * 64)

    def test_set_oidc_secret_mismatch_exits(self):
        with mock.patch("getpass.getpass", side_effect=["a", "b"]):
            with self.assertRaises(SystemExit):
                self.run_cli(cli.cmd_set_oidc_secret)
        self.assertEqual(C.load_secrets(self.p), {})

    def test_check_config_reports_auth_mode(self):
        out = self.run_cli(cli.cmd_check)
        self.assertIn("auth: not configured", out)
        self.run_cli(
            cli.cmd_set_oidc, issuer=OKTA, client_id="a", redirect_uri=None, clear=False
        )
        C.save_secrets(self.p, {"oidc_client_secret": "s", "session_secret": "k" * 64})
        cfg = C.load(self.p)
        cfg["web"]["public_url"] = "https://h.example.com"
        C.save(self.p, cfg)
        self.assertIn("auth: oidc", self.run_cli(cli.cmd_check))


if __name__ == "__main__":
    unittest.main()
