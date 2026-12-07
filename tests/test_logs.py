"""DPS_LOG_FORMAT=json: one JSON object per line, with service/site, to stdout and the log file."""

import io
import json
import logging
import logging.handlers
import os
import shutil
import stat
import sys
import tempfile
import unittest
from contextlib import redirect_stdout
from pathlib import Path

from dps import config as C, logs


def record(msg="hello %s", args=("world",), level=logging.INFO, **extra):
    r = logging.LogRecord("dps.test", level, __file__, 1, msg, args, None)
    r.__dict__.update(extra)
    return r


class JsonFormatterTests(unittest.TestCase):
    def setUp(self):
        self.f = logs.JsonFormatter(site="NYC")

    def test_one_line_with_service_and_site(self):
        line = self.f.format(record())
        self.assertNotIn("\n", line)
        d = json.loads(line)
        self.assertEqual(d["msg"], "hello world")
        self.assertEqual(d["level"], "INFO")
        self.assertEqual(d["logger"], "dps.test")
        self.assertEqual(d["service"], "dispctl")
        self.assertEqual(d["site"], "NYC")
        self.assertRegex(d["ts"], r"^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d\.\d{3}Z$")

    def test_extra_fields_become_top_level_keys(self):
        d = json.loads(self.f.format(record(evt="heartbeat", displays_ok=3)))
        self.assertEqual(d["evt"], "heartbeat")
        self.assertEqual(d["displays_ok"], 3)

    def test_extra_cannot_overwrite_core_fields(self):
        d = json.loads(self.f.format(record(service="x", site="x", ts="x")))
        self.assertEqual(d["service"], "dispctl")
        self.assertEqual(d["site"], "NYC")
        self.assertNotEqual(d["ts"], "x")

    def test_unserializable_extra_is_stringified(self):
        d = json.loads(self.f.format(record(path=Path("/x"))))
        self.assertEqual(d["path"], "/x")

    def test_exception_is_included_on_one_line(self):
        try:
            raise RuntimeError("boom")
        except RuntimeError:
            r = record(level=logging.ERROR)
            r.exc_info = sys.exc_info()
        line = self.f.format(r)
        self.assertNotIn("\n", line)
        self.assertIn("RuntimeError: boom", json.loads(line)["exc"])


class SetupTests(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, self.tmp, True)
        self.cfg_path = self.tmp / "config.json"
        self.cfg = C.default_config()
        self.cfg["site"]["name"] = "NYC"
        self.logger = logging.Logger("t")
        self.addCleanup(lambda: [h.close() for h in self.logger.handlers])

    def setup_logs(self, env):
        return logs.setup(self.cfg, self.cfg_path, env=env, root=self.logger)

    def files(self):
        return [
            h
            for h in self.logger.handlers
            if isinstance(h, logging.handlers.RotatingFileHandler)
        ]

    def test_default_is_text_to_stdout_and_file_beside_config(self):
        out = io.StringIO()
        with redirect_stdout(out):
            self.setup_logs({})
            self.logger.info("plain")
        self.assertIn("INFO plain", out.getvalue())
        self.assertEqual(len(self.files()), 1)
        self.assertEqual(Path(self.files()[0].baseFilename), self.tmp / "dps.log")

    def test_json_format_applies_to_stdout_and_file(self):
        out = io.StringIO()
        with redirect_stdout(out):
            self.setup_logs({"DPS_LOG_FORMAT": "json", "DPS_LOG_DIR": str(self.tmp)})
            self.logger.info("hi", extra={"evt": "audit"})
        for h in self.logger.handlers:
            h.flush()
        for text in (out.getvalue(), (self.tmp / "dps.log").read_text()):
            d = json.loads(text.strip())
            self.assertEqual((d["msg"], d["evt"], d["site"]), ("hi", "audit", "NYC"))

    def test_empty_log_dir_means_stdout_only(self):
        with redirect_stdout(io.StringIO()):
            self.setup_logs({"DPS_LOG_DIR": ""})
        self.assertEqual(self.files(), [])

    @unittest.skipIf(os.geteuid() == 0, "root can write anywhere")
    def test_unwritable_log_dir_falls_back_to_stdout(self):
        ro = self.tmp / "ro"
        ro.mkdir()
        ro.chmod(stat.S_IRUSR | stat.S_IXUSR)
        self.addCleanup(ro.chmod, stat.S_IRWXU)
        out = io.StringIO()
        with redirect_stdout(out):
            self.setup_logs({"DPS_LOG_DIR": str(ro / "sub")})
        self.assertEqual(self.files(), [])
        self.assertIn("log file disabled", out.getvalue())

    def test_bad_format_fails_fast(self):
        with self.assertRaisesRegex(ValueError, "DPS_LOG_FORMAT"):
            self.setup_logs({"DPS_LOG_FORMAT": "xml"})

    def test_repeat_setup_does_not_duplicate_handlers(self):
        with redirect_stdout(io.StringIO()):
            self.setup_logs({})
            self.setup_logs({})
        self.assertEqual(len(self.logger.handlers), 2)


class RunWiringTests(unittest.TestCase):
    def test_dps_run_rejects_bad_log_format_before_serving(self):
        import subprocess

        tmp = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, tmp, True)
        env = {
            **os.environ,
            "DPS_CONFIG": str(tmp / "config.json"),
            "DPS_LOG_DIR": "",
            "DPS_LOG_FORMAT": "xml",
        }
        r = subprocess.run(
            [sys.executable, "-m", "dps", "run", "--port", "0", "--bind", "127.0.0.1"],
            env=env,
            capture_output=True,
            text=True,
            timeout=20,
        )
        self.assertNotEqual(r.returncode, 0)
        self.assertIn("DPS_LOG_FORMAT", r.stderr)


if __name__ == "__main__":
    unittest.main()
