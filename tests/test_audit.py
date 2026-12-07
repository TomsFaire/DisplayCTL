"""Per-user audit trail and display offline / recovered / command_failed / heartbeat events."""

import argparse
import getpass
import io
import json
import logging
import os
import shutil
import tempfile
import unittest
from contextlib import redirect_stdout
from pathlib import Path
from unittest import mock

from dps import cli, config as C, drivers, service as S

try:
    from tests.support import ServerBase
except ImportError:  # unittest discover -s tests
    from support import ServerBase

OK_ON = drivers.Result(ok=True, power="ON", verified=True)
DOWN = drivers.Result(ok=False, error="timed out")


class _Capture(logging.Handler):
    def __init__(self):
        super().__init__(logging.INFO)
        self.records = []

    def emit(self, record):
        self.records.append(record)


class no_logs:
    """assertNoLogs for Python 3.9 (it arrived in 3.10): fail if `dps` logs at INFO or above."""

    def __init__(self, tc):
        self.tc, self.h, self.lg = tc, _Capture(), logging.getLogger("dps")

    def __enter__(self):
        self.old = self.lg.level
        self.lg.setLevel(logging.INFO)
        self.lg.addHandler(self.h)

    def __exit__(self, *exc):
        self.lg.removeHandler(self.h)
        self.lg.setLevel(self.old)
        if exc[0] is None:
            self.tc.assertEqual([r.getMessage() for r in self.h.records], [])


def evts(cm, name):
    return [r for r in cm.records if getattr(r, "evt", None) == name]


class SvcBase(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, self.tmp, True)
        self.p = self.tmp / "config.json"
        cfg = C.default_config()
        cfg["displays"].append(
            C.make_display(cfg, {"name": "Lobby", "ip": "127.0.0.1", "port": 1})
        )
        C.save(self.p, cfg)
        self.svc = S.Service(self.p)
        self.t = 1_000_000.0
        self.svc.clock = lambda: self.t
        self.d = self.svc.cfg["displays"][0]


class ActorTests(SvcBase):
    def test_user_actor_shows_email_and_logs_audit_fields(self):
        who = {
            "type": "user",
            "email": "pat@example.com",
            "role": "operator",
            "ip": "10.0.0.5",
        }
        with self.assertLogs("dps", "INFO") as cm:
            self.svc.event(who, "Lobby", "ON", "OK")
        self.assertEqual(self.svc.events[0]["actor"], "pat@example.com")
        r = evts(cm, "audit")[0]
        self.assertEqual(r.action, "ON")
        self.assertEqual(r.result, "OK")
        self.assertEqual(r.display, "Lobby")
        self.assertEqual(r.actor, who)

    def test_string_actor_is_normalized(self):
        with self.assertLogs("dps", "INFO") as cm:
            self.svc.event("scheduler", "Lobby", "OFF", "OK")
        self.assertEqual(evts(cm, "audit")[0].actor, {"type": "scheduler"})
        self.assertEqual(self.svc.events[0]["actor"], "scheduler")

    def test_scheduler_applies_are_attributed(self):
        with (
            mock.patch.object(drivers, "set_power", return_value=OK_ON),
            self.assertLogs("dps", "INFO") as cm,
        ):
            self.svc.apply(self.d, True, {"type": "scheduler"})
        self.assertEqual(evts(cm, "audit")[0].actor["type"], "scheduler")


class OfflineEventTests(SvcBase):
    def poll(self, result):
        with mock.patch.object(drivers, "get_power", return_value=result):
            self.svc.poll(self.d)

    def test_offline_then_unreachable_then_recovered(self):
        self.poll(OK_ON)
        with self.assertLogs("dps", "INFO") as cm:
            self.poll(DOWN)
            self.t += 60
            self.poll(DOWN)
            self.t += 900
            self.poll(DOWN)
            self.t += 30
            self.poll(OK_ON)
        off, unr, rec = (
            evts(cm, n)
            for n in ("display.offline", "display.unreachable", "display.recovered")
        )
        self.assertEqual(len(off), 1)
        self.assertEqual(off[0].display_id, "lobby")
        self.assertEqual(off[0].error, "timed out")
        self.assertEqual([r.offline_for_s for r in unr], [60, 960])
        self.assertEqual(len(rec), 1)
        self.assertEqual(rec[0].offline_for_s, 990)
        self.assertEqual(off[0].levelno, logging.WARNING)

    def test_unknown_to_down_counts_as_offline(self):
        with self.assertLogs("dps", "INFO") as cm:
            self.poll(DOWN)
        self.assertEqual(len(evts(cm, "display.offline")), 1)

    def test_no_events_while_healthy(self):
        self.poll(OK_ON)
        with no_logs(self):
            self.poll(OK_ON)

    def test_monitor_when_off_false_suppresses_while_intended_off(self):
        self.svc.mutate(
            lambda c: c["displays"][0].__setitem__("monitor_when_off", False)
        )
        self.d = self.svc.cfg["displays"][0]
        with (
            mock.patch.object(S, "intended", return_value=False),
            no_logs(self),
        ):
            self.poll(DOWN)
            self.poll(DOWN)
        with (
            mock.patch.object(S, "intended", return_value=True),
            self.assertLogs("dps", "INFO") as cm,
        ):
            self.poll(DOWN)
        self.assertEqual(len(evts(cm, "display.offline")), 1)

    def test_make_display_keeps_monitor_when_off(self):
        d = C.make_display(
            C.default_config(),
            {"name": "x", "ip": "1.2.3.4", "monitor_when_off": False},
        )
        self.assertIs(d["monitor_when_off"], False)
        d = C.make_display(C.default_config(), {"name": "x", "ip": "1.2.3.4"})
        self.assertIs(d["monitor_when_off"], True)


class CommandFailedTests(SvcBase):
    def test_scheduler_gives_up_after_three_attempts_once(self):
        with (
            mock.patch.object(drivers, "set_power", return_value=DOWN),
            self.assertLogs("dps", "INFO") as cm,
        ):
            for _ in range(5):
                self.svc.scheduled_apply(self.d, True)
        failed = evts(cm, "display.command_failed")
        self.assertEqual(len(failed), 1)
        self.assertEqual(failed[0].display_id, "lobby")
        self.assertEqual(failed[0].attempts, 3)


class HeartbeatTests(SvcBase):
    def test_heartbeat_once_a_minute_with_counts(self):
        self.svc.state["lobby"] = {**self.svc._st("lobby"), "reachable": False}
        with (
            mock.patch.object(self.svc.pool, "submit"),
            self.assertLogs("dps", "INFO") as cm,
        ):
            self.svc.tick()
            self.t += 30
            self.svc.tick()
            self.t += 31
            self.svc.tick()
        hb = evts(cm, "heartbeat")
        self.assertEqual(len(hb), 2)
        self.assertEqual((hb[0].displays_ok, hb[0].displays_unreachable), (0, 1))
        self.assertIs(hb[0].automation, True)


class WebAuditTests(ServerBase):
    def setUp(self):
        super().setUp()
        cfg = C.load(self.cfg_path)
        cfg["displays"].append(
            C.make_display(cfg, {"name": "Lobby", "ip": "127.0.0.1", "port": 1})
        )
        C.save(self.cfg_path, cfg)
        self.svc.maybe_reload()
        self.sign_in()

    def test_manual_power_is_attributed_to_the_user(self):
        with (
            mock.patch.object(drivers, "set_power", return_value=OK_ON),
            self.assertLogs("dps", "INFO") as cm,
        ):
            self.b.req("POST", "/api/displays/lobby/on", {})
        a = [r for r in evts(cm, "audit") if r.action == "ON"][0]
        self.assertEqual(a.actor["email"], "pat@example.com")
        self.assertEqual(a.actor["role"], "admin")
        self.assertEqual(a.actor["ip"], "127.0.0.1")

    def test_config_changes_are_summarized(self):
        with self.assertLogs("dps", "INFO") as cm:
            self.b.req(
                "POST", "/api/displays", {"name": "Board Room", "ip": "10.1.1.9"}
            )
            self.b.req(
                "POST",
                "/api/displays/lobby/update",
                {"name": "Lobby", "ip": "10.1.1.8", "port": 1},
            )
            sched = {
                d: {"enabled": True, "on": "07:00", "off": "19:00"}
                for d in ("mon", "tue")
            }
            self.b.req("POST", "/api/schedule", sched)
            self.b.req("POST", "/api/displays/board-room/delete", {})
        changes = [r.summary for r in evts(cm, "audit") if r.action == "config.change"]
        self.assertIn("display added: board-room (Board Room)", changes)
        self.assertIn("display updated: lobby (ip)", changes)
        self.assertIn("schedule changed: mon, tue", changes)
        self.assertIn("display deleted: board-room", changes)

    def test_secrets_never_reach_the_logs(self):
        with self.assertLogs(level="DEBUG") as cm:
            self.b.jar.clear()
            r = self.sign_in()
        text = "\n".join(
            f"{r.getMessage()} {json.dumps({k: str(v) for k, v in vars(r).items()})}"
            for r in cm.records
        )
        self.assertNotIn(self.fake.client_secret, text)
        self.assertNotIn("k" * 64, text)
        for v in self.b.jar.values():
            self.assertNotIn(v, text)
        for code in self.fake.codes:
            self.assertNotIn(code, text)


class CliAuditTests(unittest.TestCase):
    def test_cli_change_writes_a_cli_audit_line(self):
        tmp = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, tmp, True)
        p = tmp / "config.json"
        C.save(p, C.default_config())
        with (
            mock.patch.dict(
                os.environ, {"DPS_LOG_DIR": str(tmp), "DPS_LOG_FORMAT": "json"}
            ),
            redirect_stdout(io.StringIO()),
        ):
            cli.cmd_automation(argparse.Namespace(config=str(p), state="off"))
        line = json.loads((tmp / "dps.log").read_text().strip().splitlines()[-1])
        self.assertEqual(line["evt"], "audit")
        self.assertEqual(line["action"], "AUTOMATION PAUSED")
        self.assertEqual(line["actor"], {"type": "cli", "user": getpass.getuser()})


if __name__ == "__main__":
    unittest.main()
