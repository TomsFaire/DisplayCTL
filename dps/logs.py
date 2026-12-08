"""Logging setup: text (default) or JSON lines (DPS_LOG_FORMAT=json), to stdout and a rotating file."""

import getpass
import json
import logging
import logging.handlers
import os
import sys
import time
from pathlib import Path

SERVICE = "dispctl"
TEXT_FORMAT = "%(asctime)s %(levelname)s %(message)s"
_STD = set(vars(logging.makeLogRecord({}))) | {"message", "asctime"}
_CORE = ("ts", "level", "logger", "msg", "service", "site")


class JsonFormatter(logging.Formatter):
    """One JSON object per line. `extra={...}` fields become top-level keys (core keys win)."""

    def __init__(self, site=""):
        super().__init__()
        self.site = site

    def format(self, record):
        t = time.gmtime(record.created)
        ms = int(record.msecs)
        d = {k: v for k, v in vars(record).items() if k not in _STD}
        d.update(
            ts=time.strftime("%Y-%m-%dT%H:%M:%S", t) + f".{ms:03d}Z",
            level=record.levelname,
            logger=record.name,
            msg=record.getMessage(),
            service=SERVICE,
            site=self.site,
        )
        if record.exc_info:
            d["exc"] = self.formatException(record.exc_info)
        core = {k: d.pop(k) for k in _CORE}
        return json.dumps({**core, **d}, default=str)


# The service units set DPS_LOG_DIR; `sudo dps ...` drops it, so CLI audit lines need the same default.
SERVICE_LOG_DIRS = {
    "/usr/local/etc/dps/config.json": "/usr/local/var/dps",  # macOS LaunchDaemon
    "/etc/dps/config.json": "/var/lib/dps",  # Linux systemd unit
}


def log_dir(cfg_path, env):
    """Folder for dps.log: DPS_LOG_DIR ("" = none), else the service's folder, else beside the config."""
    if "DPS_LOG_DIR" in env:
        return Path(env["DPS_LOG_DIR"]) if env["DPS_LOG_DIR"] else None
    known = SERVICE_LOG_DIRS.get(str(Path(cfg_path)))
    return Path(known) if known else Path(cfg_path).parent


def setup(cfg, cfg_path, env=None, root=None):
    """Configure `root` (default: the root logger). Raises ValueError on a bad DPS_LOG_FORMAT."""
    env = os.environ if env is None else env
    root = logging.getLogger() if root is None else root
    fmt = (env.get("DPS_LOG_FORMAT") or "text").lower()
    if fmt == "json":
        formatter = JsonFormatter(site=cfg["site"]["name"])
    elif fmt == "text":
        formatter = logging.Formatter(TEXT_FORMAT)
    else:
        raise ValueError(f"bad DPS_LOG_FORMAT: {fmt!r} (use 'text' or 'json')")

    for h in [h for h in root.handlers if getattr(h, "_dps", False)]:
        root.removeHandler(h)
        h.close()

    handlers = [logging.StreamHandler(sys.stdout)]
    logdir = log_dir(cfg_path, env)
    problem = None
    if logdir:
        try:
            Path(logdir).mkdir(parents=True, exist_ok=True)
            handlers.append(
                logging.handlers.RotatingFileHandler(
                    Path(logdir) / "dps.log", maxBytes=2_000_000, backupCount=3
                )
            )
        except OSError as e:
            problem = e
    for h in handlers:
        h._dps = True
        h.setFormatter(formatter)
        root.addHandler(h)
    root.setLevel(logging.INFO)
    if problem:
        root.warning("log file disabled (%s); logging to stdout only", problem)
    return handlers


def cli_audit(cfg, cfg_path, action, display="-", result="OK", env=None, **fields):
    """Append one audit line for a `dps` CLI change to the service log (skipped if unwritable)."""
    env = os.environ if env is None else env
    logdir = log_dir(cfg_path, env)
    if not logdir:
        return
    logfile = logdir / "dps.log"
    existed = logfile.exists()
    try:
        fmt = (env.get("DPS_LOG_FORMAT") or "text").lower()
        h = logging.handlers.RotatingFileHandler(
            logfile, maxBytes=2_000_000, backupCount=3
        )
    except (OSError, ValueError):
        return
    h.setFormatter(
        JsonFormatter(site=cfg["site"]["name"])
        if fmt == "json"
        else logging.Formatter(TEXT_FORMAT)
    )
    lg = logging.Logger("dps.cli")
    lg.addHandler(h)
    try:
        user = getpass.getuser()
    except Exception:
        user = "?"
    actor = {"type": "cli", "user": user}
    if env.get("SUDO_USER"):  # who actually typed `sudo dps ...`
        actor.update(user=env["SUDO_USER"], sudo=True)
    lg.info(
        "cli:%s | %s | %s -> %s",
        actor["user"],
        display,
        action,
        result,
        extra={
            "evt": "audit",
            "actor": actor,
            "display": display,
            "action": action,
            "result": result,
            **fields,
        },
    )
    h.close()
    if not existed:  # a log file root just created must stay writable by the daemon
        try:
            st = logdir.stat()
            os.chown(logfile, st.st_uid, st.st_gid)
        except OSError:
            pass
