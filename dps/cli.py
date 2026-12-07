"""dps command line. Config-editing commands work on the file directly; the daemon hot-reloads."""

import argparse
import getpass
import logging
import os
import sys
import threading

from . import __version__
from . import config as cfgmod
from . import logs
from . import drivers


def _load(args):
    p = cfgmod.config_path(args.config)
    cfg = cfgmod.load(p)
    drivers.SOURCE_IP = cfg["network"]["source_ip"]
    return p, cfg


def _audit(p, cfg, action, display="-", result="OK", **fields):
    logs.cli_audit(cfg, p, action, display, result, **fields)


def _find(cfg, key):
    k = key.lower()
    for d in cfg["displays"]:
        if k in (d["id"].lower(), d["name"].lower(), d["ip"]):
            return d
    sys.exit(f"no display matching {key!r} (try `dps list`)")


def _targets(cfg, key):
    return cfg["displays"] if key == "all" else [_find(cfg, key)]


def cmd_run(a):
    from .service import Service
    from .web import serve

    path, cfg = _load(a)
    try:
        logs.setup(cfg, path)
    except ValueError as e:
        sys.exit(str(e))
    svc = Service(path)
    try:
        if not cfgmod.oidc_settings(svc.cfg, cfgmod.load_secrets(path)):
            logging.warning(
                "Sign-in not configured: the web UI is disabled. Run: sudo dps set-oidc"
            )
    except ValueError as e:
        logging.warning("Sign-in incomplete, web UI disabled: %s", e)
    port = a.port or (
        int(os.environ["DPS_PORT"]) if os.environ.get("DPS_PORT") else None
    )
    srv = serve(svc, a.bind, port)
    threading.Thread(target=svc.run_forever, daemon=True).start()
    try:
        srv.serve_forever()
    except KeyboardInterrupt:
        pass


def cmd_check(a):
    p, cfg = _load(a)
    print(
        f"OK: {p}  ({len(cfg['displays'])} displays, port {cfg['web']['port']}, "
        f"public URL {cfgmod.public_url(cfg) or 'not set'})"
    )
    try:
        o = cfgmod.oidc_settings(cfg, cfgmod.load_secrets(p))
        problem = "" if o else "not configured (run `sudo dps set-oidc`)"
    except ValueError as e:
        o, problem = None, f"INCOMPLETE - {e}"
    print(
        f"auth: oidc ({o['issuer']}, redirect {o['redirect_uri']})"
        if o
        else f"auth: {problem}"
    )
    if getattr(a, "probe_oidc", False):
        if not o:
            _fail("probe: sign-in is not configured")
        _probe_oidc(o)


MAX_SKEW_S = 60


def _fail(msg):
    print(msg)
    sys.exit(1)


def _server_date(url):
    """The identity provider's Date header (for a clock check), or None."""
    import ssl
    import urllib.request

    ctx = ssl.create_default_context()
    # url is the validated https issuer's discovery document
    with urllib.request.urlopen(url, timeout=10, context=ctx) as r:  # nosec B310
        return r.headers.get("Date")


def _probe_oidc(o):
    import email.utils
    import time

    from . import auth

    url = o["issuer"] + "/.well-known/openid-configuration"
    try:
        d = auth.Provider(o).discover()
        print(f"probe: discovery OK ({d['issuer']}; PKCE S256 supported)")
    except auth.AuthError as e:
        _fail(f"probe: discovery FAILED - {e}")
    try:
        date = _server_date(url)
    except OSError as e:
        _fail(f"probe: discovery FAILED on second request - {e}")
    if not date:
        print("probe: clock not checked (no Date header)")
        return
    skew = int(time.time() - email.utils.parsedate_to_datetime(date).timestamp())
    if abs(skew) > MAX_SKEW_S:
        _fail(
            f"probe: clock is off by {skew}s versus the identity provider; fix NTP (ID tokens allow {auth.SKEW_S}s)"
        )
    print(f"probe: clock OK ({skew:+d}s)")


def cmd_set_oidc(a):
    p, cfg = _load(a)
    o = cfg["auth"]["oidc"]
    if a.clear:
        o.update(issuer="", client_id="", redirect_uri="")
    else:
        if a.issuer is not None:
            o["issuer"] = a.issuer.strip().rstrip("/")
        if a.client_id is not None:
            o["client_id"] = a.client_id.strip()
        if a.redirect_uri is not None:
            o["redirect_uri"] = a.redirect_uri.strip()
    try:
        cfgmod.validate(cfg)
    except ValueError as e:
        sys.exit(str(e))
    cfgmod.save(p, cfg)
    _audit(
        p,
        cfg,
        "config.change",
        summary=(
            "oidc settings cleared"
            if a.clear
            else f"oidc settings set (issuer {o['issuer']})"
        ),
    )
    if a.clear:
        print("OIDC sign-in settings cleared.")
        return
    redirect = o["redirect_uri"] or (
        cfgmod.public_url(cfg) + "/auth/callback" if cfgmod.public_url(cfg) else ""
    )
    print(f"OIDC issuer {o['issuer']}, client {o['client_id']}.")
    print(
        f"Register this sign-in redirect URI in Okta: {redirect}"
        if redirect
        else "Next: set the public URL (sudo dps public-url https://<host>); the redirect URI is derived from it."
    )
    print("Then store the client secret: sudo dps set-oidc-secret")


def cmd_rotate_session_secret(a):
    """New session-signing key: every browser session ends at once (Okta client secret kept)."""
    import secrets as _secrets

    p, cfg = _load(a)
    sec = cfgmod.read_secrets_file(p)
    sec["session_secret"] = _secrets.token_hex(32)
    cfgmod.save_secrets(p, sec)
    _audit(
        p,
        cfg,
        "config.change",
        summary="session secret rotated: all sessions signed out",
    )
    print(
        "Session secret rotated: everyone is signed out and must sign in again with Okta."
    )


IMPORT_KEYS = {"issuer", "client_id", "client_secret", "redirect_uri", "public_url"}


def cmd_import_oidc(a):
    """Apply an MDM-dropped oidc.json (issuer, client_id, client_secret[, public_url, redirect_uri]),
    then delete it. Nothing is changed unless the whole file is valid."""
    import json
    import secrets as _secrets
    from pathlib import Path

    p, cfg = _load(a)
    f = Path(a.file)
    try:
        d = json.loads(f.read_text())
        if not isinstance(d, dict):
            raise ValueError("must be a JSON object")
        extra = set(d) - IMPORT_KEYS
        if extra:
            raise ValueError(f"unknown keys: {', '.join(sorted(extra))}")
        for k in ("issuer", "client_id", "client_secret"):
            if not str(d.get(k, "")).strip():
                raise ValueError(f"{k} is required")
        if "public_url" in d:
            cfg["web"]["public_url"] = cfgmod.normalize_public_url(d["public_url"])
        o = cfg["auth"]["oidc"]
        o["issuer"] = str(d["issuer"]).strip().rstrip("/")
        o["client_id"] = str(d["client_id"]).strip()
        if "redirect_uri" in d:
            o["redirect_uri"] = str(d["redirect_uri"]).strip()
        cfgmod.validate(cfg)
        sec = cfgmod.read_secrets_file(p)
        sec["oidc_client_secret"] = str(d["client_secret"]).strip()
        if len(sec.get("session_secret", "")) < cfgmod.MIN_SESSION_SECRET:
            sec["session_secret"] = _secrets.token_hex(32)
        settings = cfgmod.oidc_settings(cfg, sec)  # raises if still incomplete
    except (OSError, ValueError) as e:
        sys.exit(f"{f}: not imported ({e}); file left in place")
    cfgmod.save(p, cfg)
    cfgmod.save_secrets(p, sec)
    f.unlink()
    _audit(p, cfg, "config.change", summary=f"oidc settings imported from {f.name}")
    print(f"Imported OIDC settings from {f} (file deleted).")
    print(f"Sign-in redirect URI to register in Okta: {settings['redirect_uri']}")


def cmd_set_oidc_secret(a):
    import secrets as _secrets

    p, cfg = _load(a)
    val = getpass.getpass("OIDC client secret: ").strip()
    if not val:
        sys.exit("empty secret")
    if getpass.getpass("Repeat: ").strip() != val:
        sys.exit("secrets do not match")
    sec = cfgmod.read_secrets_file(p)
    sec["oidc_client_secret"] = val
    if len(sec.get("session_secret", "")) < cfgmod.MIN_SESSION_SECRET:
        sec["session_secret"] = _secrets.token_hex(32)
    cfgmod.save_secrets(p, sec)
    _audit(p, cfg, "config.change", summary="oidc client secret replaced")
    print(f"Client secret saved to {cfgmod.secrets_path(p)} (mode 600).")


def cmd_public_url(a):
    p, cfg = _load(a)
    if a.url is None:
        print(cfg["web"].get("public_url") or "not set")
        if os.environ.get("DPS_PUBLIC_URL"):
            print(f"(overridden by DPS_PUBLIC_URL={os.environ['DPS_PUBLIC_URL']})")
        return
    try:
        url = (
            "" if a.url.lower() in ("none", "") else cfgmod.normalize_public_url(a.url)
        )
    except ValueError as e:
        sys.exit(str(e))
    cfg["web"]["public_url"] = url
    cfgmod.save(p, cfg)
    _audit(p, cfg, "config.change", summary=f"public url set to {url or 'none'}")
    print(f"Public URL: {url or 'not set'} (takes effect immediately).")


def cmd_set_port(a):
    p, cfg = _load(a)
    if a.port == "auto":
        cur = cfg["web"]["port"]
        port = cfgmod.find_free_port(a.start, own=cur)
        if port == a.start or port == cur:
            print(f"Using web port {port}.")
        else:
            print(
                f"Port {a.start} is in use by another program; using free port {port}."
            )
        a.port = port
    else:
        try:
            a.port = int(a.port)
        except ValueError:
            sys.exit("port must be a number or 'auto'")
    cfg["web"]["port"] = a.port
    if a.bind:
        cfg["web"]["bind"] = a.bind
    cfgmod.validate(cfg)
    cfgmod.save(p, cfg)
    _audit(p, cfg, "config.change", summary=f"web port set to {a.port}")
    print(
        f"Web port set to {a.port}. Restart the service to apply (macOS: sudo launchctl kickstart -k system/com.faire.dps; Linux: sudo systemctl restart dps)."
    )


def cmd_timezone(a):
    p, cfg = _load(a)
    if a.zone is None:
        print(
            f"timezone: {cfg['site']['timezone']}  (system: {cfgmod.system_timezone()})"
        )
        return
    cfg["site"]["timezone"] = cfgmod.system_timezone() if a.zone == "auto" else a.zone
    try:
        cfgmod.validate(cfg)
    except ValueError as e:
        sys.exit(str(e))
    cfgmod.save(p, cfg)
    _audit(
        p, cfg, "config.change", summary=f"timezone set to {cfg['site']['timezone']}"
    )
    print(
        f"Timezone set to {cfg['site']['timezone']} (applies on the next config reload, no restart needed)."
    )


def cmd_source_ip(a):
    p, cfg = _load(a)
    if a.ip is not None:
        cfg["network"]["source_ip"] = "" if a.ip == "auto" else a.ip
        try:
            cfgmod.validate(cfg)
        except ValueError as e:
            sys.exit(str(e))
        cfgmod.save(p, cfg)
        _audit(p, cfg, "config.change", summary="source ip changed")
    print("source ip:", cfg["network"]["source_ip"] or "(OS default)")


def cmd_list(a):
    _, cfg = _load(a)
    for d in cfg["displays"]:
        print(f"{d['id']:20} {d['name']:24} {d['ip']}:{d['port']:<5} {d['driver']}")
    if not cfg["displays"]:
        print("(no displays; add with `dps add`)")


def cmd_add(a):
    p, cfg = _load(a)
    data = {
        "name": a.name,
        "ip": a.ip,
        "driver": a.driver,
        "port": a.port,
        "mac": a.mac,
    }
    if a.display_id is not None:
        data["display_id"] = a.display_id
    d = cfgmod.make_display(cfg, data)
    cfg["displays"].append(d)
    cfgmod.validate(cfg)
    cfgmod.save(p, cfg)
    _audit(
        p,
        cfg,
        "config.change",
        d["name"],
        summary=f"display added: {d['id']} ({d['name']})",
    )
    print(f"added {d['id']}")


def cmd_remove(a):
    p, cfg = _load(a)
    d = _find(cfg, a.display)
    cfg["displays"].remove(d)
    cfgmod.save(p, cfg)
    _audit(p, cfg, "config.change", d["name"], summary=f"display deleted: {d['id']}")
    print(f"removed {d['id']}")


def cmd_status(a):
    _, cfg = _load(a)
    for d in _targets(cfg, a.display):
        r = drivers.get_power(d)
        print(
            f"{d['name']:24} {d['ip']:16} {r.power if r.ok else 'UNREACHABLE: ' + r.error}"
        )


def cmd_power(a):
    p, cfg = _load(a)
    rc = 0
    for d in _targets(cfg, a.display):
        r = drivers.set_power(d, a.state == "on")
        flag = (
            "verified"
            if r.verified
            else ("sent, unverified" if r.ok else "FAILED: " + r.error)
        )
        print(f"{d['name']:24} {a.state.upper():4} {flag}")
        _audit(
            p,
            cfg,
            a.state.upper(),
            d["name"],
            "OK" if r.ok else "FAILED",
            error=r.error,
        )
        rc |= not r.ok
    return rc


def cmd_schedule(a):
    p, cfg = _load(a)
    if a.set:
        days = (
            cfgmod.DAYS
            if a.days == "all"
            else (
                cfgmod.DAYS[:5]
                if a.days == "weekdays"
                else cfgmod.DAYS[5:] if a.days == "weekend" else a.days.split(",")
            )
        )
        for d in days:
            if d not in cfgmod.DAYS:
                sys.exit(f"bad day {d!r}")
            cfg["schedule"][d] = (
                {
                    "enabled": False,
                    "on": cfg["schedule"][d]["on"],
                    "off": cfg["schedule"][d]["off"],
                }
                if a.set == "off-all"
                else {"enabled": True, "on": a.on, "off": a.off}
            )
        try:
            cfgmod.validate(cfg)
        except ValueError as e:
            sys.exit(str(e))
        cfgmod.save(p, cfg)
        _audit(
            p,
            cfg,
            "config.change",
            "ALL",
            summary=f"schedule changed: {', '.join(days)}",
        )
    for d in cfgmod.DAYS:
        s = cfg["schedule"][d]
        print(f"{d}  {s['on']} - {s['off']}" if s["enabled"] else f"{d}  (off all day)")


def cmd_automation(a):
    p, cfg = _load(a)
    if a.state:
        cfg["automation"]["enabled"] = a.state == "on"
        cfgmod.save(p, cfg)
        _audit(
            p, cfg, "AUTOMATION " + ("ENABLED" if a.state == "on" else "PAUSED"), "ALL"
        )
    print("automation:", "ENABLED" if cfg["automation"]["enabled"] else "PAUSED")


def cmd_probe(a):
    d = {
        "driver": a.driver,
        "ip": a.host,
        "port": a.port or cfgmod.DEFAULT_PORTS[a.driver],
        "display_id": a.id,
        "mac": "",
    }
    r = drivers.get_power(d)
    print(
        f"ok={r.ok} power={r.power} {r.latency_ms}ms err={r.error}\nTX {r.tx.hex(' ')}\nRX {r.rx.hex(' ')}"
    )


def main(argv=None):
    ap = argparse.ArgumentParser(prog="dps", description="Display power scheduler")
    ap.add_argument(
        "--config",
        help="config file (default: $DPS_CONFIG, /usr/local/etc/dps/config.json, ./config.json)",
    )
    ap.add_argument("--version", action="version", version=__version__)
    sub = ap.add_subparsers(dest="cmd", required=True)

    s = sub.add_parser("run", help="run scheduler + web UI")
    s.add_argument("--port", type=int)
    s.add_argument("--bind")
    s.set_defaults(f=cmd_run)
    s = sub.add_parser("check-config", help="validate config")
    s.add_argument(
        "--probe-oidc",
        action="store_true",
        help="also check the identity provider is reachable and the clock is right",
    )
    s.set_defaults(f=cmd_check)
    s = sub.add_parser("set-oidc", help="set Okta/OIDC issuer, client ID, redirect URI")
    s.add_argument("--issuer", help="e.g. https://faire.okta.com")
    s.add_argument("--client-id")
    s.add_argument("--redirect-uri", help="default: <public URL>/auth/callback")
    s.add_argument("--clear", action="store_true", help="remove OIDC settings")
    s.set_defaults(f=cmd_set_oidc)
    sub.add_parser(
        "set-oidc-secret", help="store the OIDC client secret (prompts)"
    ).set_defaults(f=cmd_set_oidc_secret)
    sub.add_parser(
        "rotate-session-secret",
        help="sign everyone out now (e.g. after removing someone from an Okta group)",
    ).set_defaults(f=cmd_rotate_session_secret)
    s = sub.add_parser(
        "import-oidc", help="apply an oidc.json pre-seed (MDM) and delete it"
    )
    s.add_argument("file")
    s.set_defaults(f=cmd_import_oidc)
    s = sub.add_parser(
        "public-url",
        help="show/set the URL users open, e.g. https://dispctl-nyc.example.com ('none' clears)",
    )
    s.add_argument("url", nargs="?")
    s.set_defaults(f=cmd_public_url)
    s = sub.add_parser(
        "set-port",
        help="set web UI port ('auto' = first free port from --start, default 8000)",
    )
    s.add_argument("port", help="number or 'auto'")
    s.add_argument("--start", type=int, default=8000)
    s.add_argument("--bind")
    s.set_defaults(f=cmd_set_port)
    s = sub.add_parser(
        "set-timezone",
        help="show/set the schedule timezone ('auto' = follow this machine)",
    )
    s.add_argument(
        "zone", nargs="?", help="IANA name e.g. America/Los_Angeles, or 'auto'"
    )
    s.set_defaults(f=cmd_timezone)
    s = sub.add_parser(
        "source-ip", help="show/set local IP used to reach displays (or 'auto')"
    )
    s.add_argument("ip", nargs="?")
    s.set_defaults(f=cmd_source_ip)
    sub.add_parser("list", help="list displays").set_defaults(f=cmd_list)
    s = sub.add_parser("add", help="add a display")
    s.add_argument("name")
    s.add_argument("ip")
    s.add_argument("--driver", choices=cfgmod.DRIVERS, default="samsung_mdc")
    s.add_argument("--port", type=int)
    s.add_argument("--display-id", type=int)
    s.add_argument("--mac", default="")
    s.set_defaults(f=cmd_add)
    s = sub.add_parser("remove", help="remove a display")
    s.add_argument("display")
    s.set_defaults(f=cmd_remove)
    s = sub.add_parser("status", help="query power state")
    s.add_argument("display", nargs="?", default="all")
    s.set_defaults(f=cmd_status)
    s = sub.add_parser("power", help="power on|off")
    s.add_argument("state", choices=["on", "off"])
    s.add_argument("display", help="id, room name, IP, or 'all'")
    s.set_defaults(f=cmd_power)
    s = sub.add_parser("schedule", help="show/set weekly schedule")
    s.add_argument(
        "--days", default="weekdays", help="all|weekdays|weekend|mon,tue,..."
    )
    s.add_argument("--on", default="06:00")
    s.add_argument("--off", default="20:00")
    s.add_argument(
        "--set",
        nargs="?",
        const="hours",
        choices=["hours", "off-all"],
        help="apply hours (or disable) for --days",
    )
    s.set_defaults(f=cmd_schedule)
    s = sub.add_parser("automation", help="show/pause/resume all scheduled actions")
    s.add_argument("state", nargs="?", choices=["on", "off"])
    s.set_defaults(f=cmd_automation)
    s = sub.add_parser("probe", help="ad-hoc test of a display")
    s.add_argument("--driver", choices=cfgmod.DRIVERS, required=True)
    s.add_argument("--host", required=True)
    s.add_argument("--port", type=int)
    s.add_argument("--id", type=int, default=0)
    s.set_defaults(f=cmd_probe)
    a = ap.parse_args(argv)
    return a.f(a) or 0
