"""Config load/save. Plain JSON, zero third-party deps (safe to run before login)."""

import hashlib
import hmac
import json
import os
import re
import secrets
import tempfile
import threading
from pathlib import Path

DAYS = ["mon", "tue", "wed", "thu", "fri", "sat", "sun"]
DRIVERS = ("samsung_mdc", "lg_signage")
DEFAULT_PORTS = {"samsung_mdc": 1515, "lg_signage": 9761}
_lock = threading.RLock()


def system_timezone():
    """IANA name of the host's timezone (TZ env, /etc/localtime link, /etc/timezone); 'UTC' if undetectable."""
    from zoneinfo import ZoneInfo

    cands = [os.environ.get("TZ", "").lstrip(":")]
    try:
        link = os.path.realpath("/etc/localtime")
        if "zoneinfo/" in link:
            cands.append(link.split("zoneinfo/", 1)[1])
    except OSError:
        pass
    try:
        cands.append(Path("/etc/timezone").read_text().strip())
    except OSError:
        pass
    for name in cands:
        if name:
            try:
                ZoneInfo(name)
                return name
            except Exception:
                continue
    return "UTC"


def default_config():
    return {
        "site": {"name": "Office", "timezone": system_timezone()},
        "web": {"bind": "0.0.0.0", "port": 8000, "allowed_cidrs": [], "public_url": ""},
        "automation": {"enabled": True},
        "network": {
            "source_ip": ""
        },  # local address used to reach displays ("" = OS default)
        "pin_hash": None,
        "session_secret": secrets.token_hex(32),
        "schedule": {
            d: {"enabled": d not in ("sat", "sun"), "on": "06:00", "off": "20:00"}
            for d in DAYS
        },
        "displays": [],
    }


def config_path(explicit=None):
    if explicit:
        return Path(explicit)
    if os.environ.get("DPS_CONFIG"):
        return Path(os.environ["DPS_CONFIG"])
    system = Path("/usr/local/etc/dps/config.json")
    if system.exists():
        return system
    return Path("config.json")


def port_in_use(port):
    """True if something already listens on this port (any interface, incl. loopback-only listeners)."""
    import socket

    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as c:
        c.settimeout(0.5)
        if c.connect_ex(("127.0.0.1", port)) == 0:
            return True
    with socket.socket(
        socket.AF_INET, socket.SOCK_STREAM
    ) as b:  # no SO_REUSEADDR: conflicts must show up
        try:
            b.bind(("0.0.0.0", port))
        except OSError:
            return True
    return False


def is_dps(port):
    """True if the listener on 127.0.0.1:port is a dps web UI (so it is us, not another app)."""
    import urllib.request

    try:
        with urllib.request.urlopen(f"http://127.0.0.1:{port}/healthz", timeout=1) as r:
            return "last_tick" in json.loads(r.read().decode())
    except Exception:
        return False


def find_free_port(start=8000, own=None, limit=200):
    """First port >= start that is free, counting `own` (the port we already serve on) as available."""
    for port in range(start, min(start + limit, 65536)):
        if port == own and is_dps(port):
            return port
        if not port_in_use(port):
            return port
    raise RuntimeError(f"no free port in {start}-{start + limit - 1}")


def normalize_public_url(url, name="web.public_url"):
    """Canonical origin users reach the UI at ("" = unset). https only; plain http only for loopback dev."""
    import ipaddress
    from urllib.parse import urlsplit

    url = (url or "").strip()
    if not url:
        return ""
    bad = ValueError(
        f"bad {name}: {url!r} (want https://host[:port], no path; e.g. https://dispctl-nyc.example.com)"
    )
    try:
        u = urlsplit(url)
        host, port = u.hostname, u.port
    except ValueError:
        raise bad
    if not host or "@" in u.netloc or u.path not in ("", "/") or u.query or u.fragment:
        raise bad
    if u.scheme == "http":
        try:
            loop = host == "localhost" or ipaddress.ip_address(host).is_loopback
        except ValueError:
            loop = False
        if not loop:
            raise bad
    elif u.scheme != "https":
        raise bad
    netloc = host if ":" not in host else f"[{host}]"
    return f"{u.scheme}://{netloc}" + (f":{port}" if port else "")


def public_url(cfg):
    """Effective public URL: DPS_PUBLIC_URL (never saved) over web.public_url."""
    env = os.environ.get("DPS_PUBLIC_URL")
    if env:
        return normalize_public_url(env, "DPS_PUBLIC_URL")
    return normalize_public_url(cfg["web"].get("public_url", ""))


def valid_time(s):
    return (
        isinstance(s, str) and re.fullmatch(r"([01]\d|2[0-3]):[0-5]\d", s) is not None
    )


def validate(cfg):
    """Raise ValueError with a clear message if the config is bad."""
    from zoneinfo import ZoneInfo

    try:
        ZoneInfo(cfg["site"]["timezone"])
    except Exception:
        raise ValueError(f"bad timezone: {cfg['site'].get('timezone')!r}")
    src = cfg["network"].get("source_ip", "")
    if src:
        import ipaddress

        try:
            ipaddress.ip_address(src)
        except ValueError:
            raise ValueError(f"bad network.source_ip: {src!r}")
    normalize_public_url(cfg["web"].get("public_url", ""))
    port = cfg["web"]["port"]
    if not isinstance(port, int) or not 1 <= port <= 65535:
        raise ValueError(f"bad web port: {port!r}")
    for d in DAYS:
        s = cfg["schedule"].get(d)
        if not s or not valid_time(s.get("on")) or not valid_time(s.get("off")):
            raise ValueError(f"{d}: times must be HH:MM (24h)")
        if s.get("enabled") and s["off"] <= s["on"]:
            raise ValueError(f"{d}: off time must be after on time")
    seen = set()
    for disp in cfg["displays"]:
        if disp["id"] in seen:
            raise ValueError(f"duplicate display id {disp['id']}")
        seen.add(disp["id"])
        if disp["driver"] not in DRIVERS:
            raise ValueError(f"{disp['id']}: unknown driver {disp['driver']!r}")
        if not re.fullmatch(r"[A-Za-z0-9_.:-]{1,253}", str(disp["ip"])):
            raise ValueError(f"{disp['id']}: bad IP/host")
    return cfg


def load(path):
    path = Path(path)
    with _lock:
        if not path.exists():
            cfg = default_config()
            save(path, cfg)
            return cfg
        cfg = json.loads(path.read_text())
    base = default_config()
    base["session_secret"] = cfg.get("session_secret") or base["session_secret"]
    for k in ("site", "web"):
        base[k].update(cfg.get(k, {}))
    base["schedule"].update(cfg.get("schedule", {}))
    base["automation"].update(cfg.get("automation", {}))
    base["network"].update(cfg.get("network", {}))
    base["pin_hash"] = cfg.get("pin_hash")
    base["displays"] = cfg.get("displays", [])
    return validate(base)


def save(path, cfg):
    path = Path(path)
    with _lock:
        path.parent.mkdir(parents=True, exist_ok=True)
        fd, tmp = tempfile.mkstemp(dir=path.parent, prefix=".cfg-")
        with os.fdopen(fd, "w") as f:
            json.dump(cfg, f, indent=2)
        os.chmod(tmp, 0o600)  # holds the PIN hash + session secret
        try:  # `sudo dps set-pin` must not leave a root-owned file the daemon can't read
            st = path.stat()
            os.chown(tmp, st.st_uid, st.st_gid)
        except (OSError, AttributeError):
            pass
        os.replace(tmp, path)


def new_display_id(cfg, name):
    base = re.sub(r"[^a-z0-9]+", "-", name.lower()).strip("-") or "display"
    ids = {d["id"] for d in cfg["displays"]}
    cand, n = base, 2
    while cand in ids:
        cand, n = f"{base}-{n}", n + 1
    return cand


def make_display(cfg, data):
    """Build + sanity check a display dict from user input."""
    driver = data.get("driver", "samsung_mdc")
    name = str(data.get("name", "")).strip()
    if not name:
        raise ValueError("room name required")
    ip = str(data.get("ip", "")).strip()
    if not ip:
        raise ValueError("IP required")
    d = {
        "id": data.get("id") or new_display_id(cfg, name),
        "name": name,
        "ip": ip,
        "driver": driver,
        "port": int(data.get("port") or DEFAULT_PORTS.get(driver, 0)),
        "display_id": int(data.get("display_id", 1 if driver == "lg_signage" else 0)),
        "mac": (data.get("mac") or "").strip(),
        "enabled": bool(data.get("enabled", True)),
    }
    return d


# --- PIN handling -------------------------------------------------------------
def hash_pin(pin):
    if not re.fullmatch(r"\d{4,12}", pin):
        raise ValueError("PIN must be 4-12 digits")
    salt = secrets.token_bytes(16)
    h = hashlib.scrypt(pin.encode(), salt=salt, n=2**14, r=8, p=1)
    return f"scrypt${salt.hex()}${h.hex()}"


def check_pin(pin, stored):
    if not stored:
        return False
    try:
        _, salt, h = stored.split("$")
        got = hashlib.scrypt(pin.encode(), salt=bytes.fromhex(salt), n=2**14, r=8, p=1)
        return hmac.compare_digest(got.hex(), h)
    except Exception:
        return False
