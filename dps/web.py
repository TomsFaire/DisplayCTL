"""Stdlib HTTP server: JSON API + single-page UI. Okta (OIDC) sign-in, role-checked routes."""

import base64
import hashlib
import html
import ipaddress
import json
import logging
import re
import time
from http.cookies import SimpleCookie
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from importlib import resources
from urllib.parse import parse_qs, urlsplit

from . import auth
from . import config as cfgmod
from . import drivers

log = logging.getLogger("dps.web")
STATE_COOKIE = "dps_oidc"  # one per sign-in in flight: dps_oidc_<state prefix>, so parallel tabs don't collide


def state_cookie_name(state):
    """Cookie name for a sign-in's state, or None if `state` isn't one we could have issued."""
    if not re.fullmatch(r"[A-Za-z0-9_-]{16,128}", state or ""):
        return None
    return f"{STATE_COOKIE}_{state[:16]}"


CALLBACK_LIMIT = (
    20  # callbacks per client IP per window (Okta does the real brute-force/MFA work)
)
CALLBACK_WINDOW_S = 60

# Every API route and the lowest role allowed to call it. Checked before any handler runs,
# so a route cannot ship without a role. Patterns are full matches on the path.
ROUTES = [
    ("GET", r"/api/state", "viewer"),
    ("POST", r"/api/logout", "viewer"),
    ("POST", r"/api/displays/[^/]+/(status|test)", "operator"),
    ("POST", r"/api/displays/[^/]+/(on|off)", "operator"),
    ("POST", r"/api/automation", "operator"),
    ("POST", r"/api/schedule", "admin"),
    ("POST", r"/api/displays", "admin"),
    ("POST", r"/api/displays/[^/]+/(update|delete)", "admin"),
]


def min_role(method, path):
    for m, pattern, role in ROUTES:
        if m == method and re.fullmatch(pattern, path):
            return role
    return None


def _page(title, body_html, status_note=""):
    return (
        '<!doctype html><html lang="en"><head><meta charset="utf-8">'
        '<meta name="viewport" content="width=device-width,initial-scale=1">'
        f"<title>{html.escape(title)}</title><style>"
        "body{font:15px/1.5 system-ui,sans-serif;max-width:560px;margin:12vh auto;padding:0 16px;color:#1c2330}"
        "code{background:#f0f2f5;padding:2px 5px;border-radius:4px}a{color:#2a5bd7}"
        "@media(prefers-color-scheme:dark){body{background:#12151b;color:#e6e9ef}code{background:#2b3240}}"
        f"</style></head><body><h2>{html.escape(title)}</h2>{body_html}"
        f'<p style="color:#6b7585">{html.escape(status_note)}</p></body></html>'
    ).encode()


def setup_page(problem):
    return _page(
        "Sign-in is not configured",
        "<p>The display schedule is still running. To enable the web UI, on this Mac run:</p>"
        "<p><code>sudo dps public-url https://&lt;this-host&gt;</code><br>"
        "<code>sudo dps set-oidc --issuer https://faire.okta.com --client-id &lt;id&gt;</code><br>"
        "<code>sudo dps set-oidc-secret</code></p>"
        "<p>See <code>docs/sso-rollout.md</code>.</p>",
        problem,
    )


class AuthState:
    """Builds the OIDC provider from config + secrets, rebuilding it when they change."""

    def __init__(self, svc):
        self.svc = svc
        self._key = None
        self.provider = None

    def settings(self):
        """(settings or None, problem string)."""
        try:
            s = cfgmod.oidc_settings(self.svc.cfg, cfgmod.load_secrets(self.svc.path))
        except ValueError as e:
            return None, str(e)
        except OSError as e:
            f = cfgmod.secrets_path(self.svc.path)
            log.error("cannot read %s: %s", f, e.strerror)
            return None, (
                f"Cannot read {f} ({e.strerror}); it must be owned by the service user: "
                f"sudo chown _dps {f}"
            )
        return s, ("" if s else "No identity provider is set.")

    def get(self):
        s, problem = self.settings()
        if not s:
            return None, None, problem
        key = json.dumps(s, sort_keys=True)  # any change (role_groups too) rebuilds it
        if key != self._key:
            self.provider, self._key = auth.Provider(s), key
        return s, self.provider, ""


def content_security_policy(page):
    """CSP allowing only the UI's one inline script, by hash (no inline handlers anywhere)."""
    scripts = re.findall(rb"<script>(.*?)</script>", page, re.S)
    hashes = " ".join(
        "'sha256-%s'" % base64.b64encode(hashlib.sha256(s).digest()).decode()
        for s in scripts
    )
    return (
        "default-src 'self'; "
        f"script-src {hashes or chr(39) + 'none' + chr(39)}; "
        "style-src 'self' 'unsafe-inline'; img-src 'self' data:; connect-src 'self'; "
        "object-src 'none'; base-uri 'none'; frame-ancestors 'none'; form-action 'self'"
    )


def make_handler(svc):
    page = resources.files("dps").joinpath("ui.html").read_bytes()
    csp = content_security_policy(page)
    authst = AuthState(svc)
    callbacks = {}  # client ip -> (count, window start)

    class H(BaseHTTPRequestHandler):
        server_version = "dps"

        def log_message(self, fmt, *a):
            # never log query strings: /auth/callback carries the authorization code and state
            log.debug(
                fmt, *(x.split("?", 1)[0] if isinstance(x, str) else x for x in a)
            )

        # -- plumbing
        def _send(self, code, body=b"", ctype="application/json", headers=()):
            if not isinstance(body, bytes):
                body = json.dumps(body).encode()
            self.send_response(code)
            self.send_header("Content-Type", ctype)
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Cache-Control", "no-store")
            self.send_header("X-Frame-Options", "DENY")
            self.send_header("Content-Security-Policy", csp)
            self.send_header("X-Content-Type-Options", "nosniff")
            self.send_header("Referrer-Policy", "no-referrer")
            if self._https():
                self.send_header("Strict-Transport-Security", "max-age=31536000")
            for k, v in headers:
                self.send_header(k, v)
            self.end_headers()
            self.wfile.write(body)

        def _html(self, code, body, headers=()):
            return self._send(code, body, "text/html; charset=utf-8", headers)

        def _json(self):
            n = int(self.headers.get("Content-Length") or 0)
            if n > 65536:
                raise ValueError("body too large")
            return json.loads(self.rfile.read(n) or b"{}")

        def _via_proxy(self):
            """True only for a request from a local reverse proxy (Caddy); forwarded headers are untrusted otherwise."""
            try:
                return ipaddress.ip_address(self.client_address[0]).is_loopback
            except ValueError:
                return False

        def _client_ip(self):
            xff = self.headers.get("X-Forwarded-For", "")
            if self._via_proxy() and xff:
                last = xff.split(",")[
                    -1
                ].strip()  # the proxy appends the address it saw
                try:
                    return str(ipaddress.ip_address(last))
                except ValueError:
                    pass
            return self.client_address[0]

        def _allowed(self):
            cidrs = svc.cfg["web"].get("allowed_cidrs") or []
            if not cidrs:
                return True
            ip = ipaddress.ip_address(self._client_ip())
            return any(ip in ipaddress.ip_network(c, strict=False) for c in cidrs)

        def _https(self):
            return cfgmod.public_url(svc.cfg).startswith("https://") or (
                self._via_proxy()
                and self.headers.get("X-Forwarded-Proto", "").lower() == "https"
            )

        def _cookie_name(self):
            return "__Host-dps" if self._https() else "dps"

        def _cookies(self):
            return SimpleCookie(self.headers.get("Cookie", ""))

        def _cookie(self, name, value, max_age, path="/", samesite="Strict"):
            c = f"{name}={value}; Path={path}; HttpOnly; SameSite={samesite}; Max-Age={max_age}"
            return ("Set-Cookie", c + ("; Secure" if self._https() else ""))

        def _session(self, settings):
            c = self._cookies().get(self._cookie_name())
            return c and auth.read_session(settings["session_secret"], c.value)

        def _actor(self, who=None, email=None):
            a = {"type": "user", "ip": self._client_ip()}
            if who:
                a.update(email=who["email"], role=who["role"])
            elif email:
                a["email"] = email
            return a

        def _same_origin(self, settings):
            """POSTs need X-DPS: 1, and when the browser says where it came from, it must be us."""
            if self.headers.get("X-DPS") != "1":
                return False
            u = urlsplit(settings["redirect_uri"])
            ours = f"{u.scheme}://{u.netloc}".lower()
            origin = self.headers.get("Origin")
            if origin is not None and origin.lower() != ours:
                return False
            site = self.headers.get("Sec-Fetch-Site")
            if site is not None and site not in ("same-origin", "none"):
                return False
            return True

        def _callback_allowed(self):
            ip, now = self._client_ip(), time.time()
            n, t0 = callbacks.get(ip, (0, now))
            if now - t0 > CALLBACK_WINDOW_S:
                n, t0 = 0, now
            callbacks[ip] = (n + 1, t0)
            if len(callbacks) > 10000:  # bound memory under a flood of spoofed IPs
                callbacks.clear()
            return n < CALLBACK_LIMIT

        def _audit(self, actor, action, result, error="", **fields):
            svc.event(actor, "-", action, result, error, **fields)

        # -- dispatch
        def _dispatch(self, method):
            try:
                if not self._allowed():
                    return self._send(403, {"error": "forbidden"})
                path = self.path.split("?")[0]
                if method == "GET" and path == "/":
                    pub = cfgmod.public_url(svc.cfg)
                    host = (self.headers.get("Host") or "").lower()
                    if pub and host != pub.split("://", 1)[1]:
                        return self._send(302, headers=[("Location", pub + "/")])
                    settings, _, problem = authst.get()
                    if not settings:
                        return self._html(200, setup_page(problem))
                    return self._html(200, page)
                if method == "GET" and path == "/healthz":
                    ok = svc.healthy()
                    return self._send(
                        200 if ok else 503,
                        {"ok": ok},
                        headers=[("X-DPS-Service", "dispctl")],
                    )
                settings, provider, problem = authst.get()
                if not settings:
                    return self._send(
                        503, {"error": "sign-in not configured: " + problem}
                    )
                if method == "GET" and path == "/auth/login":
                    return self._login(provider)
                if method == "GET" and path == "/auth/callback":
                    if not self._callback_allowed():
                        return self._send(
                            429, {"error": "too many sign-in attempts, wait a minute"}
                        )
                    return self._callback(settings, provider)
                need = min_role(method, path)
                who = self._session(settings)
                if not who:
                    return self._send(401, {"error": "sign-in required"})
                if method == "POST" and not self._same_origin(settings):  # CSRF guard
                    return self._send(403, {"error": "bad request"})
                if need is None:
                    return self._send(404, {"error": "not found"})
                if not auth.role_at_least(who["role"], need):
                    return self._send(403, {"error": f"needs the {need} role"})
                return self._api(method, path, who, provider)
            except (ValueError, KeyError, json.JSONDecodeError) as e:
                self._send(400, {"error": str(e)})
            except Exception:
                log.exception("request failed")
                self._send(500, {"error": "internal error"})

        do_GET = lambda self: self._dispatch("GET")
        do_POST = lambda self: self._dispatch("POST")

        # -- sign-in
        def _login(self, provider):
            try:
                url, state = provider.login_redirect()
            except auth.AuthError as e:
                log.error("sign-in unavailable: %s", e)
                return self._html(
                    502,
                    _page(
                        "Can't reach the identity provider",
                        '<p>Try again in a minute. <a href="/auth/login">Retry</a></p>',
                        str(e),
                    ),
                )
            st = parse_qs(urlsplit(url).query)["state"][0]
            return self._send(
                302,
                headers=[
                    ("Location", url),
                    self._cookie(
                        state_cookie_name(st), state, auth.STATE_TTL_S, "/auth", "Lax"
                    ),
                ],
            )

        def _callback(self, settings, provider):
            q = {k: v[0] for k, v in parse_qs(urlsplit(self.path).query).items()}
            name = state_cookie_name(q.get("state", ""))
            c = self._cookies().get(name) if name else None
            # clear only this sign-in's cookie; other tabs' sign-ins stay valid
            clear_state = [self._cookie(name, "", 0, "/auth", "Lax")] if c else []
            try:
                who = provider.complete(c.value if c else "", q)
            except auth.NotInGroup as e:
                self._audit(
                    self._actor(email=e.email or "unknown"),
                    "auth.denied",
                    "DENIED",
                    str(e),
                )
                return self._html(
                    403,
                    _page(
                        "You are not in a DisplayCTL group",
                        "<p>Ask IT to add you to dispctl-viewers, dispctl-operators or dispctl-admins in Okta.</p>",
                    ),
                    clear_state,
                )
            except auth.AuthError as e:
                self._audit(self._actor(), "auth.callback_error", "FAILED", str(e))
                return self._html(
                    400,
                    _page(
                        "Sign-in failed",
                        '<p><a href="/auth/login">Try again</a></p>',
                        str(e),
                    ),
                    clear_state,
                )
            self._audit(self._actor(who), "auth.login", "OK")
            tok = auth.make_session(settings["session_secret"], who)
            return self._send(
                302,
                headers=[
                    ("Location", "/"),
                    *clear_state,
                    self._cookie(self._cookie_name(), tok, auth.SESSION_S),
                ],
            )

        def _change(self, actor, disp, summary):
            svc.event(actor, disp, "config.change", "OK", summary=summary)

        # -- API (role already checked)
        def _api(self, method, path, who, provider):
            actor = self._actor(who)
            if method == "GET" and path == "/api/state":
                snap = svc.snapshot()
                snap["me"] = {k: who.get(k, "") for k in ("email", "name", "role")}
                return self._send(200, snap)
            if method == "POST" and path == "/api/logout":
                self._audit(actor, "auth.logout", "OK")
                pub = cfgmod.public_url(svc.cfg)
                return self._send(
                    200,
                    {
                        "ok": True,
                        "logout_url": provider.logout_url(pub + "/") if pub else None,
                    },
                    headers=[self._cookie(self._cookie_name(), "", 0)],
                )
            if method == "POST" and path == "/api/automation":
                en = bool(self._json()["enabled"])
                svc.mutate(lambda c: c["automation"].__setitem__("enabled", en))
                svc.event(
                    actor, "ALL", "AUTOMATION " + ("ENABLED" if en else "PAUSED"), "OK"
                )
                return self._send(200, {"ok": True})
            if method == "POST" and path == "/api/schedule":
                body = self._json()

                def f(cfg):
                    for d in cfgmod.DAYS:
                        if d in body:
                            s = body[d]
                            cfg["schedule"][d] = {
                                "enabled": bool(s["enabled"]),
                                "on": s["on"],
                                "off": s["off"],
                            }

                svc.mutate(f)
                days = ", ".join(d for d in cfgmod.DAYS if d in body)
                self._change(actor, "ALL", f"schedule changed: {days}")
                return self._send(200, {"ok": True})
            if method == "POST" and path == "/api/displays":
                body = self._json()
                added = {}

                def f(cfg):
                    added.update(cfgmod.make_display(cfg, body))
                    cfg["displays"].append(dict(added))

                svc.mutate(f)
                self._change(
                    actor,
                    added["name"],
                    f"display added: {added['id']} ({added['name']})",
                )
                return self._send(200, {"ok": True})
            m = re.fullmatch(
                r"/api/displays/([^/]+)/(delete|update|on|off|status|test)", path
            )
            if method == "POST" and m:
                did, act = m.groups()
                d = svc.display(did)
                if not d:
                    return self._send(404, {"error": "no such display"})
                if act == "delete":
                    svc.mutate(
                        lambda c: c.__setitem__(
                            "displays", [x for x in c["displays"] if x["id"] != did]
                        )
                    )
                    svc.state.pop(did, None)
                    self._change(actor, d["name"], f"display deleted: {did}")
                    return self._send(200, {"ok": True})
                if act == "update":
                    body = self._json()
                    changed = []

                    def f(cfg):
                        new = cfgmod.make_display(cfg, {**body, "id": did})
                        changed[:] = [k for k in new if new[k] != d.get(k)]
                        cfg["displays"] = [
                            new if x["id"] == did else x for x in cfg["displays"]
                        ]

                    svc.mutate(f)
                    fields = ", ".join(changed) or "no changes"
                    self._change(actor, d["name"], f"display updated: {did} ({fields})")
                    return self._send(200, {"ok": True})
                if act in ("on", "off"):
                    r = svc.manual(did, act == "on", actor)
                    return self._send(200, {"ok": r.ok, "error": r.error})
                r = svc.poll(d) if act == "status" else drivers.get_power(d)
                return self._send(
                    200,
                    {
                        "ok": r.ok,
                        "power": r.power,
                        "error": r.error,
                        "tx": r.tx.hex(" "),
                        "rx": r.rx.hex(" "),
                        "ms": r.latency_ms,
                    },
                )
            return self._send(404, {"error": "not found"})

    return H


def serve(svc, bind=None, port=None):
    web = svc.cfg["web"]
    addr = (bind or web["bind"], port or web["port"])
    srv = ThreadingHTTPServer(addr, make_handler(svc))
    srv.daemon_threads = True
    log.info("web UI on http://%s:%s", *addr)
    return srv
