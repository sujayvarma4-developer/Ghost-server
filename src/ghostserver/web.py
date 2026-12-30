"""The dashboard's web server. It listens only on this computer."""

from __future__ import annotations

import hmac
import json
import secrets
import threading
import time
from http.cookies import CookieError, SimpleCookie
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

from .engine import Engine, FixError
from .report import html_report

STATIC = Path(__file__).parent / "static"
FILES = {"/": ("index.html", "text/html"), "/app.js": ("app.js", "text/javascript"), "/style.css": ("style.css", "text/css")}
SESSION_SECONDS = 8 * 3600
MAX_BODY = 10_000
MAX_WRONG = 5
LOCK_SECONDS = 30


class Access:
    """Two sign-in codes: a viewer can look, only an admin can change things."""

    def __init__(self, admin_code: str, viewer_code: str):
        self._codes = {"admin": admin_code, "viewer": viewer_code}
        self._sessions: dict[str, tuple[str, float]] = {}
        self._wrong, self._locked_until = 0, 0.0
        self._lock = threading.Lock()

    def sign_in(self, code: str) -> tuple[str, str] | None:
        with self._lock:
            if time.monotonic() < self._locked_until:
                raise PermissionError("Too many wrong codes. Wait 30 seconds.")
            for role, right in self._codes.items():
                if hmac.compare_digest(code.encode(), right.encode()):
                    self._wrong = 0
                    token = secrets.token_urlsafe(32)
                    self._sessions[token] = (role, time.monotonic() + SESSION_SECONDS)
                    return token, role
            self._wrong += 1
            if self._wrong >= MAX_WRONG:
                self._wrong, self._locked_until = 0, time.monotonic() + LOCK_SECONDS
            return None

    def role(self, token: str) -> str | None:
        with self._lock:
            role, ends = self._sessions.get(token, (None, 0.0))
            if role and time.monotonic() > ends:
                del self._sessions[token]
                return None
            return role

    def sign_out(self, token: str) -> None:
        with self._lock:
            self._sessions.pop(token, None)


def make_server(engine: Engine, access: Access, port: int) -> ThreadingHTTPServer:
    class Handler(BaseHTTPRequestHandler):
        server_version, sys_version = "GhostServer", ""
        timeout = 30

        def log_message(self, *_):
            pass

        def _send(self, status: int, body, kind: str = "application/json", extra: dict | None = None) -> None:
            data = body if isinstance(body, bytes) else json.dumps(body, ensure_ascii=False).encode()
            self.send_response(status)
            headers = {
                "Content-Type": f"{kind}; charset=utf-8", "Content-Length": str(len(data)), "Cache-Control": "no-store",
                "X-Content-Type-Options": "nosniff", "X-Frame-Options": "DENY", "Referrer-Policy": "no-referrer",
                "Content-Security-Policy": "default-src 'none'; script-src 'self'; style-src 'self'; connect-src 'self'; "
                                           "form-action 'none'; frame-ancestors 'none'; base-uri 'none'",
                **(extra or {}),
            }
            for name, value in headers.items():
                self.send_header(name, value)
            self.end_headers()
            self.wfile.write(data)

        def _own_host(self) -> bool:
            # Stops other websites from reaching this server through DNS tricks.
            here = self.server.server_address[1]
            return self.headers.get("Host", "") in (f"127.0.0.1:{here}", f"localhost:{here}")

        def _token(self) -> str:
            try:
                cookie = SimpleCookie(self.headers.get("Cookie", "")).get(f"ghost{self.server.server_address[1]}")
            except CookieError:
                return ""
            return cookie.value if cookie else ""

        def _cookie(self, value: str, age: int) -> dict:
            name = f"ghost{self.server.server_address[1]}"
            return {"Set-Cookie": f"{name}={value}; HttpOnly; SameSite=Strict; Path=/; Max-Age={age}"}

        def do_GET(self):
            if not self._own_host():
                return self._send(403, {"error": "Wrong address."})
            if self.path in FILES:
                name, kind = FILES[self.path]
                return self._send(200, (STATIC / name).read_bytes(), kind)
            role = access.role(self._token())
            if self.path not in ("/api/state", "/report.html"):
                return self._send(404, {"error": "Not found."})
            if not role:
                return self._send(401, {"error": "Please sign in."})
            if self.path == "/api/state":
                return self._send(200, {**engine.view(), "role": role})
            return self._send(200, html_report(engine.view()).encode(), "text/html", {
                "Content-Disposition": 'attachment; filename="ghostserver-report.html"'})

        def do_POST(self):
            # Browsers cannot send this content type from another site without asking first.
            if not self._own_host() or self.headers.get("Content-Type") != "application/json":
                return self._send(403, {"error": "Request refused."})
            try:
                size = int(self.headers.get("Content-Length", ""))
                if not 0 <= size <= MAX_BODY:
                    raise ValueError
                body = json.loads(self.rfile.read(size))
                if not isinstance(body, dict):
                    raise ValueError
            except ValueError:
                self.close_connection = True
                return self._send(400, {"error": "Bad request."})
            if self.path == "/api/sign-in":
                return self._sign_in(str(body.get("code", "")))
            role = access.role(self._token())
            if not role:
                return self._send(401, {"error": "Please sign in."})
            if self.path == "/api/sign-out":
                access.sign_out(self._token())
                return self._send(200, {}, extra=self._cookie("", 0))
            if role != "admin":
                engine.audit.add(role, "Refused: only an admin can do this", self.path)
                return self._send(403, {"error": "Only an admin can do this."})
            fix = str(body.get("fix", ""))
            actions = {
                "/api/scan": lambda: engine.scan(role),
                "/api/approve": lambda: engine.approve(fix, role),
                "/api/reject": lambda: engine.reject(fix, role),
                "/api/reconsider": lambda: engine.reconsider(fix, role),
                "/api/undo": lambda: engine.undo(role),
                "/api/reset": lambda: engine.reset(role),
            }
            if self.path not in actions:
                return self._send(404, {"error": "Not found."})
            try:
                actions[self.path]()
            except FixError as exc:
                return self._send(409, {"error": str(exc)})
            except Exception as exc:
                engine.audit.add("automatic", "An action failed", f"{self.path}: {type(exc).__name__}: {exc}")
                return self._send(500, {"error": f"That did not work ({type(exc).__name__}). See the activity log."})
            return self._send(200, {**engine.view(), "role": role})

        def _sign_in(self, code: str):
            try:
                result = access.sign_in(code)
            except PermissionError as exc:
                return self._send(429, {"error": str(exc)})
            if not result:
                engine.audit.add("unknown", "Wrong sign-in code")
                return self._send(401, {"error": "That code is not right."})
            token, role = result
            engine.audit.add(role, "Signed in")
            return self._send(200, {"role": role}, extra=self._cookie(token, SESSION_SECONDS))

    server = ThreadingHTTPServer(("127.0.0.1", port), Handler)
    server.daemon_threads = True
    return server
