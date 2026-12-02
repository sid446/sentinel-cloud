"""Read-mostly HTTP API and dashboard, standard library only.

Findings are a map of how to attack you, so the API is locked down by default:
loopback bind, bearer token, Host header allow-list (blocks DNS rebinding) and a
strict Content-Security-Policy.
"""

from __future__ import annotations

import hmac
import json
import logging
import threading
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

from . import detection, engine, inventory
from .store import Store

WEB = Path(__file__).parent / "web"
STATIC = {
    "/": ("index.html", "text/html; charset=utf-8"),
    "/app.js": ("app.js", "text/javascript; charset=utf-8"),
    "/style.css": ("style.css", "text/css; charset=utf-8"),
}
SECTIONS = {
    "/api/findings": "findings",
    "/api/paths": "attack_paths",
    "/api/remediations": "remediations",
    "/api/alerts": "alerts",
    "/api/gaps": "coverage_gaps",
}
HEADERS = {
    "Content-Security-Policy": "default-src 'self'; frame-ancestors 'none'; base-uri 'none'",
    "X-Content-Type-Options": "nosniff",
    "Referrer-Policy": "no-referrer",
    "Cache-Control": "no-store",
}
log = logging.getLogger("cloudsentinel.api")


class Service:
    """Holds the latest report and re-runs the analysis on demand."""

    def __init__(self, snapshot_path: str, events_path: str | None, db_path: str):
        self.snapshot_path = snapshot_path
        self.events_path = events_path
        self.store = Store(db_path)
        self._lock = threading.Lock()
        self.report: dict = {}
        self.rescan()

    def rescan(self) -> dict:
        with self._lock:
            snapshot = inventory.load_file(self.snapshot_path)
            events = detection.load_events(self.events_path) if self.events_path else []
            report = engine.analyze(snapshot, events)
            report["drift"] = self.store.save(report)
            self.report = report
            return report


def make_handler(service: Service, token: str, allowed_hosts: set):
    expected = f"Bearer {token}".encode()

    class Handler(BaseHTTPRequestHandler):
        server_version = "CloudSentinel"
        sys_version = ""
        timeout = 15

        def _send(self, status: int, body: bytes, content_type: str) -> None:
            self.send_response(status)
            self.send_header("Content-Type", content_type)
            self.send_header("Content-Length", str(len(body)))
            for name, value in HEADERS.items():
                self.send_header(name, value)
            self.end_headers()
            self.wfile.write(body)

        def _json(self, payload, status: int = HTTPStatus.OK) -> None:
            self._send(status, json.dumps(payload).encode(), "application/json")

        def _guard(self) -> bool:
            """Check Host for every request and the token for every API request."""
            if self.headers.get("Host", "").lower() not in allowed_hosts:
                self._json({"error": "host not allowed"}, HTTPStatus.FORBIDDEN)
                return False
            if self.path.startswith("/api/") and self.path != "/api/health":
                supplied = self.headers.get("Authorization", "").encode()
                if not hmac.compare_digest(supplied, expected):
                    self._json({"error": "unauthorized"}, HTTPStatus.UNAUTHORIZED)
                    return False
            return True

        def do_GET(self) -> None:  # noqa: N802 (name required by BaseHTTPRequestHandler)
            if not self._guard():
                return
            path = self.path.split("?", 1)[0]
            report = service.report
            if path in STATIC:
                name, content_type = STATIC[path]
                self._send(HTTPStatus.OK, (WEB / name).read_bytes(), content_type)
            elif path == "/api/health":
                self._json({"status": "ok"})
            elif path == "/api/summary":
                keys = ("account_id", "generated_at", "summary", "drift")
                self._json({k: report[k] for k in keys})
            elif path in SECTIONS:
                self._json(report[SECTIONS[path]])
            elif path == "/api/history":
                self._json(service.store.history(report["account_id"]))
            else:
                self._json({"error": "not found"}, HTTPStatus.NOT_FOUND)

        def do_POST(self) -> None:  # noqa: N802
            if not self._guard():
                return
            if self.path != "/api/rescan":
                self._json({"error": "not found"}, HTTPStatus.NOT_FOUND)
                return
            try:
                report = service.rescan()
            except Exception:  # keep internals out of the response
                log.exception("rescan failed")
                self._json({"error": "rescan failed, see server log"},
                           HTTPStatus.INTERNAL_SERVER_ERROR)
                return
            self._json({"summary": report["summary"], "drift": report["drift"]})

        def log_message(self, fmt: str, *args) -> None:
            log.info("%s %s", self.address_string(), fmt % args)

    return Handler


def create_server(service: Service, token: str, host: str = "127.0.0.1", port: int = 8000,
                  extra_hosts: tuple = ()) -> ThreadingHTTPServer:
    server = ThreadingHTTPServer((host, port), BaseHTTPRequestHandler)
    bound = server.server_address[1]
    allowed = {f"127.0.0.1:{bound}", f"localhost:{bound}", *(h.lower() for h in extra_hosts)}
    server.RequestHandlerClass = make_handler(service, token, allowed)
    return server
