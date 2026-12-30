"""Small dependency-free demo API used by the reusable DevSecOps pipeline."""

from __future__ import annotations

import json
import os
import re
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any
from urllib.parse import parse_qs, urlsplit

NAME_RE = re.compile(r"^[A-Za-z0-9 _-]{1,32}$")
MAX_BODY_BYTES = 4096


class Handler(BaseHTTPRequestHandler):
    server_version = "demo-app/1.0"

    def log_message(self, format: str, *args: Any) -> None:
        return

    def _send_json(self, status: int, payload: dict[str, Any]) -> None:
        body = json.dumps(payload).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("X-Content-Type-Options", "nosniff")
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self) -> None:
        parsed = urlsplit(self.path)
        if parsed.path == "/healthz":
            self._send_json(200, {"status": "ok"})
            return
        if parsed.path == "/api/v1/greeting":
            name = parse_qs(parsed.query).get("name", ["world"])[0]
            if not NAME_RE.fullmatch(name):
                self._send_json(400, {"error": "invalid_name"})
                return
            self._send_json(200, {"message": f"Hello, {name}!"})
            return
        self._send_json(404, {"error": "not_found"})

    def do_POST(self) -> None:
        if urlsplit(self.path).path != "/api/v1/echo":
            self._send_json(404, {"error": "not_found"})
            return
        raw_length = self.headers.get("Content-Length", "")
        if not raw_length.isascii() or not raw_length.isdigit():
            self._send_json(400, {"error": "invalid_content_length"})
            return
        length = int(raw_length)
        if length > MAX_BODY_BYTES:
            self._send_json(413, {"error": "body_too_large"})
            return
        body = self.rfile.read(length)
        try:
            data = json.loads(body.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError):
            self._send_json(400, {"error": "invalid_json"})
            return
        if not isinstance(data, dict):
            self._send_json(400, {"error": "json_object_required"})
            return
        self._send_json(200, {"received": data})


def make_server(host: str = "127.0.0.1", port: int = 0) -> ThreadingHTTPServer:
    return ThreadingHTTPServer((host, port), Handler)


def main() -> None:
    port = int(os.environ.get("PORT", "8080"))
    host = os.environ.get("BIND_HOST", "0.0.0.0")
    server = make_server(host, port)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()


if __name__ == "__main__":
    main()
