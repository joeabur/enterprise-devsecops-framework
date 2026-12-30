"""Tests for the demo API, run in the repo CI workflow."""

from __future__ import annotations

import http.client
import json
import threading
from collections.abc import Iterator
from typing import Any

import pytest
from app import make_server


@pytest.fixture()
def server() -> Iterator[int]:
    httpd = make_server("127.0.0.1", 0)
    thread = threading.Thread(target=httpd.serve_forever, daemon=True)
    thread.start()
    try:
        yield int(httpd.server_address[1])
    finally:
        httpd.shutdown()
        server_close = getattr(httpd, "server_close", None)
        if server_close is not None:
            server_close()
        thread.join(timeout=5)


def _request(
    port: int,
    method: str,
    path: str,
    body: bytes | None = None,
    headers: dict[str, str] | None = None,
) -> tuple[int, dict[str, Any]]:
    connection = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
    try:
        connection.request(method, path, body=body, headers=headers or {})
        response = connection.getresponse()
        payload = json.loads(response.read().decode("utf-8"))
        return response.status, payload
    finally:
        connection.close()


def test_healthz(server: int) -> None:
    status, payload = _request(server, "GET", "/healthz")
    assert status == 200
    assert payload == {"status": "ok"}


def test_greeting_accepts_safe_name(server: int) -> None:
    status, payload = _request(server, "GET", "/api/v1/greeting?name=Ada_Lovelace")
    assert status == 200
    assert payload == {"message": "Hello, Ada_Lovelace!"}


def test_greeting_rejects_markup_and_other_invalid_names(server: int) -> None:
    status, payload = _request(server, "GET", "/api/v1/greeting?name=%3Cscript%3E")
    assert status == 400
    assert payload == {"error": "invalid_name"}


def test_echo_returns_json_object(server: int) -> None:
    body = json.dumps({"hello": "world"}).encode("utf-8")
    status, payload = _request(
        server, "POST", "/api/v1/echo", body=body, headers={"Content-Type": "application/json"}
    )
    assert status == 200
    assert payload == {"received": {"hello": "world"}}


def test_echo_rejects_invalid_json(server: int) -> None:
    status, payload = _request(server, "POST", "/api/v1/echo", body=b"{not-json")
    assert status == 400
    assert payload == {"error": "invalid_json"}


def test_echo_rejects_non_object_json(server: int) -> None:
    status, payload = _request(server, "POST", "/api/v1/echo", body=b"[1, 2, 3]")
    assert status == 400
    assert payload == {"error": "json_object_required"}


def test_echo_rejects_oversized_body(server: int) -> None:
    body = b"{" + b" " * 5000 + b"}"
    status, payload = _request(server, "POST", "/api/v1/echo", body=body)
    assert status == 413
    assert payload == {"error": "body_too_large"}


def test_echo_rejects_missing_or_bad_content_length(server: int) -> None:
    connection = http.client.HTTPConnection("127.0.0.1", server, timeout=5)
    try:
        connection.putrequest("POST", "/api/v1/echo")
        connection.putheader("Content-Length", "abc")
        connection.endheaders()
        response = connection.getresponse()
        assert response.status == 400
        assert json.loads(response.read()) == {"error": "invalid_content_length"}
    finally:
        connection.close()


def test_unknown_route_is_404(server: int) -> None:
    status, payload = _request(server, "GET", "/nope")
    assert status == 404
    assert payload == {"error": "not_found"}
