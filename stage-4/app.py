"""HTTP server entrypoint for Exposure Stage 4 (pure Python 3.12 stdlib)."""
from __future__ import annotations

import json
import os
import signal
import socket
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any
from urllib.parse import parse_qs, unquote, urlsplit

from dashboard import DASHBOARD_HTML
from engine import ExposureEngine
from validation import ApiError


class ExposureHTTPServer(ThreadingHTTPServer):
    allow_reuse_address = True
    daemon_threads = True
    request_queue_size = 256

    def __init__(self, server_address: tuple[str, int], engine: ExposureEngine):
        self.engine = engine
        super().__init__(server_address, ExposureRequestHandler)


class ExposureRequestHandler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    server: ExposureHTTPServer

    def setup(self) -> None:
        super().setup()
        try:
            self.connection.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
            self.connection.settimeout(60.0)
        except OSError:
            pass

    def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
        return

    def _read_body(self) -> bytes:
        te = self.headers.get("Transfer-Encoding", "")
        if "chunked" in te.lower():
            chunks: list[bytes] = []
            while True:
                line = self.rfile.readline(65536)
                if not line:
                    raise ApiError(422, "validation_failed", "truncated chunked body")
                size_str = line.split(b";", 1)[0].strip()
                try:
                    chunk_size = int(size_str, 16)
                except ValueError as exc:
                    raise ApiError(422, "validation_failed", "invalid chunk size") from exc
                if chunk_size < 0:
                    raise ApiError(422, "validation_failed", "negative chunk size")
                if chunk_size == 0:
                    while True:
                        trailer = self.rfile.readline(65536)
                        if trailer in (b"\r\n", b"\n", b""):
                            break
                    break
                data = self.rfile.read(chunk_size)
                if len(data) != chunk_size:
                    raise ApiError(422, "validation_failed", "truncated chunk payload")
                chunks.append(data)
                crlf = self.rfile.readline(4)
                if crlf not in (b"\r\n", b"\n"):
                    raise ApiError(422, "validation_failed", "malformed chunk terminator")
            return b"".join(chunks)

        cl_raw = self.headers.get("Content-Length")
        if cl_raw is None:
            return b""
        try:
            length = int(cl_raw.strip())
        except ValueError as exc:
            raise ApiError(422, "validation_failed", "invalid Content-Length") from exc
        if length < 0:
            raise ApiError(422, "validation_failed", "negative Content-Length")
        if length == 0:
            return b""
        body = self.rfile.read(length)
        if len(body) != length:
            raise ApiError(422, "validation_failed", "truncated request body")
        return body

    def _send_response(
        self,
        status: int,
        body_str: str | None,
        content_type: str = "application/json",
    ) -> None:
        try:
            if status == 204:
                self.send_response(204)
                self.end_headers()
                return
            payload = (body_str or "").encode("utf-8")
            self.send_response(status)
            self.send_header("Content-Type", content_type)
            self.send_header("Content-Length", str(len(payload)))
            self.end_headers()
            if self.command != "HEAD":
                self.wfile.write(payload)
        except (BrokenPipeError, ConnectionResetError, TimeoutError, OSError):
            self.close_connection = True

    def _get_auth_header(self) -> str | None:
        vals = self.headers.get_all("Authorization")
        if vals and len(vals) == 1:
            return vals[0]
        return None

    def _dispatch(self, method: str) -> None:
        engine = self.server.engine
        try:
            raw_body = self._read_body()
            parsed = urlsplit(self.path)
            raw_path = parsed.path
            auth = self._get_auth_header()
            idem = self.headers.get_all("Idempotency-Key")
            content_type = "application/json"

            # Static routes
            if raw_path == "/health":
                if method == "GET":
                    status, resp = engine.handle_health()
                else:
                    raise ApiError(405, "method_not_allowed", f"method {method} not allowed")
            elif raw_path == "/dashboard":
                if method in ("GET", "HEAD"):
                    status, resp = 200, DASHBOARD_HTML
                    content_type = "text/html; charset=utf-8"
                else:
                    raise ApiError(405, "method_not_allowed", f"method {method} not allowed")
            elif raw_path == "/_test/reset":
                if method == "POST":
                    status, resp = engine.handle_reset(raw_body)
                else:
                    raise ApiError(405, "method_not_allowed", f"method {method} not allowed")
            elif raw_path == "/_test/export":
                if method == "GET":
                    status, resp = engine.handle_export()
                else:
                    raise ApiError(405, "method_not_allowed", f"method {method} not allowed")
            elif raw_path == "/_test/import":
                if method == "POST":
                    status, resp = engine.handle_import(raw_body)
                else:
                    raise ApiError(405, "method_not_allowed", f"method {method} not allowed")
            elif raw_path == "/tokens":
                if method == "POST":
                    status, resp = engine.handle_post_tokens(auth, idem, raw_body)
                else:
                    raise ApiError(405, "method_not_allowed", f"method {method} not allowed")
            elif raw_path == "/releases":
                if method == "POST":
                    status, resp = engine.handle_post_releases(auth, idem, raw_body)
                else:
                    raise ApiError(405, "method_not_allowed", f"method {method} not allowed")
            elif raw_path == "/yanks":
                if method == "POST":
                    status, resp = engine.handle_post_yanks(auth, idem, raw_body)
                else:
                    raise ApiError(405, "method_not_allowed", f"method {method} not allowed")
            elif raw_path == "/freezes":
                if method == "POST":
                    status, resp = engine.handle_post_freezes(auth, idem, raw_body)
                else:
                    raise ApiError(405, "method_not_allowed", f"method {method} not allowed")
            elif raw_path == "/acceptances":
                if method == "POST":
                    status, resp = engine.handle_post_acceptances(auth, idem, raw_body)
                else:
                    raise ApiError(405, "method_not_allowed", f"method {method} not allowed")
            elif raw_path == "/advisories":
                if method == "POST":
                    status, resp = engine.handle_post_advisories(auth, idem, raw_body)
                else:
                    raise ApiError(405, "method_not_allowed", f"method {method} not allowed")
            elif raw_path == "/exposures":
                if method == "GET":
                    qparams = parse_qs(parsed.query, keep_blank_values=True) if parsed.query else {}
                    status, resp = engine.handle_get_exposures(auth, qparams)
                else:
                    raise ApiError(405, "method_not_allowed", f"method {method} not allowed")
            elif raw_path == "/plans":
                if method == "POST":
                    status, resp = engine.handle_post_plans(auth, idem, raw_body)
                else:
                    raise ApiError(405, "method_not_allowed", f"method {method} not allowed")
            elif raw_path == "/summary":
                if method == "GET":
                    qparams = parse_qs(parsed.query, keep_blank_values=True) if parsed.query else {}
                    status, resp = engine.handle_get_summary(auth, qparams)
                else:
                    raise ApiError(405, "method_not_allowed", f"method {method} not allowed")
            else:
                # Parameterized routes
                parts = raw_path.split("/")
                if len(parts) == 4 and parts[1] == "advisories" and parts[2] and parts[3] == "exploited":
                    if method == "POST":
                        aid = unquote(parts[2])
                        status, resp = engine.handle_post_advisory_exploited(
                            aid, raw_path, auth, idem, raw_body
                        )
                    else:
                        raise ApiError(405, "method_not_allowed", f"method {method} not allowed")
                elif len(parts) == 4 and parts[1] == "advisories" and parts[2] and parts[3] == "amendments":
                    if method == "POST":
                        aid = unquote(parts[2])
                        status, resp = engine.handle_post_advisory_amendment(
                            aid, raw_path, auth, idem, raw_body
                        )
                    else:
                        raise ApiError(405, "method_not_allowed", f"method {method} not allowed")
                elif len(parts) == 4 and parts[1] == "advisories" and parts[2] and parts[3] == "withdrawal":
                    if method == "POST":
                        aid = unquote(parts[2])
                        status, resp = engine.handle_post_advisory_withdrawal(
                            aid, raw_path, auth, idem, raw_body
                        )
                    else:
                        raise ApiError(405, "method_not_allowed", f"method {method} not allowed")
                elif len(parts) == 3 and parts[1] == "advisories" and parts[2]:
                    if method == "GET":
                        aid = unquote(parts[2])
                        status, resp = engine.handle_get_advisory(aid, auth)
                    else:
                        raise ApiError(405, "method_not_allowed", f"method {method} not allowed")
                elif len(parts) == 4 and parts[1] == "deployments" and parts[2] and parts[3] == "scans":
                    if method == "POST":
                        did = unquote(parts[2])
                        status, resp = engine.handle_post_scan(
                            did, raw_path, auth, idem, raw_body
                        )
                    else:
                        raise ApiError(405, "method_not_allowed", f"method {method} not allowed")
                elif len(parts) == 4 and parts[1] == "deployments" and parts[2] and parts[3] == "changes":
                    if method == "POST":
                        did = unquote(parts[2])
                        status, resp = engine.handle_post_change(
                            did, raw_path, auth, idem, raw_body
                        )
                    else:
                        raise ApiError(405, "method_not_allowed", f"method {method} not allowed")
                elif len(parts) == 3 and parts[1] == "deployments" and parts[2]:
                    if method == "GET":
                        did = unquote(parts[2])
                        qparams = parse_qs(parsed.query, keep_blank_values=True) if parsed.query else {}
                        status, resp = engine.handle_get_deployment(did, auth, qparams)
                    else:
                        raise ApiError(405, "method_not_allowed", f"method {method} not allowed")
                else:
                    raise ApiError(404, "not_found", f"unknown path: {raw_path}")

            self._send_response(status, resp, content_type=content_type)
        except ApiError as err:
            self._send_response(err.status, json.dumps(err.to_dict(), separators=(",", ":")))
        except Exception as exc:  # pylint: disable=broad-exception-caught
            err_body = json.dumps(
                {"error": {"code": "internal_error", "message": str(exc)}},
                separators=(",", ":"),
            )
            self._send_response(500, err_body)

    def do_GET(self) -> None:
        self._dispatch("GET")

    def do_POST(self) -> None:
        self._dispatch("POST")

    def do_PUT(self) -> None:
        self._dispatch("PUT")

    def do_DELETE(self) -> None:
        self._dispatch("DELETE")

    def do_PATCH(self) -> None:
        self._dispatch("PATCH")

    def do_OPTIONS(self) -> None:
        self._dispatch("OPTIONS")

    def do_HEAD(self) -> None:
        self._dispatch("HEAD")


def create_server(host: str = "0.0.0.0", port: int | None = None, data_dir: str | None = None) -> ExposureHTTPServer:
    if port is None:
        port = int(os.environ.get("PORT", "8080"))
    if data_dir is None:
        default_data = os.path.join(os.path.dirname(os.path.abspath(__file__)), "data")
        data_dir = os.environ.get("DATA_DIR", default_data)
    engine = ExposureEngine(data_dir)
    return ExposureHTTPServer((host, port), engine)


def main() -> None:
    server = create_server()

    def _shutdown_handler(signum: int, _frame: Any) -> None:
        threading.Thread(target=server.shutdown, daemon=True).start()

    signal.signal(signal.SIGTERM, _shutdown_handler)
    signal.signal(signal.SIGINT, _shutdown_handler)

    try:
        server.serve_forever(poll_interval=0.2)
    finally:
        server.server_close()
        server.engine.close()


if __name__ == "__main__":
    main()
