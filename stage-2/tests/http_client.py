"""Pure Python 3.12 stdlib HTTP/1.1 client, httpx-compat shim, and process manager for Stage 2.

Zero external dependencies. The httpx shim is confined strictly to this test runner so
unmodified challenge-repo/challenges/exposure/test/world_1.py, world_2.py, and held.py
can be imported and executed directly with stdlib only.
"""
from __future__ import annotations

import http.client
import importlib
import json
import os
import pathlib
import shutil
import signal
import socket
import subprocess
import sys
import tempfile
import threading
import time
import types
import urllib.parse
import uuid
from dataclasses import dataclass
from typing import Any


CHALLENGE_TEST_DIR = pathlib.Path(
    "/home/ubuntu/dark-factory-oci/challenge-repo/challenges/exposure/test"
)
DEFAULT_APP_PATH = pathlib.Path(__file__).resolve().parent.parent / "app.py"
STAGE1_APP_PATH = pathlib.Path(__file__).resolve().parents[2] / "stage-1" / "app.py"

_UNSET = object()


class HTTPError(Exception):
    """Base HTTP client error (also exposed as httpx.HTTPError in the test shim)."""


class TimeoutException(HTTPError):
    """Request timeout error (also exposed as httpx.TimeoutException in the test shim)."""


@dataclass
class Response:
    """HTTP response matching the surface used by tests, world_1.py, and world_2.py."""
    status_code: int
    headers: dict[str, str]
    content: bytes
    elapsed: float

    @property
    def text(self) -> str:
        return self.content.decode("utf-8", errors="replace")

    def json(self) -> Any:
        return json.loads(self.content.decode("utf-8"))


class HttpClient:
    """Persistent HTTP/1.1 keep-alive client built purely on http.client."""

    def __init__(self, base_url: str, timeout: float = 1.0, token: str | None = None):
        self.base_url = base_url.rstrip("/")
        parsed = urllib.parse.urlsplit(self.base_url)
        if parsed.scheme != "http":
            raise ValueError(f"Only http:// URLs are supported, got {base_url!r}")
        self._host = parsed.hostname or "127.0.0.1"
        self._port = parsed.port or 80
        self._base_path = parsed.path.rstrip("/")
        self.timeout = float(timeout)
        self.token = token
        self._lock = threading.Lock()
        self._conn: http.client.HTTPConnection | None = None
        self.calls = 0
        self.slowest = 0.0
        self.slowest_endpoint = ""
        self.slowest_admin = 0.0

    def close(self) -> None:
        with self._lock:
            self._close_locked()

    def _close_locked(self) -> None:
        if self._conn is not None:
            try:
                self._conn.close()
            except OSError:
                pass
            self._conn = None

    def _build_target(self, path: str, params: dict[str, Any] | None) -> str:
        if not path.startswith("/"):
            path = "/" + path
        target = f"{self._base_path}{path}"
        if params:
            items = [(k, str(v)) for k, v in params.items() if v is not None]
            if items:
                sep = "&" if "?" in target else "?"
                target = f"{target}{sep}{urllib.parse.urlencode(items)}"
        return target

    def request(
        self,
        method: str,
        path: str,
        *,
        params: dict[str, Any] | None = None,
        headers: dict[str, str] | None = None,
        json: Any = _UNSET,  # noqa: A002
        raw_body: bytes | None = None,
        timeout: float | None = None,
        idempotency_key: str | None = None,
    ) -> Response:
        req_timeout = self.timeout if timeout is None else float(timeout)
        target = self._build_target(path, params)
        req_headers: dict[str, str] = {"Connection": "keep-alive"}
        if self.token is not None:
            req_headers["Authorization"] = f"Bearer {self.token}"
        if idempotency_key is not None:
            req_headers["Idempotency-Key"] = idempotency_key

        body_bytes: bytes | None = None
        if raw_body is not None:
            body_bytes = raw_body
            req_headers.setdefault("Content-Type", "application/json")
        elif json is not _UNSET:
            import json as _json
            body_bytes = _json.dumps(json, separators=(",", ":")).encode("utf-8")
            req_headers["Content-Type"] = "application/json"

        if headers:
            for k, v in headers.items():
                if v is None:
                    req_headers.pop(k, None)
                else:
                    req_headers[k] = v

        if body_bytes is not None:
            req_headers["Content-Length"] = str(len(body_bytes))

        with self._lock:
            last_err: Exception | None = None
            for attempt in range(2):
                reused = self._conn is not None
                if self._conn is None:
                    self._conn = http.client.HTTPConnection(
                        self._host, self._port, timeout=req_timeout
                    )
                else:
                    self._conn.timeout = req_timeout
                    if self._conn.sock is not None:
                        self._conn.sock.settimeout(req_timeout)

                started = time.monotonic()
                try:
                    self._conn.request(method.upper(), target, body=body_bytes, headers=req_headers)
                    raw_resp = self._conn.getresponse()
                    content = raw_resp.read()
                    elapsed = time.monotonic() - started
                    resp_headers = {k.lower(): v for k, v in raw_resp.getheaders()}
                    status_code = raw_resp.status
                    if raw_resp.will_close or resp_headers.get("connection", "").lower() == "close":
                        self._close_locked()
                except (TimeoutError, socket.timeout) as exc:
                    self._close_locked()
                    raise TimeoutException(
                        f"{method} {target} timed out after {req_timeout:g}s"
                    ) from exc
                except (
                    http.client.RemoteDisconnected,
                    http.client.BadStatusLine,
                    http.client.CannotSendRequest,
                    ConnectionResetError,
                    BrokenPipeError,
                ) as exc:
                    self._close_locked()
                    last_err = exc
                    if reused and attempt == 0:
                        continue
                    raise HTTPError(f"{method} {target} connection error: {exc}") from exc
                except (OSError, http.client.HTTPException) as exc:
                    self._close_locked()
                    raise HTTPError(f"{method} {target} failed: {exc}") from exc

                self.calls += 1
                if path.startswith("/_test/reset") or path.startswith("/_test/import"):
                    self.slowest_admin = max(self.slowest_admin, elapsed)
                else:
                    if elapsed > self.slowest:
                        self.slowest = elapsed
                        self.slowest_endpoint = f"{method.upper()} {path}"
                return Response(
                    status_code=status_code,
                    headers=resp_headers,
                    content=content,
                    elapsed=elapsed,
                )
            raise HTTPError(f"{method} {target} failed after reconnect: {last_err}")

    def get(self, path: str, **kwargs: Any) -> Response:
        return self.request("GET", path, **kwargs)

    def post(self, path: str, **kwargs: Any) -> Response:
        return self.request("POST", path, **kwargs)


class _HttpxShimClient:
    """Minimal httpx.Client adapter backed by stdlib HttpClient for world_1/world_2."""

    def __init__(self, base_url: str, timeout: float = 1.0):
        self.base_url = str(base_url).rstrip("/")
        self._client = HttpClient(self.base_url, timeout=timeout)

    def close(self) -> None:
        self._client.close()

    def request(
        self,
        method: str,
        path: str,
        *,
        params: dict[str, Any] | None = None,
        json: Any = _UNSET,  # noqa: A002
        headers: dict[str, str] | None = None,
        timeout: float | None = None,
    ) -> Response:
        return self._client.request(
            method, path, params=params, json=json, headers=headers, timeout=timeout
        )

    def get(self, path: str, **kwargs: Any) -> Response:
        return self.request("GET", path, **kwargs)

    def post(self, path: str, **kwargs: Any) -> Response:
        return self.request("POST", path, **kwargs)


def _shim_get(url: str, timeout: float = 5.0) -> Response:
    parsed = urllib.parse.urlsplit(url)
    base = f"{parsed.scheme}://{parsed.netloc}"
    path = parsed.path or "/"
    if parsed.query:
        path = f"{path}?{parsed.query}"
    c = HttpClient(base, timeout=timeout)
    try:
        return c.request("GET", path, timeout=timeout)
    finally:
        c.close()


def install_httpx_shim() -> None:
    """Install a stdlib-only httpx shim into sys.modules for unmodified world_1/world_2."""
    if "httpx" in sys.modules:
        return
    mod = types.ModuleType("httpx")
    mod.Client = _HttpxShimClient  # type: ignore[attr-defined]
    mod.Response = Response  # type: ignore[attr-defined]
    mod.HTTPError = HTTPError  # type: ignore[attr-defined]
    mod.TimeoutException = TimeoutException  # type: ignore[attr-defined]
    mod.get = _shim_get  # type: ignore[attr-defined]
    sys.modules["httpx"] = mod


def load_challenge_modules():
    """Import unmodified world_1, world_2, held, and fixtures (Stage 1 & Stage 2 only)."""
    install_httpx_shim()
    test_dir = str(CHALLENGE_TEST_DIR)
    if test_dir not in sys.path:
        sys.path.insert(0, test_dir)
    world_1 = importlib.import_module("world_1")
    world_2 = importlib.import_module("world_2")
    held = importlib.import_module("held")
    fixtures = importlib.import_module("fixtures")
    return world_1, world_2, held, fixtures


def allocate_free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        sock.bind(("127.0.0.1", 0))
        return int(sock.getsockname()[1])


class ServiceProcess:
    """Manages an isolated service subprocess (Stage 1 or Stage 2) with PORT & temp DATA_DIR."""

    def __init__(
        self,
        app_path: pathlib.Path = DEFAULT_APP_PATH,
        port: int | None = None,
        data_dir: pathlib.Path | None = None,
        python_exe: str = sys.executable,
    ):
        self.app_path = pathlib.Path(app_path).resolve()
        self.port = port if port is not None else allocate_free_port()
        self._owns_data_dir = data_dir is None
        self.data_dir = (
            pathlib.Path(tempfile.mkdtemp(prefix="stage2-data-"))
            if data_dir is None
            else pathlib.Path(data_dir)
        )
        self.data_dir.mkdir(parents=True, exist_ok=True)
        self._log_dir = pathlib.Path(tempfile.mkdtemp(prefix="stage2-logs-"))
        self._log_file_path = self._log_dir / "service.log"
        self._log_fh = None
        self.python_exe = python_exe
        self.proc: subprocess.Popen[bytes] | None = None

    @property
    def base_url(self) -> str:
        return f"http://127.0.0.1:{self.port}"

    def read_logs(self, max_chars: int = 4000) -> str:
        if not self._log_file_path.exists():
            return ""
        text = self._log_file_path.read_text(encoding="utf-8", errors="replace")
        return text[-max_chars:]

    def start(self, ready_timeout: float = 60.0) -> None:
        if not self.app_path.is_file():
            raise FileNotFoundError(f"Service entrypoint not found: {self.app_path}")
        if self.proc is not None and self.proc.poll() is None:
            raise RuntimeError("ServiceProcess is already running")

        env = os.environ.copy()
        env["PORT"] = str(self.port)
        env["DATA_DIR"] = str(self.data_dir)
        env["PYTHONUNBUFFERED"] = "1"

        self._log_fh = open(self._log_file_path, "ab")
        self.proc = subprocess.Popen(
            [self.python_exe, "-u", str(self.app_path)],
            cwd=str(self.app_path.parent),
            env=env,
            stdout=self._log_fh,
            stderr=subprocess.STDOUT,
        )
        self._wait_healthy(ready_timeout)

    def _wait_healthy(self, timeout: float) -> None:
        deadline = time.monotonic() + timeout
        probe = HttpClient(self.base_url, timeout=1.0)
        try:
            while time.monotonic() < deadline:
                if self.proc is not None and self.proc.poll() is not None:
                    rc = self.proc.returncode
                    raise RuntimeError(
                        f"Service exited early with code {rc}.\nLogs:\n{self.read_logs()}"
                    )
                try:
                    resp = probe.get("/health", timeout=1.0)
                    if resp.status_code == 200:
                        return
                except HTTPError:
                    pass
                time.sleep(0.05)
            raise TimeoutError(
                f"Service did not answer 200 on /health within {timeout}s.\nLogs:\n{self.read_logs()}"
            )
        finally:
            probe.close()

    def kill_sigkill(self) -> None:
        """Abruptly terminate with SIGKILL (kill -9), giving zero chance to shut down."""
        if self.proc is not None:
            if self.proc.poll() is None:
                os.kill(self.proc.pid, signal.SIGKILL)
            self.proc.wait(timeout=10)
            self.proc = None
        if self._log_fh is not None:
            self._log_fh.close()
            self._log_fh = None

    def stop(self) -> None:
        if self.proc is not None:
            if self.proc.poll() is None:
                self.proc.terminate()
                try:
                    self.proc.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    os.kill(self.proc.pid, signal.SIGKILL)
                    self.proc.wait(timeout=5)
            self.proc = None
        if self._log_fh is not None:
            self._log_fh.close()
            self._log_fh = None

    def cleanup(self) -> None:
        self.stop()
        if self._owns_data_dir and self.data_dir.exists():
            shutil.rmtree(self.data_dir, ignore_errors=True)
        if self._log_dir.exists():
            shutil.rmtree(self._log_dir, ignore_errors=True)


def new_key(prefix: str = "k") -> str:
    return f"{prefix}-{uuid.uuid4().hex}"


def assert_status(resp: Response, expected: int, msg: str = "") -> Response:
    if resp.status_code != expected:
        extra = f" ({msg})" if msg else ""
        raise AssertionError(
            f"Expected HTTP {expected}, got {resp.status_code}{extra}: {resp.text[:400]}"
        )
    return resp


def assert_error(resp: Response, expected_status: int, expected_code: str, msg: str = "") -> dict:
    assert_status(resp, expected_status, msg=msg)
    try:
        body = resp.json()
    except ValueError as exc:
        raise AssertionError(
            f"Expected JSON error body for {expected_status}, got {resp.text[:300]!r}"
        ) from exc
    if not isinstance(body, dict) or not isinstance(body.get("error"), dict):
        raise AssertionError(f"Missing error envelope in {body!r}")
    err = body["error"]
    if err.get("code") != expected_code:
        extra = f" ({msg})" if msg else ""
        raise AssertionError(
            f"Expected error code {expected_code!r}, got {err.get('code')!r}{extra}: {body!r}"
        )
    if not isinstance(err.get("message"), str) or not err["message"].strip():
        raise AssertionError(f"Expected non-empty error.message string in {body!r}")
    return body


def make_fleet_clients(
    base_url: str,
    reset_body: dict[str, Any],
    *,
    timeout: float = 1.0,
) -> tuple[dict[str, HttpClient], list[HttpClient]]:
    """Reset the service to reset_body and return named caller clients + list to close."""
    admin = HttpClient(base_url, timeout=10.0)
    try:
        resp = admin.post("/_test/reset", json=reset_body, timeout=10.0)
        assert_status(resp, 204, "POST /_test/reset")
    finally:
        admin.close()

    all_clients: list[HttpClient] = []

    def mk(tok: str | None) -> HttpClient:
        c = HttpClient(base_url, timeout=timeout, token=tok)
        all_clients.append(c)
        return c

    callers: dict[str, HttpClient] = {
        "anon": mk(None),
        "feed": mk(reset_body["feed_token"]),
        "scanner": mk(reset_body["scanner_token"]),
        "ops": mk(reset_body["ops_token"]),
    }
    for team in reset_body["teams"]:
        callers[f"team:{team['team_id']}"] = mk(team["token"])
    return callers, all_clients


def record_client_latency(tracker: dict[str, Any], clients: list[HttpClient]) -> None:
    for c in clients:
        if c.slowest > tracker.get("slowest", 0.0):
            tracker["slowest"] = c.slowest
            tracker["slowest_endpoint"] = c.slowest_endpoint
        if c.slowest_admin > tracker.get("slowest_admin", 0.0):
            tracker["slowest_admin"] = c.slowest_admin
