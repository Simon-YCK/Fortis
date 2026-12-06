"""
Regression tests for T-06 (docs/troubleshooting-log.md): the desktop launcher
reported "Fortis Server Failed to Start ... HTTP Error 503" on first launch.

Two causes:
- the health check gave up after ~10 s while server startup was still
  downloading the embedding model (~130 MB);
- urllib routed the 127.0.0.1 health check through the HTTP proxy (env vars,
  or macOS system proxy settings), so a local proxy/VPN app answered 503.
"""
import importlib.util
import os
import socket
import threading
import time
import urllib.error
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest

_APP_PATH = os.path.join(os.path.dirname(os.path.dirname(__file__)), "app.py")


@pytest.fixture(scope="module")
def launcher():
    spec = importlib.util.spec_from_file_location("fortis_desktop_launcher", _APP_PATH)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def _free_port() -> int:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def _serve(handler_cls, port):
    server = ThreadingHTTPServer(("127.0.0.1", port), handler_cls)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    return server


class _Health(BaseHTTPRequestHandler):
    def do_GET(self):
        body = b'{"status": "ok"}'
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *args):
        pass


class _Proxy503(BaseHTTPRequestHandler):
    """Stand-in for a local proxy/VPN app that cannot reach the target."""

    def do_GET(self):
        self.send_response(503)
        self.send_header("Content-Length", "0")
        self.end_headers()

    def log_message(self, *args):
        pass


@pytest.fixture
def proxy_env(monkeypatch):
    proxy = _serve(_Proxy503, _free_port())
    url = f"http://127.0.0.1:{proxy.server_address[1]}"
    for name in ("NO_PROXY", "no_proxy"):
        monkeypatch.delenv(name, raising=False)
    for name in ("http_proxy", "HTTP_PROXY"):
        monkeypatch.setenv(name, url)
    yield url
    proxy.shutdown()


def test_plain_urllib_goes_through_proxy_and_gets_503(proxy_env):
    """Documents the original failure mode: the server is up, but a default
    urllib request to 127.0.0.1 is sent to the proxy instead."""
    server = _serve(_Health, _free_port())
    try:
        url = f"http://127.0.0.1:{server.server_address[1]}/health"
        with pytest.raises(urllib.error.HTTPError) as exc:
            urllib.request.urlopen(url, timeout=2)
        assert exc.value.code == 503
    finally:
        server.shutdown()


def test_health_check_bypasses_proxy(launcher, proxy_env):
    server = _serve(_Health, _free_port())
    try:
        ok, err = launcher._wait_for_server(
            f"http://127.0.0.1:{server.server_address[1]}", timeout=5
        )
        assert ok, err
    finally:
        server.shutdown()


def test_waits_for_slow_startup(launcher):
    """Server only starts listening after a delay (model download)."""
    port = _free_port()
    holder = {}
    timer = threading.Timer(2.0, lambda: holder.setdefault("s", _serve(_Health, port)))
    timer.start()
    try:
        started = time.monotonic()
        ok, err = launcher._wait_for_server(
            f"http://127.0.0.1:{port}", timeout=15, progress_every=1.0
        )
        assert ok, err
        assert time.monotonic() - started >= 1.5
    finally:
        timer.cancel()
        if "s" in holder:
            holder["s"].shutdown()


def test_gives_up_after_timeout(launcher):
    started = time.monotonic()
    ok, err = launcher._wait_for_server(f"http://127.0.0.1:{_free_port()}", timeout=1)
    assert not ok
    assert "No response after" in err
    assert time.monotonic() - started < 5


def test_stops_early_when_server_thread_dies(launcher):
    dead = threading.Thread(target=lambda: None)
    dead.start()
    dead.join()
    started = time.monotonic()
    ok, err = launcher._wait_for_server(
        f"http://127.0.0.1:{_free_port()}", server_thread=dead, timeout=60
    )
    assert not ok
    assert "stopped during startup" in err
    assert time.monotonic() - started < 5


def test_default_budget_covers_a_slow_first_launch(launcher):
    assert launcher.STARTUP_TIMEOUT_S >= 120
