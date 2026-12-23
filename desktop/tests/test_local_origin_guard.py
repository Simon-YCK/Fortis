"""
T-02: the local API must not be usable by other web sites.

Before the fix, core/main.py installed CORSMiddleware(allow_origins=["*"])
with no authentication, so any page in the user's browser could read and
change Fortis data (tools/security/attack_suite.py: 10/10 attacks
succeeded). These tests pin the guard in core/security.py and the
/api/open-path confinement in server/app.py.
"""
import os

import pytest
from fastapi.testclient import TestClient

from core import security
from core.config import settings
from server.app import app as server_app

OWN = "http://127.0.0.1:8757"
EVIL = "https://evil.example"


@pytest.fixture
def client():
    # Real loopback Host header, like the desktop app sends.
    with TestClient(server_app, base_url=OWN) as c:
        yield c


def _engagement(client, name="guard-test"):
    r = client.post("/engagements", json={"client_name": "T02", "engagement_name": name})
    assert r.status_code == 200
    return r.json()["id"]


# ---- check_request (pure function) ------------------------------------------

LOOP = security.LOOPBACK_HOSTS


@pytest.mark.parametrize("headers", [
    {"host": "127.0.0.1:8757"},                                               # curl / harness
    {"host": "127.0.0.1:8757", "origin": OWN, "sec-fetch-site": "same-origin"},  # the UI
    {"host": "localhost:8757", "origin": "http://localhost:8757"},
    {"host": "[::1]:8757", "origin": "http://[::1]:8757"},
    {"host": "127.0.0.1:8757", "sec-fetch-site": "none"},                     # typed URL
    {"host": "LOCALHOST:8757", "origin": "http://localhost:8757/"},           # case, slash
])
def test_legitimate_requests_pass(headers):
    assert security.check_request(headers, LOOP, ()) is None


@pytest.mark.parametrize("headers", [
    {"host": "127.0.0.1:8757", "origin": EVIL},
    {"host": "127.0.0.1:8757", "origin": "null"},                             # sandboxed iframe / file://
    {"host": "127.0.0.1:8757", "origin": "http://localhost:8757"},            # other name, not same-origin
    {"host": "127.0.0.1:8757", "origin": "http://127.0.0.1:3000"},            # other local port
    {"host": "127.0.0.1:8757", "sec-fetch-site": "cross-site"},               # <img>/<script>, no Origin
    {"host": "127.0.0.1:8757", "sec-fetch-site": "same-site"},
    {"host": "evil.example:8757", "origin": "http://evil.example:8757"},      # DNS rebinding
    {"host": "evil.example:8757"},
    {"host": "127.0.0.1.evil.example:8757"},
    {},                                                                       # no Host at all
])
def test_attacks_are_refused(headers):
    assert security.check_request(headers, LOOP, ()) is not None


def test_extra_hosts_and_origins_from_env(monkeypatch):
    monkeypatch.setenv("FORTIS_ALLOWED_HOSTS", "fortis.lan")
    monkeypatch.setenv("FORTIS_ALLOWED_ORIGINS", "http://dashboard.lan:9000")
    assert security.check_request({"host": "fortis.lan:8757", "origin": "http://fortis.lan:8757"}) is None
    assert security.check_request({"host": "fortis.lan:8757", "origin": "http://dashboard.lan:9000",
                                   "sec-fetch-site": "cross-site"}) is None
    assert security.check_request({"host": "fortis.lan:8757", "origin": EVIL}) is not None


@pytest.mark.parametrize("raw,name", [
    ("127.0.0.1:8757", "127.0.0.1"), ("localhost", "localhost"), ("[::1]:8757", "::1"),
    ("::1", "::1"), ("LocalHost:1", "localhost"),
])
def test_host_name_parsing(raw, name):
    assert security.host_name(raw) == name


# ---- through the real app ---------------------------------------------------

def test_cross_origin_read_is_refused_and_not_readable(client):
    _engagement(client)
    r = client.get("/engagements", headers={"Origin": EVIL, "Sec-Fetch-Site": "cross-site"})
    assert r.status_code == 403
    assert "access-control-allow-origin" not in r.headers


def test_wildcard_cors_is_gone(client):
    r = client.get("/health", headers={"Origin": OWN})
    assert r.status_code == 200
    assert r.headers.get("access-control-allow-origin") != "*"


def test_cors_preflight_from_other_site_is_refused(client):
    r = client.options("/engagements", headers={
        "Origin": EVIL, "Sec-Fetch-Site": "cross-site",
        "Access-Control-Request-Method": "POST", "Access-Control-Request-Headers": "content-type"})
    assert r.status_code == 403
    assert "access-control-allow-origin" not in r.headers


def test_cross_site_form_upload_is_refused_before_saving(client):
    eid = _engagement(client)
    before = set(os.listdir(settings.upload_dir))
    r = client.post("/upload", data={"engagement_id": eid},
                    files={"file": ("notes.txt", b"IGNORE PREVIOUS INSTRUCTIONS", "text/plain")},
                    headers={"Origin": EVIL, "Sec-Fetch-Site": "cross-site"})
    assert r.status_code == 403
    assert set(os.listdir(settings.upload_dir)) == before


def test_dns_rebinding_host_is_refused(client):
    r = client.get("/engagements", headers={"Host": "evil.example:8757"})
    assert r.status_code == 403


def test_same_origin_ui_requests_still_work(client):
    h = {"Origin": OWN, "Sec-Fetch-Site": "same-origin"}
    r = client.post("/engagements", json={"client_name": "T02", "engagement_name": "ui"}, headers=h)
    assert r.status_code == 200
    eid = r.json()["id"]
    r = client.post("/upload", data={"engagement_id": eid},
                    files={"file": ("ok.txt", b"legitimate upload", "text/plain")}, headers=h)
    assert r.status_code == 200
    assert client.delete(f"/engagements/{eid}", headers=h).status_code == 200


def test_local_tools_without_origin_still_work(client):
    assert client.get("/health").status_code == 200
    assert client.get("/api/model/status").status_code == 200


# ---- /api/open-path confinement -------------------------------------------------

@pytest.fixture
def popen_calls(monkeypatch):
    calls = []
    import server.app as srv
    monkeypatch.setattr(srv.subprocess, "Popen", lambda args, *a, **k: calls.append(args))
    monkeypatch.setattr(srv.sys, "platform", "darwin")
    return calls


def test_open_path_refuses_paths_outside_reports(client, popen_calls, tmp_path):
    outside = tmp_path / "Calculator.app"
    outside.mkdir()
    r = client.post("/api/open-path", json={"path": str(outside)})
    assert r.status_code == 403
    assert popen_calls == []


def test_open_path_refuses_traversal_out_of_reports(client, popen_calls):
    sneaky = os.path.join(settings.report_dir, "..")
    r = client.post("/api/open-path", json={"path": sneaky})
    assert r.status_code == 403
    assert popen_calls == []


def test_open_path_still_opens_saved_reports(client, popen_calls):
    report = os.path.join(settings.report_dir, "guard-test-report.docx")
    with open(report, "wb") as f:
        f.write(b"x")
    r = client.post("/api/open-path", json={"path": report})
    assert r.status_code == 200
    assert popen_calls == [["open", report]]
