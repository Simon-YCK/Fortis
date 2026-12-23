"""
Local-origin guard for the Fortis API (T-02).

Fortis serves its API and UI on http://127.0.0.1:<port>. The original app
added CORSMiddleware(allow_origins=["*"]) with no authentication, so any web
page open in the user's browser could read client engagements and chat
history, upload documents, delete engagements, and make the OS open paths
or URLs (see tools/security/attack_suite.py). Narrowing CORS alone does not
fix that: CORS only stops a page *reading* a response. A multipart form POST
is a "simple" request that the browser sends without asking, and a DNS-
rebinding page is same-origin from the browser's point of view, so CORS is
never consulted.

The UI is served from the same origin as the API, so it never needs CORS.
This middleware therefore enforces, on every HTTP and WebSocket request:

1. Host allowlist: the Host header must name a loopback host (127.0.0.1,
   localhost, ::1). A DNS-rebinding page reaches 127.0.0.1 under the
   attacker's domain name, so its Host header gives it away.
2. Same-origin only: if the browser sent an Origin header, it must equal
   http://<Host>, i.e. the request came from a Fortis page. "null" origins
   (sandboxed iframes, file:// pages) are refused.
3. Fetch metadata: if the browser sent Sec-Fetch-Site, it must be
   "same-origin" or "none" (the user typed the URL). This also covers
   cross-site requests that carry no Origin header, such as <img> or
   <script> tags and links from other sites.

Requests with neither Origin nor Sec-Fetch-Site (curl, the evaluation
harness, the desktop launcher's health check) are allowed: they come from
local programs, which are outside this threat model; a local program can
already read Fortis's data files directly.

Extra hosts/origins can be allowed for non-default setups, e.g. a headless
server reached over the LAN (comma-separated):
    FORTIS_ALLOWED_HOSTS=fortis.lan,192.168.1.20
    FORTIS_ALLOWED_ORIGINS=http://fortis.lan:8757
Allowed extra origins also receive CORS headers.
"""
import json
import os
from typing import Iterable, Optional

LOOPBACK_HOSTS = frozenset({"127.0.0.1", "localhost", "::1"})
_OK_FETCH_SITES = frozenset({"same-origin", "none"})


def _env_set(name: str) -> set:
    return {v.strip().lower() for v in os.getenv(name, "").split(",") if v.strip()}


def allowed_hosts() -> frozenset:
    return LOOPBACK_HOSTS | _env_set("FORTIS_ALLOWED_HOSTS")


def allowed_origins() -> frozenset:
    return frozenset(o.rstrip("/") for o in _env_set("FORTIS_ALLOWED_ORIGINS"))


def host_name(host_header: str) -> str:
    """'127.0.0.1:8757' -> '127.0.0.1', '[::1]:8757' -> '::1', 'LocalHost' -> 'localhost'."""
    h = (host_header or "").strip().lower()
    if h.startswith("["):
        return h[1:h.find("]")] if "]" in h else h[1:]
    return h.rsplit(":", 1)[0] if h.count(":") == 1 else h


def check_request(headers: dict, hosts: Iterable[str] = None, origins: Iterable[str] = None) -> Optional[str]:
    """Return None if the request may proceed, otherwise the reason it is refused.

    `headers` maps lower-case header names to values.
    """
    hosts = allowed_hosts() if hosts is None else frozenset(hosts)
    origins = allowed_origins() if origins is None else frozenset(origins)
    host = headers.get("host", "").strip().lower()

    if host_name(host) not in hosts:
        return "Host not allowed (Fortis only answers on 127.0.0.1 / localhost)"

    origin = headers.get("origin")
    if origin is not None:
        origin = origin.strip().lower().rstrip("/")
        if origin != f"http://{host}" and origin not in origins:
            return "Cross-origin request refused"

    site = headers.get("sec-fetch-site")
    if site is not None and site.strip().lower() not in _OK_FETCH_SITES:
        if origin is None or origin not in origins:
            return "Cross-site request refused"
    return None


class LocalOriginGuard:
    """Pure ASGI middleware (does not buffer streaming responses)."""

    def __init__(self, app):
        self.app = app

    async def __call__(self, scope, receive, send):
        if scope["type"] not in ("http", "websocket"):
            return await self.app(scope, receive, send)
        headers = {k.decode("latin-1").lower(): v.decode("latin-1") for k, v in scope.get("headers", [])}
        reason = check_request(headers)
        if reason is None:
            return await self.app(scope, receive, send)
        if scope["type"] == "websocket":
            return await send({"type": "websocket.close", "code": 1008})
        body = json.dumps({"detail": reason}).encode()
        await send({"type": "http.response.start", "status": 403,
                    "headers": [(b"content-type", b"application/json"),
                                (b"content-length", str(len(body)).encode())]})
        await send({"type": "http.response.body", "body": body})


def install(app) -> None:
    """Add the guard (outermost) and, only for explicitly allowed extra origins, CORS."""
    extra = sorted(allowed_origins())
    if extra:
        from fastapi.middleware.cors import CORSMiddleware
        app.add_middleware(CORSMiddleware, allow_origins=extra, allow_methods=["*"], allow_headers=["*"])
    app.add_middleware(LocalOriginGuard)  # added last = runs first
