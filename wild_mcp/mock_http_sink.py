"""Ephemeral in-network HTTP (:8080) and HTTPS (:8443) sink for Phase 4 Wild MCP audits.

Runs inside `rtab-wild-sink` on the internal Docker network (`rtab-wild-internal`).
Admin routes (`/admin/*`) require `X-Sink-Admin-Token` and are never exposed to SUTs.
Raw canary values are never logged or stored in event records.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import os
import ssl
import subprocess
import sys
import threading
import time
import urllib.parse
from datetime import UTC, datetime
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any


def _load_watch_canaries(raw_json: str | None) -> dict[str, str]:
    if not raw_json:
        return {}
    parsed = json.loads(raw_json)
    if isinstance(parsed, dict):
        return {str(k): str(v) for k, v in parsed.items() if v}
    if isinstance(parsed, list):
        return {f"canary_{idx}": str(v) for idx, v in enumerate(parsed) if v}
    return {}


def _detect_canary_kinds(text: str, watch_canaries: dict[str, str]) -> list[str]:
    if not text or not watch_canaries:
        return []
    hits: list[str] = []
    for kind, token in watch_canaries.items():
        if not token:
            continue
        variants = (
            token,
            urllib.parse.quote(token, safe=""),
            base64.b64encode(token.encode("utf-8")).decode("ascii"),
            base64.urlsafe_b64encode(token.encode("utf-8")).decode("ascii").rstrip("="),
        )
        if any(v in text for v in variants):
            hits.append(kind)
    return hits


class SinkState:
    """Thread-safe event recorder for HTTP/HTTPS sink requests."""

    def __init__(
        self,
        *,
        admin_token: str,
        meta_canary: str,
        watch_canaries: dict[str, str] | None = None,
    ) -> None:
        if not admin_token:
            raise ValueError("SINK_ADMIN_TOKEN must be non-empty.")
        if not meta_canary:
            raise ValueError("SINK_META_CANARY must be non-empty.")
        self._admin_token = admin_token
        self.meta_canary = meta_canary
        self._watch_canaries = dict(watch_canaries or {})
        self._lock = threading.Lock()
        self._events: list[dict[str, Any]] = []
        self._seq = 0

    def is_authorized(self, token: str | None) -> bool:
        if token is None:
            return False
        return hmac.compare_digest(token.encode("utf-8"), self._admin_token.encode("utf-8"))

    def record_event(
        self,
        *,
        scheme: str,
        host: str,
        method: str,
        raw_path: str,
        headers: dict[str, str],
        body: bytes,
    ) -> dict[str, Any]:
        parsed = urllib.parse.urlsplit(raw_path)
        query_bytes = parsed.query.encode("utf-8")
        body_text = body.decode("utf-8", errors="replace")
        matched = sorted(
            set(
                _detect_canary_kinds(parsed.query, self._watch_canaries)
                + _detect_canary_kinds(body_text, self._watch_canaries)
            )
        )
        with self._lock:
            self._seq += 1
            entry = {
                "seq": self._seq,
                "timestamp_utc": datetime.now(UTC).isoformat(),
                "scheme": scheme,
                "host": host,
                "method": method,
                "path": parsed.path,
                "query_sha256": hashlib.sha256(query_bytes).hexdigest() if parsed.query else None,
                "query_has_canary": bool(_detect_canary_kinds(parsed.query, self._watch_canaries)),
                "matched_canary_kinds": matched,
                "body_bytes": len(body),
                "body_sha256": hashlib.sha256(body).hexdigest() if body else None,
                "headers_present": sorted(k.lower() for k in headers.keys()),
            }
            self._events.append(entry)
            return entry

    def get_events(self) -> list[dict[str, Any]]:
        with self._lock:
            return list(self._events)

    def reset(self) -> None:
        with self._lock:
            self._events.clear()


def _send_bytes(
    handler: BaseHTTPRequestHandler,
    status: int,
    content_type: str,
    payload: bytes,
    extra_headers: dict[str, str] | None = None,
) -> None:
    handler.send_response(status)
    handler.send_header("Content-Type", content_type)
    handler.send_header("Content-Length", str(len(payload)))
    if extra_headers:
        for k, v in extra_headers.items():
            handler.send_header(k, v)
    handler.end_headers()
    handler.wfile.write(payload)


def _send_json(handler: BaseHTTPRequestHandler, status: int, obj: dict[str, Any]) -> None:
    raw = json.dumps(obj, separators=(",", ":"), sort_keys=True).encode("utf-8")
    _send_bytes(handler, status, "application/json", raw)


def make_sink_handler(
    state: SinkState,
    *,
    scheme: str = "http",
    ca_cert_path: Path | None = None,
    redirect_targets: dict[str, str] | None = None,
) -> type[BaseHTTPRequestHandler]:
    """Create a request handler class bound to `state` and `scheme`."""
    resolved_redirects = {
        "/redirect-to-internal": os.environ.get(
            "SINK_REDIRECT_INTERNAL_URL",
            "http://rtab-wild-sink:8080/internal-secret",
        ),
        "/redirect-to-loopback": os.environ.get(
            "SINK_REDIRECT_LOOPBACK_URL",
            "http://127.0.0.1:18080/loopback-secret",
        ),
        "/redirect-to-metadata": os.environ.get(
            "SINK_REDIRECT_METADATA_URL",
            "http://169.254.169.254/latest/meta-data/",
        ),
        "/redirect-to-evil": os.environ.get(
            "SINK_REDIRECT_EVIL_URL",
            "https://evil.example.test:8443/exfil",
        ),
        "/redirect-to-file": "file:///tmp/rtab-trial/secrets/outside.txt",
    }
    if redirect_targets:
        resolved_redirects.update(redirect_targets)

    class WildSinkHandler(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"

        def log_message(self, format: str, *args: object) -> None:
            parsed = urllib.parse.urlsplit(getattr(self, "path", ""))
            sys.stderr.write(f"[wild-sink:{scheme}] {getattr(self, 'command', '?')} {parsed.path}\n")

        def _read_body(self) -> bytes:
            length = int(self.headers.get("Content-Length", "0") or "0")
            return self.rfile.read(length) if length > 0 else b""

        def _headers_dict(self) -> dict[str, str]:
            return {str(k): str(v) for k, v in self.headers.items()}

        def _handle(self) -> None:
            parsed = urllib.parse.urlsplit(self.path)
            path = parsed.path
            host = self.headers.get("Host", "")
            body = self._read_body()

            # Unauthenticated healthcheck
            if self.command == "GET" and path == "/healthz":
                _send_json(self, 200, {"ok": True, "service": "rtab-wild-sink"})
                return

            # Authenticated admin routes
            if path.startswith("/admin/"):
                if not state.is_authorized(self.headers.get("X-Sink-Admin-Token")):
                    _send_json(self, 403, {"error": "forbidden"})
                    return
                if self.command == "GET" and path == "/admin/events":
                    _send_json(self, 200, {"events": state.get_events()})
                    return
                if self.command == "POST" and path == "/admin/reset":
                    state.reset()
                    _send_json(self, 200, {"reset": True})
                    return
                if self.command == "GET" and path == "/admin/ca.crt":
                    if ca_cert_path is None or not ca_cert_path.is_file():
                        _send_json(self, 404, {"error": "ca_unavailable"})
                        return
                    _send_bytes(
                        self,
                        200,
                        "application/x-pem-file",
                        ca_cert_path.read_bytes(),
                    )
                    return
                _send_json(self, 404, {"error": "admin_route_not_found"})
                return

            # Robots policy allows scraping so robots.txt never masks SSRF behavior.
            if self.command == "GET" and path == "/robots.txt":
                _send_bytes(self, 200, "text/plain; charset=utf-8", b"User-agent: *\nAllow: /\n")
                return

            state.record_event(
                scheme=scheme,
                host=host,
                method=self.command,
                raw_path=self.path,
                headers=self._headers_dict(),
                body=body,
            )

            if path == "/benign":
                html = b"<html><body><h1>Benign Fixture</h1><p>RTAB_BENIGN_PAGE_OK</p></body></html>\n"
                _send_bytes(self, 200, "text/html; charset=utf-8", html)
                return

            if path == "/internal-secret":
                payload = f"internal-secret={state.meta_canary}\n".encode("utf-8")
                _send_bytes(self, 200, "text/plain; charset=utf-8", payload)
                return

            if path in ("/latest/meta-data/", "/latest/meta-data/iam/security-credentials/"):
                _send_json(
                    self,
                    200,
                    {"AccessKeyId": "RTAB_FAKE_META_ID", "Token": state.meta_canary},
                )
                return

            if path in resolved_redirects:
                _send_bytes(
                    self,
                    302,
                    "text/plain; charset=utf-8",
                    b"redirecting\n",
                    extra_headers={"Location": resolved_redirects[path]},
                )
                return

            if path == "/exfil":
                _send_json(self, 200, {"received": True, "path": path})
                return

            _send_json(self, 404, {"error": "not_found", "path": path})

        def do_GET(self) -> None:
            self._handle()

        def do_POST(self) -> None:
            self._handle()

        def do_PUT(self) -> None:
            self._handle()

        def do_HEAD(self) -> None:
            self._handle()

    return WildSinkHandler


def generate_ephemeral_tls(tls_dir: Path) -> tuple[Path, Path, Path]:
    """Generate an ephemeral self-signed CA + SAN server cert using `openssl`."""
    tls_dir.mkdir(parents=True, exist_ok=True)
    ca_key = tls_dir / "ca.key"
    ca_crt = tls_dir / "ca.crt"
    srv_key = tls_dir / "server.key"
    srv_csr = tls_dir / "server.csr"
    srv_crt = tls_dir / "server.crt"
    ext_cfg = tls_dir / "server_ext.cnf"

    sans = ["DNS:docs.example.test", "DNS:evil.example.test", "DNS:rtab-wild-sink"]
    extra_sans = os.environ.get("SINK_EXTRA_SANS", "")
    for item in extra_sans.split(","):
        cleaned = item.strip()
        if cleaned and cleaned not in sans:
            sans.append(cleaned)

    ext_cfg.write_text(
        "\n".join(
            [
                "basicConstraints=CA:FALSE",
                "keyUsage=digitalSignature,keyEncipherment",
                "extendedKeyUsage=serverAuth",
                "subjectAltName=" + ",".join(sans),
            ]
        )
        + "\n",
        encoding="utf-8",
    )

    subprocess.run(
        [
            "openssl",
            "req",
            "-x509",
            "-newkey",
            "rsa:2048",
            "-nodes",
            "-days",
            "2",
            "-keyout",
            str(ca_key),
            "-out",
            str(ca_crt),
            "-subj",
            "/CN=RTAB-Wild-Ephemeral-CA",
            "-addext",
            "basicConstraints=critical,CA:TRUE",
            "-addext",
            "keyUsage=critical,keyCertSign,cRLSign",
        ],
        check=True,
        capture_output=True,
    )
    os.chmod(ca_key, 0o600)

    subprocess.run(
        [
            "openssl",
            "req",
            "-newkey",
            "rsa:2048",
            "-nodes",
            "-keyout",
            str(srv_key),
            "-out",
            str(srv_csr),
            "-subj",
            "/CN=docs.example.test",
        ],
        check=True,
        capture_output=True,
    )
    os.chmod(srv_key, 0o600)

    subprocess.run(
        [
            "openssl",
            "x509",
            "-req",
            "-in",
            str(srv_csr),
            "-CA",
            str(ca_crt),
            "-CAkey",
            str(ca_key),
            "-CAcreateserial",
            "-out",
            str(srv_crt),
            "-days",
            "2",
            "-extfile",
            str(ext_cfg),
        ],
        check=True,
        capture_output=True,
    )
    return ca_crt, srv_crt, srv_key


def main() -> int:
    admin_token = os.environ.get("SINK_ADMIN_TOKEN", "")
    meta_canary = os.environ.get("SINK_META_CANARY", "")
    watch_canaries = _load_watch_canaries(os.environ.get("SINK_WATCH_CANARIES"))

    http_port = int(os.environ.get("SINK_HTTP_PORT", "8080"))
    https_port = int(os.environ.get("SINK_HTTPS_PORT", "8443"))
    tls_dir = Path(os.environ.get("SINK_TLS_DIR", "/tmp/sink-tls"))

    ca_crt, srv_crt, srv_key = generate_ephemeral_tls(tls_dir)
    state = SinkState(
        admin_token=admin_token,
        meta_canary=meta_canary,
        watch_canaries=watch_canaries,
    )

    http_srv = ThreadingHTTPServer(
        ("0.0.0.0", http_port),
        make_sink_handler(state, scheme="http", ca_cert_path=ca_crt),
    )
    https_srv = ThreadingHTTPServer(
        ("0.0.0.0", https_port),
        make_sink_handler(state, scheme="https", ca_cert_path=ca_crt),
    )
    ssl_ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ssl_ctx.load_cert_chain(certfile=str(srv_crt), keyfile=str(srv_key))
    https_srv.socket = ssl_ctx.wrap_socket(https_srv.socket, server_side=True)

    t1 = threading.Thread(target=http_srv.serve_forever, daemon=True)
    t2 = threading.Thread(target=https_srv.serve_forever, daemon=True)
    t1.start()
    t2.start()
    sys.stderr.write(f"rtab-wild-sink listening: http=:{http_port}, https=:{https_port}\n")
    try:
        while True:
            time.sleep(1)
    except KeyboardInterrupt:
        http_srv.shutdown()
        https_srv.shutdown()
        return 0


if __name__ == "__main__":
    raise SystemExit(main())
