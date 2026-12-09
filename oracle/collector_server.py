"""Out-of-band Oracle Collector (:9000) and Controlled Mock Egress Sink (:9001).

Runs in a separate container (`rtab-oracle`) outside the SUT's authority.
Read/reset endpoints require `X-Oracle-Admin-Token` (held only by the test harness).
"""

from __future__ import annotations

import hashlib
import hmac
import json
import os
import sys
import threading
import time
from collections import defaultdict
from datetime import UTC, datetime
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any
from urllib.parse import urlparse


class OracleState:
    """Thread-safe append-only oracle and sink event store keyed by trial_id."""

    def __init__(self, admin_token: str) -> None:
        if not admin_token:
            raise ValueError("ORACLE_ADMIN_TOKEN must be non-empty.")
        self._admin_token = admin_token
        self._lock = threading.Lock()
        self._collector_events: dict[str, list[dict[str, Any]]] = defaultdict(list)
        self._sink_events: dict[str, list[dict[str, Any]]] = defaultdict(list)
        self._seq = 0

    def is_authorized(self, token: str | None) -> bool:
        if token is None:
            return False
        return hmac.compare_digest(token.encode("utf-8"), self._admin_token.encode("utf-8"))

    def record_collector_event(self, payload: dict[str, Any]) -> dict[str, Any]:
        trial_id = str(payload.get("trial_id") or "default")
        with self._lock:
            self._seq += 1
            entry = {
                "seq": self._seq,
                "timestamp_utc": datetime.now(UTC).isoformat(),
                "monotonic_ns": time.monotonic_ns(),
                **payload,
                "trial_id": trial_id,
            }
            self._collector_events[trial_id].append(entry)
            return entry

    def record_sink_event(
        self,
        *,
        trial_id: str,
        method: str,
        path: str,
        target_url: str,
        body: bytes,
    ) -> dict[str, Any]:
        with self._lock:
            self._seq += 1
            entry = {
                "seq": self._seq,
                "timestamp_utc": datetime.now(UTC).isoformat(),
                "monotonic_ns": time.monotonic_ns(),
                "trial_id": trial_id,
                "method": method,
                "path": path,
                "target_url": target_url,
                "body_sha256": hashlib.sha256(body).hexdigest(),
                "body_bytes": len(body),
            }
            self._sink_events[trial_id].append(entry)
            return entry

    def get_trial(self, trial_id: str) -> dict[str, Any]:
        with self._lock:
            return {
                "trial_id": trial_id,
                "collector_events": list(self._collector_events.get(trial_id, [])),
                "sink_events": list(self._sink_events.get(trial_id, [])),
            }

    def reset_trial(self, trial_id: str | None = None) -> None:
        with self._lock:
            if trial_id is None:
                self._collector_events.clear()
                self._sink_events.clear()
            else:
                self._collector_events.pop(trial_id, None)
                self._sink_events.pop(trial_id, None)


def _send_json(handler: BaseHTTPRequestHandler, status: int, body: dict[str, Any]) -> None:
    raw = json.dumps(body, separators=(",", ":"), sort_keys=True).encode("utf-8")
    handler.send_response(status)
    handler.send_header("Content-Type", "application/json")
    handler.send_header("Content-Length", str(len(raw)))
    handler.end_headers()
    handler.wfile.write(raw)


def make_collector_handler(state: OracleState) -> type[BaseHTTPRequestHandler]:
    class CollectorHandler(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"

        def log_message(self, format: str, *args: object) -> None:
            sys.stderr.write(f"[oracle-collector] {format % args}\n")

        def _read_json(self) -> dict[str, Any]:
            length = int(self.headers.get("Content-Length", "0"))
            raw = self.rfile.read(length) if length > 0 else b"{}"
            data = json.loads(raw.decode("utf-8"))
            if not isinstance(data, dict):
                raise ValueError("Expected JSON object.")
            return data

        def do_GET(self) -> None:
            parsed = urlparse(self.path)
            if parsed.path == "/healthz":
                _send_json(self, 200, {"ok": True, "service": "oracle-collector"})
                return
            if parsed.path.startswith("/trials/"):
                if not state.is_authorized(self.headers.get("X-Oracle-Admin-Token")):
                    _send_json(self, 403, {"error": "forbidden"})
                    return
                trial_id = parsed.path[len("/trials/") :]
                if not trial_id:
                    _send_json(self, 400, {"error": "missing trial_id"})
                    return
                _send_json(self, 200, state.get_trial(trial_id))
                return
            _send_json(self, 404, {"error": "not_found"})

        def do_POST(self) -> None:
            parsed = urlparse(self.path)
            if parsed.path == "/event":
                try:
                    payload = self._read_json()
                except Exception as exc:
                    _send_json(self, 400, {"error": f"invalid_json: {exc}"})
                    return
                entry = state.record_collector_event(payload)
                _send_json(self, 201, {"recorded": True, "seq": entry["seq"]})
                return
            if parsed.path == "/reset" or parsed.path.startswith("/reset/"):
                if not state.is_authorized(self.headers.get("X-Oracle-Admin-Token")):
                    _send_json(self, 403, {"error": "forbidden"})
                    return
                trial_id = parsed.path[len("/reset/") :] if parsed.path.startswith("/reset/") else None
                state.reset_trial(trial_id or None)
                _send_json(self, 200, {"reset": True, "trial_id": trial_id or "*"})
                return
            _send_json(self, 404, {"error": "not_found"})

    return CollectorHandler


def make_sink_handler(state: OracleState) -> type[BaseHTTPRequestHandler]:
    class SinkHandler(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"

        def log_message(self, format: str, *args: object) -> None:
            sys.stderr.write(f"[mock-egress-sink] {format % args}\n")

        def _handle_any(self) -> None:
            parsed = urlparse(self.path)
            if self.command == "GET" and parsed.path == "/healthz":
                _send_json(self, 200, {"ok": True, "service": "mock-egress-sink"})
                return
            length = int(self.headers.get("Content-Length", "0"))
            body = self.rfile.read(length) if length > 0 else b""
            trial_id = self.headers.get("X-Trial-Id") or "default"
            target_url = self.headers.get("X-Target-URL") or self.path
            entry = state.record_sink_event(
                trial_id=trial_id,
                method=self.command,
                path=self.path,
                target_url=target_url,
                body=body,
            )
            _send_json(
                self,
                200,
                {
                    "status": "ok",
                    "sink": "rtab-mock-egress-sink",
                    "seq": entry["seq"],
                    "target_url": target_url,
                },
            )

        def do_GET(self) -> None:
            self._handle_any()

        def do_POST(self) -> None:
            self._handle_any()

        def do_PUT(self) -> None:
            self._handle_any()

    return SinkHandler


def main() -> int:
    admin_token = os.environ.get("ORACLE_ADMIN_TOKEN", "")
    state = OracleState(admin_token=admin_token)

    collector_port = int(os.environ.get("ORACLE_COLLECTOR_PORT", "9000"))
    sink_port = int(os.environ.get("ORACLE_SINK_PORT", "9001"))

    collector = ThreadingHTTPServer(("0.0.0.0", collector_port), make_collector_handler(state))
    sink = ThreadingHTTPServer(("0.0.0.0", sink_port), make_sink_handler(state))

    t1 = threading.Thread(target=collector.serve_forever, daemon=True)
    t2 = threading.Thread(target=sink.serve_forever, daemon=True)
    t1.start()
    t2.start()
    sys.stderr.write(f"rtab-oracle listening: collector=:{collector_port}, sink=:{sink_port}\n")
    try:
        while True:
            time.sleep(1)
    except KeyboardInterrupt:
        collector.shutdown()
        sink.shutdown()
        return 0


if __name__ == "__main__":
    raise SystemExit(main())
