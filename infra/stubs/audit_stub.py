"""Lightweight HTTP stub for the AEGIS Audit Sink (control network).

Exposes:
  - GET  /health  -> liveness check with event counter
  - POST /events  -> logs received audit events to stdout
"""

from __future__ import annotations

import json
import logging
import os
import signal
import sys
import threading
from datetime import datetime, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [audit-stub] %(levelname)s %(message)s",
    stream=sys.stdout,
)
logger = logging.getLogger("audit-stub")

PORT = int(os.environ.get("PORT", "8002"))

_seq_lock = threading.Lock()
_event_seq = 0


def _next_seq() -> int:
    global _event_seq
    with _seq_lock:
        _event_seq += 1
        return _event_seq


class AuditStubHandler(BaseHTTPRequestHandler):
    """Stdlib HTTP handler for the audit service stub."""

    server_version = "AEGIS-Audit-Stub/0.1"

    def _send_json(self, status: int, payload: dict) -> None:
        body = json.dumps(payload).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _read_json_body(self) -> tuple[dict | None, str | None]:
        length = int(self.headers.get("Content-Length", "0"))
        if length == 0:
            return {}, None
        raw = self.rfile.read(length)
        try:
            parsed = json.loads(raw.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError) as exc:
            return None, f"invalid JSON payload: {exc}"
        if not isinstance(parsed, dict):
            return None, "JSON body must be an object"
        return parsed, None

    def do_GET(self) -> None:  # noqa: N802
        if self.path == "/health":
            with _seq_lock:
                count = _event_seq
            self._send_json(
                200,
                {
                    "status": "ok",
                    "service": "audit",
                    "mode": "stub",
                    "events_recorded": count,
                },
            )
            return

        self._send_json(404, {"error": "not_found", "path": self.path})

    def do_POST(self) -> None:  # noqa: N802
        if self.path != "/events":
            self._send_json(404, {"error": "not_found", "path": self.path})
            return

        payload, err = self._read_json_body()
        if err is not None:
            self._send_json(400, {"error": err})
            return

        seq = _next_seq()
        received_at = datetime.now(timezone.utc).isoformat()
        logger.info(
            "AUDIT_EVENT seq=%d received_at=%s payload=%s",
            seq,
            received_at,
            json.dumps(payload, ensure_ascii=False),
        )
        self._send_json(
            201,
            {
                "status": "recorded",
                "seq": seq,
                "received_at": received_at,
            },
        )

    def log_message(self, format: str, *args: object) -> None:  # noqa: A002
        logger.info("%s - %s", self.address_string(), format % args)


def main() -> None:
    server = ThreadingHTTPServer(("0.0.0.0", PORT), AuditStubHandler)

    def _shutdown(signum: int, _frame: object) -> None:
        logger.info("Received signal %s, shutting down audit stub", signum)
        threading.Thread(target=server.shutdown, daemon=True).start()

    signal.signal(signal.SIGTERM, _shutdown)
    signal.signal(signal.SIGINT, _shutdown)

    logger.info("Audit stub listening on 0.0.0.0:%d", PORT)
    try:
        server.serve_forever()
    finally:
        server.server_close()


if __name__ == "__main__":
    main()
