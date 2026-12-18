"""Temporary HTTP stub for the AEGIS Gateway container.

Used by docker-compose.yml during Workstream 3 infrastructure and network
isolation testing while gateway/cmd/gateway/main.go does not yet run a
long-lived HTTP server.
"""

from __future__ import annotations

import json
import logging
import os
import signal
import sys
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [gateway-stub] %(levelname)s %(message)s",
    stream=sys.stdout,
)
logger = logging.getLogger("gateway-stub")

PORT = int(os.environ.get("PORT", "8080"))
UPSTREAMS = {
    "detector": os.environ.get("DETECTOR_URL", "http://detection:8001"),
    "policy": os.environ.get("POLICY_URL", "http://policy:8181"),
    "audit": os.environ.get("AUDIT_URL", "http://audit:8002"),
    "backend": os.environ.get("BACKEND_URL", "http://mcp-backend:9000"),
}


class GatewayStubHandler(BaseHTTPRequestHandler):
    """Minimal HTTP handler exposing health and upstream metadata."""

    server_version = "AEGIS-Gateway-Stub/0.1"

    def _send_json(self, status: int, payload: dict) -> None:
        body = json.dumps(payload).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self) -> None:  # noqa: N802
        if self.path == "/health":
            self._send_json(
                200,
                {
                    "status": "ok",
                    "service": "gateway",
                    "mode": "stub",
                    "upstreams": UPSTREAMS,
                },
            )
            return

        self._send_json(404, {"error": "not_found", "path": self.path})

    def log_message(self, format: str, *args: object) -> None:  # noqa: A002
        logger.info("%s - %s", self.address_string(), format % args)


def main() -> None:
    server = ThreadingHTTPServer(("0.0.0.0", PORT), GatewayStubHandler)

    def _shutdown(signum: int, _frame: object) -> None:
        logger.info("Received signal %s, shutting down gateway stub", signum)
        threading.Thread(target=server.shutdown, daemon=True).start()

    signal.signal(signal.SIGTERM, _shutdown)
    signal.signal(signal.SIGINT, _shutdown)

    logger.info("Gateway stub listening on 0.0.0.0:%d (upstreams=%s)", PORT, UPSTREAMS)
    try:
        server.serve_forever()
    finally:
        server.server_close()


if __name__ == "__main__":
    main()
