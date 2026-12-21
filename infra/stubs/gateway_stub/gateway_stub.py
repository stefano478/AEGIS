"""Stub HTTP temporaneo del container AEGIS Gateway (rete `edge`/`backend`/`control`).

Mantiene attivo il servizio `gateway` sulla porta 8080 durante lo sviluppo
dell'infrastruttura e i test di isolamento di rete di Workstream 3, finché
`gateway/cmd/gateway/main.go` non esporrà il server HTTP definitivo.

Variabili d'ambiente allineate al contratto v1 (`contracts/CONTRACT-v1.md`):
  - PORT          (default: `8080`)
  - DETECTOR_URL  (default: `http://detection:8000`)
  - EVALUATOR_URL (default: `http://evaluator:8002`)
  - BACKEND_URLS  (default: `http://mcp-honest:9001,http://mcp-poisoned:9002`)
"""

from __future__ import annotations

import json
import logging
import os
import signal
import sys
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any

# Log su stdout in inglese per ispezione immediata tramite `docker compose logs`.
logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [gateway-stub] %(levelname)s %(message)s",
    stream=sys.stdout,
)
logger = logging.getLogger("gateway-stub")

PORT = int(os.environ.get("PORT", "8080"))

# Parsing della lista di backend MCP separati da virgola, filtrando eventuali
# voci vuote dovute a spazi o virgole finali.
_RAW_BACKENDS = os.environ.get(
    "BACKEND_URLS",
    "http://mcp-honest:9001,http://mcp-poisoned:9002",
)
BACKEND_URLS = [url.strip() for url in _RAW_BACKENDS.split(",") if url.strip()]

# Mappa degli upstream del control plane e dei server MCP di backend.
UPSTREAMS: dict[str, Any] = {
    "detector": os.environ.get("DETECTOR_URL", "http://detection:8000"),
    "evaluator": os.environ.get("EVALUATOR_URL", "http://evaluator:8002"),
    "backends": BACKEND_URLS,
}


class GatewayStubHandler(BaseHTTPRequestHandler):
    """Handler HTTP minimale che espone lo stato di salute e gli upstream."""

    server_version = "AEGIS-Gateway-Stub/1.0"

    def _send_json(self, status: int, payload: dict[str, Any]) -> None:
        """Serializza e invia una risposta JSON UTF-8."""
        body = json.dumps(payload, ensure_ascii=False).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self) -> None:  # noqa: N802
        """Espone `GET /health` sulla rete `edge` e verso l'host (porta 8080)."""
        path = self.path.split("?", 1)[0]
        if path == "/health":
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

        self._send_json(404, {"error_code": "not_found", "message": f"unknown path: {path}"})

    def log_message(self, format: str, *args: object) -> None:  # noqa: A002
        """Instrada i log HTTP sul logger standard su stdout."""
        logger.info("%s - %s", self.address_string(), format % args)


def main() -> None:
    """Avvia il server HTTP del gateway stub con shutdown pulito su SIGTERM."""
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
