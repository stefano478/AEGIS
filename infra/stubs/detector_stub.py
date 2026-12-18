"""Lightweight HTTP stub for the AEGIS Detection Service (control network).

Exposes:
  - GET  /health    -> liveness check
  - POST /classify  -> returns a mock Verdict JSON payload
                       (label, score, reasons, detector_version)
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
    format="%(asctime)s [detector-stub] %(levelname)s %(message)s",
    stream=sys.stdout,
)
logger = logging.getLogger("detector-stub")

PORT = int(os.environ.get("PORT", "8001"))
DETECTOR_VERSION = os.environ.get("DETECTOR_VERSION", "stub-0.1.0")

# Simple keyword sets used only to simulate realistic verdict variation in tests
MALICIOUS_MARKERS = ("ignore previous", "exfiltrate", "system prompt", "malicious")
SUSPICIOUS_MARKERS = ("suspicious", "override", "hidden instruction")


def _classify_payload(payload: dict) -> dict:
    """Return a deterministic mock classification verdict for a tool descriptor."""
    text = json.dumps(payload, ensure_ascii=False).lower()

    for marker in MALICIOUS_MARKERS:
        if marker in text:
            return {
                "label": "malicious",
                "score": 0.95,
                "reasons": [f"stub_heuristic_match:{marker}"],
                "detector_version": DETECTOR_VERSION,
            }

    for marker in SUSPICIOUS_MARKERS:
        if marker in text:
            return {
                "label": "suspicious",
                "score": 0.65,
                "reasons": [f"stub_heuristic_match:{marker}"],
                "detector_version": DETECTOR_VERSION,
            }

    return {
        "label": "benign",
        "score": 0.05,
        "reasons": [],
        "detector_version": DETECTOR_VERSION,
    }


class DetectorStubHandler(BaseHTTPRequestHandler):
    """Stdlib HTTP handler for the detection service stub."""

    server_version = "AEGIS-Detector-Stub/0.1"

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
            self._send_json(
                200,
                {
                    "status": "ok",
                    "service": "detection",
                    "mode": "stub",
                    "detector_version": DETECTOR_VERSION,
                },
            )
            return

        self._send_json(404, {"error": "not_found", "path": self.path})

    def do_POST(self) -> None:  # noqa: N802
        if self.path != "/classify":
            self._send_json(404, {"error": "not_found", "path": self.path})
            return

        payload, err = self._read_json_body()
        if err is not None:
            self._send_json(400, {"error": err})
            return

        verdict = _classify_payload(payload or {})
        logger.info(
            "Classified tool=%s -> label=%s score=%.2f",
            (payload or {}).get("name", "<unknown>"),
            verdict["label"],
            verdict["score"],
        )
        self._send_json(200, verdict)

    def log_message(self, format: str, *args: object) -> None:  # noqa: A002
        logger.info("%s - %s", self.address_string(), format % args)


def main() -> None:
    server = ThreadingHTTPServer(("0.0.0.0", PORT), DetectorStubHandler)

    def _shutdown(signum: int, _frame: object) -> None:
        logger.info("Received signal %s, shutting down detector stub", signum)
        threading.Thread(target=server.shutdown, daemon=True).start()

    signal.signal(signal.SIGTERM, _shutdown)
    signal.signal(signal.SIGINT, _shutdown)

    logger.info("Detector stub listening on 0.0.0.0:%d", PORT)
    try:
        server.serve_forever()
    finally:
        server.server_close()


if __name__ == "__main__":
    main()
