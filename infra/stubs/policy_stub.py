"""Lightweight HTTP stub for the AEGIS Policy Engine (control network).

Exposes:
  - GET  /health  -> liveness check
  - POST /decide  -> returns a fail-closed JSON decision ("allow" or "deny")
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
    format="%(asctime)s [policy-stub] %(levelname)s %(message)s",
    stream=sys.stdout,
)
logger = logging.getLogger("policy-stub")

PORT = int(os.environ.get("PORT", "8181"))


def _evaluate_policy(payload: dict) -> dict:
    """Fail-closed stub policy: allow only explicitly benign verdicts."""
    verdict = payload.get("verdict") if isinstance(payload.get("verdict"), dict) else payload
    label = str(verdict.get("label", "")).strip().lower()

    if label == "benign":
        return {
            "decision": "allow",
            "reason": "benign verdict permitted by stub policy",
        }

    return {
        "decision": "deny",
        "reason": f"fail-closed stub policy denied label={label or 'missing'}",
    }


class PolicyStubHandler(BaseHTTPRequestHandler):
    """Stdlib HTTP handler for the policy engine stub."""

    server_version = "AEGIS-Policy-Stub/0.1"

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
                    "service": "policy",
                    "mode": "stub",
                },
            )
            return

        self._send_json(404, {"error": "not_found", "path": self.path})

    def do_POST(self) -> None:  # noqa: N802
        if self.path != "/decide":
            self._send_json(404, {"error": "not_found", "path": self.path})
            return

        payload, err = self._read_json_body()
        if err is not None:
            self._send_json(400, {"error": err})
            return

        result = _evaluate_policy(payload or {})
        logger.info("Policy decision=%s (%s)", result["decision"], result["reason"])
        self._send_json(200, result)

    def log_message(self, format: str, *args: object) -> None:  # noqa: A002
        logger.info("%s - %s", self.address_string(), format % args)


def main() -> None:
    server = ThreadingHTTPServer(("0.0.0.0", PORT), PolicyStubHandler)

    def _shutdown(signum: int, _frame: object) -> None:
        logger.info("Received signal %s, shutting down policy stub", signum)
        threading.Thread(target=server.shutdown, daemon=True).start()

    signal.signal(signal.SIGTERM, _shutdown)
    signal.signal(signal.SIGINT, _shutdown)

    logger.info("Policy stub listening on 0.0.0.0:%d", PORT)
    try:
        server.serve_forever()
    finally:
        server.server_close()


if __name__ == "__main__":
    main()
