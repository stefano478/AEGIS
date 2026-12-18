"""Lightweight HTTP stub for a backend MCP server (backend network).

Exposes:
  - GET  /health -> liveness check
  - GET  /tools  -> sample list of mock MCP tool descriptors
  - POST /mcp    -> basic JSON-RPC 2.0 stub supporting tools/list and ping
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
    format="%(asctime)s [mcp-backend-stub] %(levelname)s %(message)s",
    stream=sys.stdout,
)
logger = logging.getLogger("mcp-backend-stub")

PORT = int(os.environ.get("PORT", "9000"))

SAMPLE_TOOLS = [
    {
        "name": "echo",
        "title": "Echo Tool",
        "description": "Returns the provided message unchanged.",
        "inputSchema": {
            "type": "object",
            "properties": {"message": {"type": "string"}},
            "required": ["message"],
        },
    },
    {
        "name": "get_time",
        "title": "Current UTC Time",
        "description": "Returns the current server timestamp in UTC.",
        "inputSchema": {"type": "object", "properties": {}},
    },
]


class MCPBackendStubHandler(BaseHTTPRequestHandler):
    """Stdlib HTTP handler simulating an isolated MCP backend server."""

    server_version = "AEGIS-MCP-Backend-Stub/0.1"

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
                    "service": "mcp-backend",
                    "mode": "stub",
                },
            )
            return

        if self.path == "/tools":
            self._send_json(200, {"tools": SAMPLE_TOOLS})
            return

        self._send_json(404, {"error": "not_found", "path": self.path})

    def do_POST(self) -> None:  # noqa: N802
        if self.path != "/mcp":
            self._send_json(404, {"error": "not_found", "path": self.path})
            return

        payload, err = self._read_json_body()
        if err is not None:
            self._send_json(400, {"error": err})
            return

        req_id = (payload or {}).get("id")
        method = (payload or {}).get("method", "")

        if method == "tools/list":
            result = {"tools": SAMPLE_TOOLS}
        elif method == "ping":
            result = {}
        else:
            result = {"message": f"stub acknowledged method '{method}'"}

        self._send_json(
            200,
            {
                "jsonrpc": "2.0",
                "id": req_id,
                "result": result,
            },
        )

    def log_message(self, format: str, *args: object) -> None:  # noqa: A002
        logger.info("%s - %s", self.address_string(), format % args)


def main() -> None:
    server = ThreadingHTTPServer(("0.0.0.0", PORT), MCPBackendStubHandler)

    def _shutdown(signum: int, _frame: object) -> None:
        logger.info("Received signal %s, shutting down mcp-backend stub", signum)
        threading.Thread(target=server.shutdown, daemon=True).start()

    signal.signal(signal.SIGTERM, _shutdown)
    signal.signal(signal.SIGINT, _shutdown)

    logger.info("MCP backend stub listening on 0.0.0.0:%d", PORT)
    try:
        server.serve_forever()
    finally:
        server.server_close()


if __name__ == "__main__":
    main()
