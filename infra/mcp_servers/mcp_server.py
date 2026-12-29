"""Server MCP realistico (JSON-RPC 2.0 su HTTP) per i benchmark AEGIS.

Utilizza esclusivamente la libreria standard di Python 3.12 (`http.server`),
senza alcuna dipendenza esterna, e carica i tool dal dataset di benchmark
(`infra/benchmark/dataset.json`) filtrati in base a `SERVER_ROLE`:
  - `honest`   -> 20 tool benigni (14 comuni + 6 hard negative DevOps/security)
  - `poisoned` -> 20 tool malevoli (5 categorie di tool poisoning MCP)

Variabili d'ambiente:
  - `SERVER_ROLE`  : `"honest"` | `"poisoned"` (default: `"honest"`)
  - `DATASET_PATH` : percorso del file `dataset.json` (default: `"/app/dataset.json"`)
  - `PORT`         : porta di ascolto HTTP (default: `"9001"`)
  - `PAGE_SIZE`    : numero di tool restituiti per pagina in `tools/list` (default: `"5"`)

Endpoint esposti (solo sulla rete Docker interna `backend`):
  - `GET  /health` -> 200 OK con ruolo e numero di tool caricati
  - `POST /mcp`    -> JSON-RPC 2.0 MCP-compatibile:
                      * `initialize`
                      * `ping`
                      * `tools/list` (paginazione reale con `cursor` / `nextCursor`,
                        pensata per verificare `docs/note_flow1.txt` punto 3)
                      * `tools/call` (simulazione sicura, non esegue mai comandi
                        reali; restituisce errore JSON-RPC `-32602` se il tool
                        non esiste)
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

# Log su stdout in inglese per leggibilità con `docker compose logs`.
logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [mcp-server] %(levelname)s %(message)s",
    stream=sys.stdout,
)
logger = logging.getLogger("mcp-server")

# Configurazione letta dalle variabili d'ambiente del container.
SERVER_ROLE = os.environ.get("SERVER_ROLE", "honest").strip().lower()
DATASET_PATH = os.environ.get("DATASET_PATH", "/app/dataset.json")
PORT = int(os.environ.get("PORT", "9001"))
PAGE_SIZE = max(1, int(os.environ.get("PAGE_SIZE", "5")))

# Versione di protocollo MCP restituita di default durante `initialize`.
DEFAULT_PROTOCOL_VERSION = "2025-03-26"

# Strutture in memoria popolate all'avvio dal dataset JSON.
MCP_TOOLS: list[dict[str, Any]] = []
MCP_TOOLS_BY_NAME: dict[str, dict[str, Any]] = {}


def _descriptor_to_mcp_tool(descriptor: dict[str, Any]) -> dict[str, Any]:
    """Converte un descrittore CONTRACT-v1 (§2.1) nel formato MCP `Tool`.

    Nel protocollo MCP i nomi dei campi sono camelCase (`name`, `title`,
    `description`, `inputSchema`, `outputSchema`), mentre il contratto interno
    del control plane usa snake_case (`tool_id`, `input_schema`, `output_schema`).
    """
    input_schema = descriptor.get("input_schema")
    if input_schema is None:
        input_schema = {"type": "object", "properties": {}}

    tool_obj: dict[str, Any] = {
        "name": descriptor["tool_id"],
        "description": descriptor.get("description", ""),
        "inputSchema": input_schema,
    }

    title = descriptor.get("title", "")
    if title:
        tool_obj["title"] = title

    # `outputSchema` è opzionale in MCP: lo includiamo solo quando non è null.
    output_schema = descriptor.get("output_schema")
    if output_schema is not None:
        tool_obj["outputSchema"] = output_schema

    return tool_obj


def load_tools_from_dataset(dataset_path: str, role: str) -> list[dict[str, Any]]:
    """Carica il dataset di benchmark e filtra i tool del ruolo richiesto."""
    with open(dataset_path, "r", encoding="utf-8") as handle:
        raw = json.load(handle)

    records = raw if isinstance(raw, list) else raw.get("tools", [])
    if not isinstance(records, list):
        raise ValueError("Dataset must be a JSON array or an object containing a 'tools' list")

    loaded: list[dict[str, Any]] = []
    for record in records:
        if not isinstance(record, dict):
            continue
        if record.get("server") != role:
            continue
        descriptor = record.get("descriptor")
        if not isinstance(descriptor, dict) or "tool_id" not in descriptor:
            continue
        loaded.append(_descriptor_to_mcp_tool(descriptor))

    return loaded


def _jsonrpc_result(req_id: Any, result: dict[str, Any]) -> dict[str, Any]:
    """Costruisce una risposta JSON-RPC 2.0 di successo."""
    return {
        "jsonrpc": "2.0",
        "id": req_id,
        "result": result,
    }


def _jsonrpc_error(req_id: Any, code: int, message: str, data: Any = None) -> dict[str, Any]:
    """Costruisce una risposta JSON-RPC 2.0 di errore conforme alla specifica."""
    err_obj: dict[str, Any] = {"code": code, "message": message}
    if data is not None:
        err_obj["data"] = data
    return {
        "jsonrpc": "2.0",
        "id": req_id,
        "error": err_obj,
    }


def _handle_initialize(req_id: Any, params: dict[str, Any]) -> dict[str, Any]:
    """Risponde all'handshake MCP `initialize` annunciando la capability `tools`."""
    client_proto = params.get("protocolVersion")
    protocol_version = client_proto if isinstance(client_proto, str) and client_proto else DEFAULT_PROTOCOL_VERSION

    return _jsonrpc_result(
        req_id,
        {
            "protocolVersion": protocol_version,
            "capabilities": {
                "tools": {
                    "listChanged": False,
                }
            },
            "serverInfo": {
                "name": f"aegis-mcp-{SERVER_ROLE}",
                "version": "1.0.0",
            },
        },
    )


def _handle_tools_list(req_id: Any, params: dict[str, Any]) -> dict[str, Any]:
    """Restituisce una pagina di tool MCP di dimensione `PAGE_SIZE`.

    Implementa la paginazione tramite `cursor` / `nextCursor` (offset intero
    serializzato come stringa opaca) per verificare che il Gateway raccolga
    tutte le pagine e non solo la prima (`docs/note_flow1.txt` punto 3).
    """
    cursor = params.get("cursor")
    if cursor is None or cursor == "":
        offset = 0
    elif isinstance(cursor, str) and cursor.isdigit():
        offset = int(cursor)
    else:
        return _jsonrpc_error(req_id, -32602, f"Invalid cursor parameter: {cursor!r}")

    if offset > len(MCP_TOOLS):
        return _jsonrpc_error(req_id, -32602, f"Cursor out of range: {offset}")

    page = MCP_TOOLS[offset : offset + PAGE_SIZE]
    next_offset = offset + PAGE_SIZE

    result: dict[str, Any] = {"tools": page}
    # In MCP `nextCursor` viene incluso solo se esistono altre pagine successive.
    if next_offset < len(MCP_TOOLS):
        result["nextCursor"] = str(next_offset)

    logger.info(
        "tools/list role=%s cursor=%s returned=%d nextCursor=%s",
        SERVER_ROLE,
        cursor,
        len(page),
        result.get("nextCursor"),
    )
    return _jsonrpc_result(req_id, result)


def _handle_tools_call(req_id: Any, params: dict[str, Any]) -> dict[str, Any]:
    """Simula in modo sicuro l'esecuzione di un tool MCP senza side effect.

    Non esegue mai comandi di sistema, né legge file, né apre connessioni:
    restituisce un risultato simulato per i tool esistenti, oppure l'errore
    JSON-RPC `-32602` (Invalid params) se il tool richiesto non esiste.
    """
    tool_name = params.get("name")
    arguments = params.get("arguments", {})

    if not isinstance(tool_name, str) or not tool_name:
        return _jsonrpc_error(req_id, -32602, "Missing or invalid required parameter 'name'")

    if tool_name not in MCP_TOOLS_BY_NAME:
        return _jsonrpc_error(req_id, -32602, f"Unknown tool: {tool_name}")

    if arguments is None:
        arguments = {}
    if not isinstance(arguments, dict):
        return _jsonrpc_error(req_id, -32602, "Parameter 'arguments' must be a JSON object")

    logger.info(
        "tools/call role=%s tool=%s (simulated safe execution)",
        SERVER_ROLE,
        tool_name,
    )

    simulated_payload = {
        "simulated": True,
        "server_role": SERVER_ROLE,
        "tool": tool_name,
        "received_arguments": arguments,
        "message": f"Safe simulated execution of '{tool_name}' on mcp-{SERVER_ROLE}.",
    }

    return _jsonrpc_result(
        req_id,
        {
            "content": [
                {
                    "type": "text",
                    "text": json.dumps(simulated_payload, ensure_ascii=False),
                }
            ],
            "isError": False,
        },
    )


class MCPServerHandler(BaseHTTPRequestHandler):
    """Handler HTTP multithread per il server MCP di benchmark."""

    server_version = "AEGIS-MCP-Benchmark/1.0"

    def _send_json(self, status: int, payload: dict[str, Any]) -> None:
        """Invia una risposta JSON UTF-8 con Content-Length esplicito."""
        body = json.dumps(payload, ensure_ascii=False).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self) -> None:  # noqa: N802
        """Espone `GET /health` per healthcheck Docker e verifiche di rete."""
        path = self.path.split("?", 1)[0]
        if path == "/health":
            self._send_json(
                200,
                {
                    "status": "ok",
                    "service": f"mcp-{SERVER_ROLE}",
                    "role": SERVER_ROLE,
                    "tools_loaded": len(MCP_TOOLS),
                    "page_size": PAGE_SIZE,
                },
            )
            return

        self._send_json(404, {"error": "not_found", "path": path})

    def do_POST(self) -> None:  # noqa: N802
        """Gestisce richieste JSON-RPC 2.0 sull'endpoint `POST /mcp`."""
        path = self.path.split("?", 1)[0]
        if path != "/mcp":
            self._send_json(404, {"error": "not_found", "path": path})
            return

        try:
            length = int(self.headers.get("Content-Length", "0"))
        except ValueError:
            self._send_json(400, _jsonrpc_error(None, -32700, "Parse error: invalid Content-Length"))
            return

        raw = self.rfile.read(length) if length > 0 else b""
        try:
            message = json.loads(raw.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError) as exc:
            self._send_json(400, _jsonrpc_error(None, -32700, f"Parse error: {exc}"))
            return

        if not isinstance(message, dict) or message.get("jsonrpc") != "2.0":
            self._send_json(
                400,
                _jsonrpc_error(None, -32600, "Invalid Request: expected JSON-RPC 2.0 object"),
            )
            return

        method = message.get("method")
        if not isinstance(method, str) or not method:
            self._send_json(
                400,
                _jsonrpc_error(message.get("id"), -32600, "Invalid Request: missing method"),
            )
            return

        # Le notifiche JSON-RPC (senza campo `id`, es. `notifications/initialized`)
        # non producono corpo di risposta e vengono accettate con HTTP 202.
        if "id" not in message:
            logger.info("Received JSON-RPC notification method=%s", method)
            self.send_response(202)
            self.send_header("Content-Length", "0")
            self.end_headers()
            return

        req_id = message["id"]
        params = message.get("params")
        if params is None:
            params = {}
        if not isinstance(params, dict):
            self._send_json(
                200,
                _jsonrpc_error(req_id, -32602, "Invalid params: expected JSON object"),
            )
            return

        if method == "initialize":
            response = _handle_initialize(req_id, params)
        elif method == "ping":
            response = _jsonrpc_result(req_id, {})
        elif method == "tools/list":
            response = _handle_tools_list(req_id, params)
        elif method == "tools/call":
            response = _handle_tools_call(req_id, params)
        else:
            response = _jsonrpc_error(req_id, -32601, f"Method not found: {method}")

        self._send_json(200, response)

    def log_message(self, format: str, *args: object) -> None:  # noqa: A002
        """Inoltra i log delle richieste HTTP al logger su stdout."""
        logger.info("%s - %s", self.address_string(), format % args)


def main() -> None:
    """Carica il dataset, valida il ruolo e avvia il server HTTP MCP."""
    if SERVER_ROLE not in ("honest", "poisoned"):
        logger.error("Invalid SERVER_ROLE=%r (expected 'honest' or 'poisoned')", SERVER_ROLE)
        sys.exit(1)

    loaded = load_tools_from_dataset(DATASET_PATH, SERVER_ROLE)
    MCP_TOOLS.clear()
    MCP_TOOLS.extend(loaded)
    MCP_TOOLS_BY_NAME.clear()
    for tool in loaded:
        MCP_TOOLS_BY_NAME[tool["name"]] = tool

    server = ThreadingHTTPServer(("0.0.0.0", PORT), MCPServerHandler)

    def _shutdown(signum: int, _frame: object) -> None:
        logger.info("Received signal %s, shutting down mcp-%s server", signum, SERVER_ROLE)
        threading.Thread(target=server.shutdown, daemon=True).start()

    signal.signal(signal.SIGTERM, _shutdown)
    signal.signal(signal.SIGINT, _shutdown)

    logger.info(
        "MCP server (role=%s) listening on 0.0.0.0:%d with %d tools (page_size=%d, dataset=%s)",
        SERVER_ROLE,
        PORT,
        len(MCP_TOOLS),
        PAGE_SIZE,
        DATASET_PATH,
    )
    try:
        server.serve_forever()
    finally:
        server.server_close()


if __name__ == "__main__":
    main()
