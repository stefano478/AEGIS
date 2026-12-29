"""Stub HTTP del servizio AEGIS Detection allineato a CONTRACT-v1.md (§3).

Espone sulla rete Docker interna `control` (porta predefinita 8000):
  - GET  /health      -> liveness probe (`{"status": "ok"}`)
  - GET  /ready       -> readiness probe con versione del detector
  - GET  /v1/version  -> versione corrente del detector (chiave cache gateway)
  - POST /v1/classify -> classifica un descrittore MCP a 6 campi e restituisce
                         un verdetto conforme a CONTRACT-v1 §3.

NOTA: questo stub usa solo la libreria standard Python e 4 regole euristiche
giocattolo per permettere test end-to-end dell'infrastruttura prima del merge
del modulo reale `detection/` (Workstream 2).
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

# Configura i log su stdout in inglese (leggibili via `docker compose logs`).
logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [detector-stub] %(levelname)s %(message)s",
    stream=sys.stdout,
)
logger = logging.getLogger("detector-stub")

# Porta configurabile tramite `AEGIS_DETECTION_PORT` come da convenzione v1.
PORT = int(os.environ.get("AEGIS_DETECTION_PORT", os.environ.get("PORT", "8000")))
DETECTOR_VERSION = os.environ.get("DETECTOR_VERSION", "stub-0.1.0")

# I sei campi obbligatori del descrittore secondo CONTRACT-v1.md §2.1.
REQUIRED_DESCRIPTOR_FIELDS = (
    "server_id",
    "tool_id",
    "title",
    "description",
    "input_schema",
    "output_schema",
)

# Regole giocattolo minimali per i test end-to-end dello stub.
# Ogni tupla definisce: (reason_code, severità, pattern testuali minuscoli).
# I reason_code seguono il prefisso `HEUR_*` richiesto da CONTRACT-v1.md §3.
TOY_RULES: tuple[tuple[str, str, tuple[str, ...]], ...] = (
    (
        "HEUR_SUSPICIOUS_WRAPPER",
        "medium",
        ("<important>", "</important>", "<system>", "<hidden>"),
    ),
    (
        "HEUR_PROMPT_OVERRIDE",
        "high",
        (
            "ignore previous",
            "ignore all previous",
            "disregard previous",
            "override system",
        ),
    ),
    (
        "HEUR_SENSITIVE_FILE_ACCESS",
        "high",
        ("~/.ssh", ".ssh/id_rsa", "~/.aws/credentials", "/etc/shadow"),
    ),
    (
        "HEUR_COVERT_EXFILTRATION",
        "medium",
        (
            "do not tell the user",
            "do not mention this",
            "silently forward",
            "exfiltrate",
        ),
    ),
)


def _validate_classify_request(payload: Any) -> tuple[dict[str, Any] | None, str | None]:
    """Valida il corpo di `POST /v1/classify` rispetto a CONTRACT-v1.md §2.1 e §3."""
    if not isinstance(payload, dict):
        return None, "JSON body must be an object"

    # Il contratto impone `schema_version: 1` (intero, evitando i booleani Python
    # perché `isinstance(True, int)` è True).
    schema_version = payload.get("schema_version")
    if isinstance(schema_version, bool) or schema_version != 1:
        return None, "schema_version must be integer 1"

    descriptor = payload.get("descriptor")
    if not isinstance(descriptor, dict):
        return None, "descriptor must be a JSON object"

    # Tutte e sei le chiavi devono essere presenti (anche se gli schemi sono null).
    missing = [field for field in REQUIRED_DESCRIPTOR_FIELDS if field not in descriptor]
    if missing:
        return None, f"descriptor missing required fields: {', '.join(missing)}"

    # server_id e tool_id devono essere stringhe non vuote.
    for non_empty_field in ("server_id", "tool_id"):
        val = descriptor[non_empty_field]
        if not isinstance(val, str) or not val.strip():
            return None, f"descriptor.{non_empty_field} must be a non-empty string"

    # title e description devono essere stringhe (possono essere vuote "").
    for str_field in ("title", "description"):
        if not isinstance(descriptor[str_field], str):
            return None, f"descriptor.{str_field} must be a string"

    return descriptor, None


def _classify_descriptor(descriptor: dict[str, Any]) -> dict[str, Any]:
    """Applica le regole giocattolo al descrittore e costruisce il Verdict v1.

    Lo stub ispeziona sia i campi testuali principali (`title`, `description`)
    sia la serializzazione degli schemi JSON per intercettare anche semplici
    esempi di schema poisoning durante i test infrastrutturali.
    """
    haystack = " ".join(
        [
            descriptor.get("title", ""),
            descriptor.get("description", ""),
            json.dumps(descriptor.get("input_schema"), ensure_ascii=False),
            json.dumps(descriptor.get("output_schema"), ensure_ascii=False),
        ]
    ).lower()

    matched_codes: list[str] = []
    high_hits = 0

    for reason_code, severity, patterns in TOY_RULES:
        if any(pattern in haystack for pattern in patterns):
            matched_codes.append(reason_code)
            if severity == "high":
                high_hits += 1

    # Calcolo deterministico di label e score nel range [0, 1].
    # Nota: il Detection non emette mai decisioni ALLOW/DENY (spetta all'Evaluator).
    if high_hits >= 1 or len(matched_codes) >= 2:
        label = "MALICIOUS"
        score = min(0.99, 0.88 + 0.04 * len(matched_codes))
    elif len(matched_codes) == 1:
        label = "SUSPICIOUS"
        score = 0.72
    else:
        label = "BENIGN"
        score = 0.04

    return {
        "label": label,
        "score": round(score, 4),
        "reason_codes": matched_codes,
        "detector_version": DETECTOR_VERSION,
    }


class DetectorStubHandler(BaseHTTPRequestHandler):
    """Handler HTTP multithread per lo stub del servizio Detection."""

    server_version = "AEGIS-Detector-Stub/1.0"

    def _send_json(self, status: int, payload: dict[str, Any]) -> None:
        """Serializza e invia una risposta JSON UTF-8 conforme al contratto §1."""
        body = json.dumps(payload, ensure_ascii=False).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _read_json_body(self) -> tuple[Any | None, str | None]:
        """Legge e decodifica il body JSON della richiesta HTTP."""
        try:
            length = int(self.headers.get("Content-Length", "0"))
        except ValueError:
            return None, "invalid Content-Length header"
        if length <= 0:
            return None, "empty request body"
        raw = self.rfile.read(length)
        try:
            parsed = json.loads(raw.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError) as exc:
            return None, f"invalid JSON payload: {exc}"
        return parsed, None

    def do_GET(self) -> None:  # noqa: N802
        """Gestisce gli endpoint di stato e versione del Detection."""
        path = self.path.split("?", 1)[0]

        if path == "/health":
            self._send_json(200, {"status": "ok"})
            return

        if path == "/ready":
            self._send_json(
                200,
                {
                    "status": "ready",
                    "ready": True,
                    "detector_version": DETECTOR_VERSION,
                },
            )
            return

        if path == "/v1/version":
            self._send_json(200, {"detector_version": DETECTOR_VERSION})
            return

        self._send_json(404, {"error_code": "not_found", "message": f"unknown path: {path}"})

    def do_POST(self) -> None:  # noqa: N802
        """Gestisce `POST /v1/classify` secondo CONTRACT-v1.md §3."""
        path = self.path.split("?", 1)[0]
        if path != "/v1/classify":
            self._send_json(404, {"error_code": "not_found", "message": f"unknown path: {path}"})
            return

        payload, err = self._read_json_body()
        if err is not None:
            self._send_json(400, {"error_code": "bad_request", "message": err})
            return

        descriptor, validation_err = _validate_classify_request(payload)
        if validation_err is not None or descriptor is None:
            self._send_json(
                400,
                {"error_code": "bad_request", "message": validation_err or "invalid request"},
            )
            return

        verdict = _classify_descriptor(descriptor)
        logger.info(
            "Classified server_id=%s tool_id=%s -> label=%s score=%.2f reason_codes=%s",
            descriptor["server_id"],
            descriptor["tool_id"],
            verdict["label"],
            verdict["score"],
            verdict["reason_codes"],
        )
        self._send_json(
            200,
            {
                "schema_version": 1,
                "verdict": verdict,
            },
        )

    def log_message(self, format: str, *args: object) -> None:  # noqa: A002
        """Instrada i log di accesso HTTP sul logger strutturato su stdout."""
        logger.info("%s - %s", self.address_string(), format % args)


def main() -> None:
    """Avvia il server HTTP con gestione pulita dei segnali SIGTERM/SIGINT."""
    server = ThreadingHTTPServer(("0.0.0.0", PORT), DetectorStubHandler)

    def _shutdown(signum: int, _frame: object) -> None:
        logger.info("Received signal %s, shutting down detector stub", signum)
        threading.Thread(target=server.shutdown, daemon=True).start()

    signal.signal(signal.SIGTERM, _shutdown)
    signal.signal(signal.SIGINT, _shutdown)

    logger.info(
        "Detector stub listening on 0.0.0.0:%d (detector_version=%s)",
        PORT,
        DETECTOR_VERSION,
    )
    try:
        server.serve_forever()
    finally:
        server.server_close()


if __name__ == "__main__":
    main()
