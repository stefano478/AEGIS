"""Stub HTTP del servizio AEGIS Evaluator allineato a CONTRACT-v1.md (§4).

Espone sulla rete Docker interna `control` (porta predefinita 8002):
  - GET  /health      -> liveness probe (`{"status": "ok"}`)
  - POST /v1/evaluate -> calcola il fingerprint RFC 8785 (JCS + SHA-256),
                         interroga OPA su `AEGIS_OPA_URL`, gestisce in modo
                         idempotente la quarantena su SQLite (`AEGIS_QUARANTINE_DB`)
                         e scrive un record durevole (fsync) nel file JSONL
                         `AEGIS_AUDIT_LOG` sul volume `/data`.

NOTA: questo stub usa solo la libreria standard Python per consentire il test
dell'intera catena di controllo (Gateway -> Detection -> Evaluator -> OPA ->
Audit/Quarantine) prima del merge di `security-components/`.
"""

from __future__ import annotations

import hashlib
import json
import logging
import math
import os
import signal
import sqlite3
import sys
import threading
import urllib.error
import urllib.request
import uuid
from datetime import datetime, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any

# Configurazione logging su stdout in inglese per compatibilità con `docker logs`.
logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [evaluator-stub] %(levelname)s %(message)s",
    stream=sys.stdout,
)
logger = logging.getLogger("evaluator-stub")

# Variabili d'ambiente allineate a docker-compose.yml e al servizio reale.
PORT = int(os.environ.get("AEGIS_HTTP_PORT", os.environ.get("PORT", "8002")))
OPA_URL = os.environ.get("AEGIS_OPA_URL", "http://opa:8181").rstrip("/")
QUARANTINE_DB = os.environ.get("AEGIS_QUARANTINE_DB", "/data/quarantine.db")
AUDIT_LOG = os.environ.get("AEGIS_AUDIT_LOG", "/data/audit.jsonl")

# Timeout breve verso OPA (CONTRACT-v1.md §7: timeout OPA interno ~1s).
OPA_TIMEOUT_SECONDS = float(os.environ.get("AEGIS_OPA_TIMEOUT", "1.0"))

# Costanti di contratto (CONTRACT-v1.md §2 e §4.2).
DEFAULT_POLICY_ID = "aegis.tool_access"
DEFAULT_POLICY_VERSION = "1"
MAX_SAFE_JCS_INT = (1 << 53) - 1
REQUIRED_DESCRIPTOR_FIELDS = (
    "server_id",
    "tool_id",
    "title",
    "description",
    "input_schema",
    "output_schema",
)
VALID_LABELS = frozenset({"BENIGN", "SUSPICIOUS", "MALICIOUS", "UNKNOWN"})
VALID_DECISIONS = frozenset({"ALLOW", "QUARANTINE", "DENY"})

# Lock per serializzare scritture concorrenti su file audit JSONL e SQLite.
AUDIT_LOCK = threading.Lock()
DB_LOCK = threading.Lock()


class FingerprintError(ValueError):
    """Errore sollevato quando un descrittore non è canonicalizzabile in JCS."""


def _jcs_encode_string(value: str) -> str:
    """Codifica una stringa secondo RFC 8785 (JCS) senza alterare NFD o HTML.

    A differenza di Go `json.Marshal`, `json.dumps(..., ensure_ascii=False)`
    mantiene intatti `<`, `>`, `&` e le sequenze Unicode NFD, come richiesto
    da `contracts/fingerprint-vectors.json`.
    """
    try:
        # Rifiuta eventuali surrogati Unicode spaiati (CONTRACT-v1.md §2.1).
        value.encode("utf-8")
    except UnicodeEncodeError as exc:
        raise FingerprintError(f"string contains lone Unicode surrogate: {exc}") from exc
    return json.dumps(value, ensure_ascii=False)


def _jcs_encode_number(value: int | float) -> str:
    """Codifica un numero secondo i vincoli RFC 8785 e CONTRACT-v1.md §2.1."""
    if isinstance(value, bool):
        return "true" if value else "false"

    if isinstance(value, int):
        if abs(value) > MAX_SAFE_JCS_INT:
            raise FingerprintError(
                f"integer {value} exceeds JCS safe range (|n| <= 2^53 - 1)"
            )
        return str(value)

    if isinstance(value, float):
        if math.isnan(value) or math.isinf(value):
            raise FingerprintError("NaN and Infinity are forbidden in JCS")
        # In RFC 8785 / ECMAScript `-0.0` si serializza come `"0"`.
        if value == 0.0:
            return "0"
        if value.is_integer() and abs(value) <= MAX_SAFE_JCS_INT:
            return str(int(value))
        return repr(value)

    raise FingerprintError(f"unsupported numeric type: {type(value).__name__}")


def _jcs_canonicalize(value: Any) -> str:
    """Serializza ricorsivamente un valore JSON in formato canonico RFC 8785.

    Regole chiave:
      - Chiavi degli oggetti ordinate per code unit UTF-16 (come da RFC 8785 §3.2.3).
      - Nessuno spazio bianco superfluo tra separatori.
      - Ordine degli elementi negli array rigorosamente preservato.
    """
    if value is None:
        return "null"
    if isinstance(value, bool):
        return "true" if value else "false"
    if isinstance(value, (int, float)):
        return _jcs_encode_number(value)
    if isinstance(value, str):
        return _jcs_encode_string(value)
    if isinstance(value, list):
        return "[" + ",".join(_jcs_canonicalize(item) for item in value) + "]"
    if isinstance(value, dict):
        items: list[tuple[str, Any]] = []
        for k, v in value.items():
            if not isinstance(k, str):
                raise FingerprintError("JSON object keys must be strings")
            items.append((k, v))
        # Ordinamento lessicografico per code unit UTF-16 big-endian (RFC 8785).
        items.sort(key=lambda kv: kv[0].encode("utf-16-be"))
        encoded_pairs = [
            f"{_jcs_encode_string(k)}:{_jcs_canonicalize(v)}" for k, v in items
        ]
        return "{" + ",".join(encoded_pairs) + "}"
    raise FingerprintError(f"unsupported JSON value type: {type(value).__name__}")


def compute_fingerprint(descriptor: dict[str, Any]) -> str:
    """Calcola `sha256:<64 hex>` sui 6 campi canonici del descrittore (§2.2)."""
    canonical_obj = {field: descriptor[field] for field in REQUIRED_DESCRIPTOR_FIELDS}
    canonical_json = _jcs_canonicalize(canonical_obj).encode("utf-8")
    digest = hashlib.sha256(canonical_json).hexdigest()
    return f"sha256:{digest}"


def _init_quarantine_db() -> None:
    """Inizializza il database SQLite della quarantena sul volume `/data`."""
    db_path = Path(QUARANTINE_DB)
    db_path.parent.mkdir(parents=True, exist_ok=True)
    with DB_LOCK:
        with sqlite3.connect(str(db_path)) as conn:
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS quarantine_approvals (
                    server_id TEXT NOT NULL,
                    tool_id TEXT NOT NULL,
                    fingerprint TEXT NOT NULL,
                    approval_id TEXT NOT NULL,
                    status TEXT NOT NULL,
                    created_at TEXT NOT NULL,
                    PRIMARY KEY (server_id, tool_id, fingerprint)
                )
                """
            )
            conn.commit()


def _get_or_create_quarantine(
    server_id: str,
    tool_id: str,
    fingerprint: str,
) -> tuple[str, str]:
    """Recupera o crea in modo idempotente una voce di quarantena per il tool.

    Chiave esatta `server_id + tool_id + fingerprint` come da CONTRACT-v1.md §4.1
    e §5: chiamate ripetute non creano duplicati e restituiscono lo stesso ID.
    """
    db_path = Path(QUARANTINE_DB)
    db_path.parent.mkdir(parents=True, exist_ok=True)
    with DB_LOCK:
        with sqlite3.connect(str(db_path)) as conn:
            row = conn.execute(
                """
                SELECT approval_id, status
                FROM quarantine_approvals
                WHERE server_id = ? AND tool_id = ? AND fingerprint = ?
                """,
                (server_id, tool_id, fingerprint),
            ).fetchone()
            if row is not None:
                return str(row[0]), str(row[1])

            approval_id = str(uuid.uuid4())
            now_iso = datetime.now(timezone.utc).isoformat()
            conn.execute(
                """
                INSERT INTO quarantine_approvals
                    (server_id, tool_id, fingerprint, approval_id, status, created_at)
                VALUES (?, ?, ?, ?, 'pending', ?)
                """,
                (server_id, tool_id, fingerprint, approval_id, now_iso),
            )
            conn.commit()
            return approval_id, "pending"


def _write_audit_record(record: dict[str, Any]) -> str:
    """Scrive in append e sincronizza (`fsync`) un evento sul file JSONL.

    Garanzia CONTRACT-v1.md §4.2: quando `POST /v1/evaluate` risponde `200`,
    il record di audit è già persistito in modo durevole su disco.
    """
    audit_event_id = str(uuid.uuid4())
    entry = {
        "audit_event_id": audit_event_id,
        "timestamp": datetime.now(timezone.utc).isoformat(),
        **record,
    }
    line = json.dumps(entry, ensure_ascii=False) + "\n"

    audit_path = Path(AUDIT_LOG)
    audit_path.parent.mkdir(parents=True, exist_ok=True)
    with AUDIT_LOCK:
        with open(audit_path, "a", encoding="utf-8") as handle:
            handle.write(line)
            handle.flush()
            os.fsync(handle.fileno())

    return audit_event_id


def _query_opa(
    descriptor: dict[str, Any],
    verdict: dict[str, Any],
) -> tuple[str, str, str, str | None]:
    """Verifica la raggiungibilità di OPA e valuta la policy `aegis.tool_access`.

    Restituisce `(decision, policy_id, policy_version, error_code)`.
    Se `AEGIS_OPA_URL` è impostato ma OPA è irraggiungibile o risponde in modo
    non valido, applica fail-closed restituendo `DENY` con relativo `error_code`
    (CONTRACT-v1.md §4.2: DENY operativo comunque con HTTP 200).
    """
    if not OPA_URL:
        # Modalità standalone senza OPA configurato: mappatura locale minimale.
        label = verdict["label"]
        if label == "BENIGN":
            return "ALLOW", DEFAULT_POLICY_ID, DEFAULT_POLICY_VERSION, None
        if label == "SUSPICIOUS":
            return "QUARANTINE", DEFAULT_POLICY_ID, DEFAULT_POLICY_VERSION, None
        return "DENY", DEFAULT_POLICY_ID, DEFAULT_POLICY_VERSION, None

    # 1. Controllo rapido di salute su `GET <AEGIS_OPA_URL>/health`.
    health_req = urllib.request.Request(f"{OPA_URL}/health", method="GET")
    try:
        with urllib.request.urlopen(health_req, timeout=OPA_TIMEOUT_SECONDS) as resp:
            if resp.status != 200:
                logger.warning("OPA health check returned status=%d", resp.status)
                return "DENY", DEFAULT_POLICY_ID, DEFAULT_POLICY_VERSION, "opa_unhealthy"
    except (urllib.error.URLError, TimeoutError, OSError) as exc:
        logger.warning("OPA unreachable at %s/health: %s", OPA_URL, exc)
        return "DENY", DEFAULT_POLICY_ID, DEFAULT_POLICY_VERSION, "opa_unreachable"

    # 2. Valutazione della policy Rego `package aegis.tool_access`.
    opa_payload = json.dumps(
        {"input": {"descriptor": descriptor, "verdict": verdict}},
        ensure_ascii=False,
    ).encode("utf-8")
    eval_req = urllib.request.Request(
        f"{OPA_URL}/v1/data/aegis/tool_access",
        data=opa_payload,
        headers={"Content-Type": "application/json"},
        method="POST",
    )
    try:
        with urllib.request.urlopen(eval_req, timeout=OPA_TIMEOUT_SECONDS) as resp:
            body = json.loads(resp.read().decode("utf-8"))
    except (urllib.error.URLError, TimeoutError, OSError, json.JSONDecodeError) as exc:
        logger.warning("OPA evaluation failed: %s", exc)
        return "DENY", DEFAULT_POLICY_ID, DEFAULT_POLICY_VERSION, "opa_eval_error"

    result = body.get("result")
    if not isinstance(result, dict):
        logger.warning("OPA returned unexpected result object: %s", body)
        return "DENY", DEFAULT_POLICY_ID, DEFAULT_POLICY_VERSION, "opa_invalid_response"

    decision = result.get("decision")
    policy_id = str(result.get("policy_id", DEFAULT_POLICY_ID))
    policy_version = str(result.get("policy_version", DEFAULT_POLICY_VERSION))

    if decision not in VALID_DECISIONS:
        logger.warning("OPA returned invalid decision=%r; forcing DENY", decision)
        return "DENY", policy_id, policy_version, "opa_invalid_decision"

    return str(decision), policy_id, policy_version, None


def _validate_evaluate_request(
    payload: Any,
) -> tuple[dict[str, Any] | None, dict[str, Any] | None, str | None]:
    """Valida il payload di `POST /v1/evaluate` secondo CONTRACT-v1.md §2 e §4.1."""
    if not isinstance(payload, dict):
        return None, None, "JSON body must be an object"

    schema_version = payload.get("schema_version")
    if isinstance(schema_version, bool) or schema_version != 1:
        return None, None, "schema_version must be integer 1"

    descriptor = payload.get("descriptor")
    if not isinstance(descriptor, dict):
        return None, None, "descriptor must be a JSON object"

    missing = [field for field in REQUIRED_DESCRIPTOR_FIELDS if field not in descriptor]
    if missing:
        return None, None, f"descriptor missing required fields: {', '.join(missing)}"

    for non_empty_field in ("server_id", "tool_id"):
        val = descriptor[non_empty_field]
        if not isinstance(val, str) or not val.strip():
            return None, None, f"descriptor.{non_empty_field} must be a non-empty string"

    for str_field in ("title", "description"):
        if not isinstance(descriptor[str_field], str):
            return None, None, f"descriptor.{str_field} must be a string"

    verdict = payload.get("verdict")
    if not isinstance(verdict, dict):
        return None, None, "verdict must be a JSON object"

    label = verdict.get("label")
    if label not in VALID_LABELS:
        return None, None, f"verdict.label must be one of {sorted(VALID_LABELS)}"

    score = verdict.get("score")
    if (
        isinstance(score, bool)
        or not isinstance(score, (int, float))
        or math.isnan(float(score))
        or math.isinf(float(score))
        or not (0.0 <= float(score) <= 1.0)
    ):
        return None, None, "verdict.score must be a finite number in [0, 1]"

    reason_codes = verdict.get("reason_codes")
    if not isinstance(reason_codes, list) or not all(
        isinstance(c, str) and len(c) > 0 for c in reason_codes
    ):
        return None, None, "verdict.reason_codes must be a list of non-empty strings"

    detector_version = verdict.get("detector_version")
    if detector_version is not None and not isinstance(detector_version, str):
        return None, None, "verdict.detector_version must be a string or null"

    return descriptor, verdict, None


def _reject_non_finite_json(constant: str) -> Any:
    """Intercetta `NaN`/`Infinity` durante il parsing JSON standard di Python."""
    raise FingerprintError(f"non-finite JSON constant not allowed: {constant}")


class EvaluatorStubHandler(BaseHTTPRequestHandler):
    """Handler HTTP multithread per lo stub del servizio Evaluator."""

    server_version = "AEGIS-Evaluator-Stub/1.0"

    def _send_json(self, status: int, payload: dict[str, Any]) -> None:
        """Invia una risposta JSON UTF-8 con intestazioni standard."""
        body = json.dumps(payload, ensure_ascii=False).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _read_json_body(self) -> tuple[Any | None, int | None, str | None, str | None]:
        """Decodifica il corpo HTTP distinguendo errori 400 da 422 (JCS/NaN)."""
        try:
            length = int(self.headers.get("Content-Length", "0"))
        except ValueError:
            return None, 400, "bad_request", "invalid Content-Length header"
        if length <= 0:
            return None, 400, "bad_request", "empty request body"
        raw = self.rfile.read(length)
        try:
            parsed = json.loads(
                raw.decode("utf-8"),
                parse_constant=_reject_non_finite_json,
            )
        except FingerprintError as exc:
            return None, 422, "fingerprint_error", str(exc)
        except (UnicodeDecodeError, json.JSONDecodeError) as exc:
            return None, 400, "bad_request", f"invalid JSON payload: {exc}"
        return parsed, None, None, None

    def do_GET(self) -> None:  # noqa: N802
        """Espone `GET /health` per healthcheck Docker e sonde del gateway."""
        path = self.path.split("?", 1)[0]
        if path == "/health":
            self._send_json(200, {"status": "ok"})
            return

        self._send_json(404, {"error_code": "not_found", "message": f"unknown path: {path}"})

    def do_POST(self) -> None:  # noqa: N802
        """Gestisce `POST /v1/evaluate` secondo CONTRACT-v1.md §4."""
        path = self.path.split("?", 1)[0]
        if path != "/v1/evaluate":
            self._send_json(404, {"error_code": "not_found", "message": f"unknown path: {path}"})
            return

        payload, err_status, err_code, err_msg = self._read_json_body()
        if err_status is not None:
            self._send_json(
                err_status,
                {"error_code": err_code or "bad_request", "message": err_msg or "invalid request"},
            )
            return

        descriptor, verdict, validation_err = _validate_evaluate_request(payload)
        if validation_err is not None or descriptor is None or verdict is None:
            self._send_json(
                400,
                {"error_code": "bad_request", "message": validation_err or "invalid request"},
            )
            return

        # 1. Calcolo del fingerprint JCS + SHA-256 (errore 422 se non canonicalizzabile).
        try:
            fingerprint = compute_fingerprint(descriptor)
        except FingerprintError as exc:
            logger.warning(
                "Fingerprint error for %s/%s: %s",
                descriptor["server_id"],
                descriptor["tool_id"],
                exc,
            )
            # Tenta comunque di registrare il DENY in audit come previsto da §4.4.
            try:
                _write_audit_record(
                    {
                        "server_id": descriptor["server_id"],
                        "tool_id": descriptor["tool_id"],
                        "decision": "DENY",
                        "policy_id": DEFAULT_POLICY_ID,
                        "policy_version": DEFAULT_POLICY_VERSION,
                        "error_code": "fingerprint_error",
                        "verdict": verdict,
                    }
                )
            except OSError:
                pass
            self._send_json(422, {"error_code": "fingerprint_error", "message": str(exc)})
            return

        # 2. Valutazione policy tramite OPA (fail-closed in caso di anomalia).
        decision, policy_id, policy_version, opa_error = _query_opa(descriptor, verdict)

        # 3. Gestione idempotente della quarantena SQLite per decisioni QUARANTINE.
        approval_id: str | None = None
        approval_status: str | None = None
        error_code: str | None = opa_error

        if decision == "QUARANTINE":
            try:
                approval_id, approval_status = _get_or_create_quarantine(
                    descriptor["server_id"],
                    descriptor["tool_id"],
                    fingerprint,
                )
                # Se un operatore ha già approvato il tool con lo stesso fingerprint,
                # la decisione diventa ALLOW (approvazione attiva).
                if approval_status == "active":
                    decision = "ALLOW"
            except sqlite3.Error as exc:
                logger.error("SQLite quarantine lookup failed: %s", exc)
                decision = "DENY"
                approval_id = None
                approval_status = None
                error_code = "quarantine_db_error"

        # 4. Scrittura sincrona e durevole (fsync) sull'audit log JSONL.
        audit_payload: dict[str, Any] = {
            "server_id": descriptor["server_id"],
            "tool_id": descriptor["tool_id"],
            "fingerprint": fingerprint,
            "verdict": verdict,
            "decision": decision,
            "policy_id": policy_id,
            "policy_version": policy_version,
            "approval_id": approval_id,
            "approval_status": approval_status,
        }
        if error_code is not None:
            audit_payload["error_code"] = error_code

        try:
            audit_event_id = _write_audit_record(audit_payload)
        except OSError as exc:
            logger.error("Failed to persist audit event to %s: %s", AUDIT_LOG, exc)
            self._send_json(
                503,
                {
                    "error_code": "audit_persistence_error",
                    "message": f"failed to persist audit record: {exc}",
                },
            )
            return

        logger.info(
            "Evaluated server_id=%s tool_id=%s label=%s -> decision=%s fingerprint=%s audit_event_id=%s",
            descriptor["server_id"],
            descriptor["tool_id"],
            verdict["label"],
            decision,
            fingerprint[:19] + "...",
            audit_event_id,
        )

        # 5. Risposta 200 strettamente conforme a CONTRACT-v1.md §4.2.
        self._send_json(
            200,
            {
                "schema_version": 1,
                "decision": decision,
                "policy_id": policy_id,
                "policy_version": policy_version,
                "fingerprint": fingerprint,
                "approval_id": approval_id,
                "approval_status": approval_status,
                "audit_event_id": audit_event_id,
            },
        )

    def log_message(self, format: str, *args: object) -> None:  # noqa: A002
        """Inoltra i log HTTP al logger configurato su stdout."""
        logger.info("%s - %s", self.address_string(), format % args)


def main() -> None:
    """Inizializza lo storage `/data` e avvia il server HTTP Evaluator."""
    try:
        _init_quarantine_db()
    except sqlite3.Error as exc:
        logger.warning("Could not initialize quarantine DB at startup (%s): %s", QUARANTINE_DB, exc)

    server = ThreadingHTTPServer(("0.0.0.0", PORT), EvaluatorStubHandler)

    def _shutdown(signum: int, _frame: object) -> None:
        logger.info("Received signal %s, shutting down evaluator stub", signum)
        threading.Thread(target=server.shutdown, daemon=True).start()

    signal.signal(signal.SIGTERM, _shutdown)
    signal.signal(signal.SIGINT, _shutdown)

    logger.info(
        "Evaluator stub listening on 0.0.0.0:%d (opa=%s, db=%s, audit=%s)",
        PORT,
        OPA_URL or "<disabled>",
        QUARANTINE_DB,
        AUDIT_LOG,
    )
    try:
        server.serve_forever()
    finally:
        server.server_close()


if __name__ == "__main__":
    main()
