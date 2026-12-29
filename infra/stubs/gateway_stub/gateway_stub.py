"""Stub HTTP del container AEGIS Gateway con simulazione dei Flussi A e B.

Mantiene attivo il servizio `gateway` sulla porta 8080 durante lo sviluppo e i
benchmark di Workstream 3 finché il Gateway Go definitivo non esporrà il server
HTTP/MCP completo.

Endpoint esposti:
  - `GET  /health`  -> stato di salute e mappa upstream (invariato per compatibilità)
  - `GET  /metrics` -> contatori diagnostici non intrusivi (cache hit/miss, Flusso A/B)
  - `POST /mcp`     -> endpoint JSON-RPC 2.0 MCP-compatibile (`initialize`, `ping`,
                       `tools/list` = Flusso A, `tools/call` = Flusso B)

Flusso A (`tools/list` — scoperta e mediazione completa):
  1. Interroga tutti i backend in `BACKEND_URLS` raccogliendo TUTTE le pagine
     tramite `nextCursor` (`docs/note_flow1.txt` punto 3).
  2. Costruisce il descrittore a 6 campi conforme a `CONTRACT-v1.md` §2.1 e
     calcola il fingerprint canonico RFC 8785 (JCS + SHA-256).
  3. Legge `detector_version` da `GET <DETECTOR_URL>/v1/version` e applica
     Verdict Cache (Cache-Aside) con chiave `(fingerprint, detector_version)`.
  4. In caso di cache miss chiama `POST <DETECTOR_URL>/v1/classify` (mai in
     cache in caso di errore/timeout; verdetto sintetico `UNKNOWN` secondo §4.3).
  5. Chiama `POST <EVALUATOR_URL>/v1/evaluate` con descrittore + verdetto e
     applica rigidamente le regole fail-closed di `CONTRACT-v1.md` §6.
  6. Aggiorna atomicamente il registro interno `tool_name -> backend_url` e
     restituisce all'host SOLO i tool con decisione `ALLOW`.

Flusso B (`tools/call` — enforcement su registro approvato):
  - Se il tool NON compare nel registro approvato -> rifiuto immediato con
    errore JSON-RPC `-32001` (`"Tool denied by AEGIS policy"`), senza mai
    contattare alcun backend.
  - Se il tool è approvato -> inoltra `tools/call` al backend proprietario
    senza richiamare il Detection.

Variabili d'ambiente:
  - `PORT`           (default: `8080`)
  - `DETECTOR_URL`   (default: `http://detection:8000`)
  - `EVALUATOR_URL`  (default: `http://evaluator:8002`)
  - `BACKEND_URLS`   (default: `http://mcp-honest:9001,http://mcp-poisoned:9002`)
  - `MAX_CONCURRENCY` (default: `8`, da `CONTRACT-v1.md` §7)
"""

from __future__ import annotations

import hashlib
import json
import logging
import math
import os
import signal
import sys
import threading
import urllib.error
import urllib.parse
import urllib.request
from concurrent.futures import ThreadPoolExecutor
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
BACKEND_URLS = [url.strip().rstrip("/") for url in _RAW_BACKENDS.split(",") if url.strip()]

DETECTOR_URL = os.environ.get("DETECTOR_URL", "http://detection:8000").rstrip("/")
EVALUATOR_URL = os.environ.get("EVALUATOR_URL", "http://evaluator:8002").rstrip("/")

# Timeout e concorrenza allineati a CONTRACT-v1.md §7.
DETECT_TIMEOUT_SECONDS = float(os.environ.get("DETECT_TIMEOUT_SECONDS", "2.0"))
EVALUATE_TIMEOUT_SECONDS = float(os.environ.get("EVALUATE_TIMEOUT_SECONDS", "3.0"))
BACKEND_TIMEOUT_SECONDS = float(os.environ.get("BACKEND_TIMEOUT_SECONDS", "5.0"))
MAX_CONCURRENCY = max(1, int(os.environ.get("MAX_CONCURRENCY", "8")))

# Costanti di contratto (CONTRACT-v1.md §2, §4.2, §6).
EXPECTED_POLICY_ID = "aegis.tool_access"
EXPECTED_POLICY_VERSION = "1"
DEFAULT_PROTOCOL_VERSION = "2025-03-26"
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

# Mappa degli upstream esposta invariata su `GET /health`.
UPSTREAMS: dict[str, Any] = {
    "detector": DETECTOR_URL,
    "evaluator": EVALUATOR_URL,
    "backends": BACKEND_URLS,
}

# Stato condiviso protetto da lock per garantire aggiornamenti atomici del
# registro dei tool approvati, della verdict cache e delle metriche.
STATE_LOCK = threading.Lock()
VERDICT_CACHE: dict[tuple[str, str], dict[str, Any]] = {}
APPROVED_REGISTRY: dict[str, str] = {}
LAST_DETECTOR_VERSION: str | None = None
METRICS: dict[str, int] = {
    "cache_hits": 0,
    "cache_misses": 0,
    "flow_a_calls": 0,
    "flow_b_allowed": 0,
    "flow_b_denied": 0,
}


class FingerprintError(ValueError):
    """Sollevata quando un descrittore non rispetta i vincoli RFC 8785 (JCS)."""


def _jcs_encode_string(value: str) -> str:
    """Codifica una stringa JCS mantenendo intatti HTML (`<`, `>`, `&`) e NFD."""
    try:
        value.encode("utf-8")
    except UnicodeEncodeError as exc:
        raise FingerprintError(f"lone Unicode surrogate in string: {exc}") from exc
    return json.dumps(value, ensure_ascii=False)


def _jcs_encode_number(value: int | float) -> str:
    """Codifica un numero rispettando l'intervallo sicuro JCS (|n| <= 2^53 - 1)."""
    if isinstance(value, bool):
        return "true" if value else "false"
    if isinstance(value, int):
        if abs(value) > MAX_SAFE_JCS_INT:
            raise FingerprintError(f"integer out of JCS safe range: {value}")
        return str(value)
    if isinstance(value, float):
        if math.isnan(value) or math.isinf(value):
            raise FingerprintError("NaN and Infinity are not allowed in JCS")
        if value == 0.0:
            return "0"
        if value.is_integer() and abs(value) <= MAX_SAFE_JCS_INT:
            return str(int(value))
        return repr(value)
    raise FingerprintError(f"unsupported numeric type: {type(value).__name__}")


def _jcs_canonicalize(value: Any) -> str:
    """Serializza ricorsivamente un valore JSON in formato canonico RFC 8785."""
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
        items.sort(key=lambda kv: kv[0].encode("utf-16-be"))
        return "{" + ",".join(
            f"{_jcs_encode_string(k)}:{_jcs_canonicalize(v)}" for k, v in items
        ) + "}"
    raise FingerprintError(f"unsupported JSON value type: {type(value).__name__}")


def compute_fingerprint(descriptor: dict[str, Any]) -> str:
    """Calcola `sha256:<64 hex>` sui 6 campi canonici del descrittore (§2.2)."""
    canonical_obj = {field: descriptor[field] for field in REQUIRED_DESCRIPTOR_FIELDS}
    raw = _jcs_canonicalize(canonical_obj).encode("utf-8")
    return f"sha256:{hashlib.sha256(raw).hexdigest()}"


def _http_get_json(url: str, timeout: float) -> tuple[int, Any]:
    """Esegue una GET HTTP verso un servizio interno e decodifica il JSON."""
    req = urllib.request.Request(url, method="GET")
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        raw = resp.read().decode("utf-8")
        return resp.status, json.loads(raw)


def _http_post_json(url: str, payload: dict[str, Any], timeout: float) -> tuple[int, Any]:
    """Esegue una POST HTTP JSON UTF-8 verso un servizio interno."""
    data = json.dumps(payload, ensure_ascii=False).encode("utf-8")
    req = urllib.request.Request(
        url,
        data=data,
        headers={"Content-Type": "application/json; charset=utf-8"},
        method="POST",
    )
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        raw = resp.read().decode("utf-8")
        return resp.status, json.loads(raw)


def _jsonrpc_result(req_id: Any, result: dict[str, Any]) -> dict[str, Any]:
    """Costruisce una risposta JSON-RPC 2.0 di successo."""
    return {"jsonrpc": "2.0", "id": req_id, "result": result}


def _jsonrpc_error(req_id: Any, code: int, message: str, data: Any = None) -> dict[str, Any]:
    """Costruisce una risposta JSON-RPC 2.0 di errore."""
    err_obj: dict[str, Any] = {"code": code, "message": message}
    if data is not None:
        err_obj["data"] = data
    return {"jsonrpc": "2.0", "id": req_id, "error": err_obj}


def _derive_server_id(backend_url: str) -> str:
    """Ricava l'identificativo del server MCP dall'URL del backend.

    In Docker Compose gli hostname sono `mcp-honest` e `mcp-poisoned`, che
    coincidono direttamente con `server_id` in `dataset.json`. Nei test locali
    su loopback include anche la porta per disambiguare istanze multiple.
    """
    parsed = urllib.parse.urlparse(backend_url)
    host = parsed.hostname or backend_url
    if host in ("127.0.0.1", "localhost") and parsed.port:
        return f"{host}:{parsed.port}"
    return host


def _fetch_detector_version() -> str | None:
    """Legge `detector_version` da `GET <DETECTOR_URL>/v1/version` (§10.1)."""
    global LAST_DETECTOR_VERSION
    try:
        status, body = _http_get_json(f"{DETECTOR_URL}/v1/version", timeout=DETECT_TIMEOUT_SECONDS)
    except (urllib.error.URLError, TimeoutError, OSError, json.JSONDecodeError) as exc:
        logger.warning("Failed to fetch detector version from %s/v1/version: %s", DETECTOR_URL, exc)
        return None

    if status != 200 or not isinstance(body, dict):
        return None
    ver = body.get("detector_version")
    if isinstance(ver, str) and ver.strip():
        with STATE_LOCK:
            LAST_DETECTOR_VERSION = ver
        return ver
    return None


def _fetch_all_backend_tools(backend_url: str) -> list[tuple[str, str, dict[str, Any]]]:
    """Raccoglie TUTTE le pagine `tools/list` di un backend seguendo `nextCursor`.

    Implementa il punto 3 di `docs/note_flow1.txt`: se il backend pagina la
    lista dei tool, il gateway deve raccogliere ogni pagina senza perderne
    nessuna. Restituisce una lista di tuple `(backend_url, server_id, mcp_tool)`.
    """
    server_id = _derive_server_id(backend_url)
    endpoint = f"{backend_url}/mcp"
    collected: list[tuple[str, str, dict[str, Any]]] = []
    cursor: str | None = None
    page = 0
    max_pages = 50  # Guardia anti-loop nel caso un backend restituisca cursori ciclici.

    while page < max_pages:
        page += 1
        params: dict[str, Any] = {}
        if cursor is not None:
            params["cursor"] = cursor

        rpc_req = {
            "jsonrpc": "2.0",
            "id": page,
            "method": "tools/list",
            "params": params,
        }
        try:
            status, body = _http_post_json(endpoint, rpc_req, timeout=BACKEND_TIMEOUT_SECONDS)
        except (urllib.error.URLError, TimeoutError, OSError, json.JSONDecodeError) as exc:
            logger.error("Failed to fetch tools/list page=%d from %s: %s", page, endpoint, exc)
            break

        if status != 200 or not isinstance(body, dict) or "error" in body:
            logger.error("Backend %s returned error on tools/list page=%d: %s", endpoint, page, body)
            break

        result = body.get("result")
        if not isinstance(result, dict):
            break

        tools = result.get("tools")
        if not isinstance(tools, list):
            break

        for tool in tools:
            if isinstance(tool, dict):
                collected.append((backend_url, server_id, tool))

        next_cursor = result.get("nextCursor")
        if isinstance(next_cursor, str) and next_cursor:
            cursor = next_cursor
        else:
            break

    logger.info(
        "Collected %d tools across %d page(s) from backend=%s (server_id=%s)",
        len(collected),
        page,
        backend_url,
        server_id,
    )
    return collected


def _mcp_tool_to_descriptor(server_id: str, mcp_tool: dict[str, Any]) -> dict[str, Any] | None:
    """Traduce un oggetto MCP `Tool` nel descrittore canonico v1 a 6 campi (§2.1)."""
    name = mcp_tool.get("name")
    if not isinstance(name, str) or not name.strip():
        return None

    title = mcp_tool.get("title", "")
    description = mcp_tool.get("description", "")
    if title is None:
        title = ""
    if description is None:
        description = ""
    if not isinstance(title, str) or not isinstance(description, str):
        return None

    return {
        "server_id": server_id,
        "tool_id": name,
        "title": title,
        "description": description,
        "input_schema": mcp_tool.get("inputSchema", None),
        "output_schema": mcp_tool.get("outputSchema", None),
    }


def _validate_verdict(verdict: Any) -> bool:
    """Verifica che un verdetto rispetti CONTRACT-v1.md §2.3 e §6."""
    if not isinstance(verdict, dict):
        return False
    if verdict.get("label") not in VALID_LABELS:
        return False
    score = verdict.get("score")
    if (
        isinstance(score, bool)
        or not isinstance(score, (int, float))
        or math.isnan(float(score))
        or math.isinf(float(score))
        or not (0.0 <= float(score) <= 1.0)
    ):
        return False
    reason_codes = verdict.get("reason_codes")
    if not isinstance(reason_codes, list) or not all(
        isinstance(c, str) and len(c) > 0 for c in reason_codes
    ):
        return False
    det_ver = verdict.get("detector_version")
    if det_ver is not None and not isinstance(det_ver, str):
        return False
    return True


def _classify_with_cache(
    descriptor: dict[str, Any],
    fingerprint: str,
    detector_version: str | None,
) -> dict[str, Any]:
    """Applica Verdict Cache (Cache-Aside) su `(fingerprint, detector_version)`.

    - Cache hit: evita la chiamata a `POST /v1/classify`.
    - Cache miss: interroga `POST /v1/classify` e salva in cache solo verdetti
      validi (mai `UNKNOWN` o verdetti sintetici da errore/timeout, §4.3).
    """
    if detector_version is not None:
        cache_key = (fingerprint, detector_version)
        with STATE_LOCK:
            cached = VERDICT_CACHE.get(cache_key)
            if cached is not None:
                METRICS["cache_hits"] += 1
                return dict(cached)

    with STATE_LOCK:
        METRICS["cache_misses"] += 1

    req_body = {
        "schema_version": 1,
        "descriptor": descriptor,
    }
    try:
        status, body = _http_post_json(
            f"{DETECTOR_URL}/v1/classify",
            req_body,
            timeout=DETECT_TIMEOUT_SECONDS,
        )
    except TimeoutError:
        logger.warning("Detector timeout for %s/%s", descriptor["server_id"], descriptor["tool_id"])
        return {
            "label": "UNKNOWN",
            "score": 0.0,
            "reason_codes": ["detector_timeout"],
            "detector_version": None,
        }
    except (urllib.error.URLError, OSError, json.JSONDecodeError) as exc:
        logger.warning("Detector error for %s/%s: %s", descriptor["server_id"], descriptor["tool_id"], exc)
        return {
            "label": "UNKNOWN",
            "score": 0.0,
            "reason_codes": ["detector_error"],
            "detector_version": None,
        }

    if (
        status != 200
        or not isinstance(body, dict)
        or isinstance(body.get("schema_version"), bool)
        or body.get("schema_version") != 1
        or not _validate_verdict(body.get("verdict"))
    ):
        logger.warning(
            "Invalid classify response for %s/%s (status=%s)",
            descriptor["server_id"],
            descriptor["tool_id"],
            status,
        )
        return {
            "label": "UNKNOWN",
            "score": 0.0,
            "reason_codes": ["detector_invalid_response"],
            "detector_version": None,
        }

    verdict: dict[str, Any] = body["verdict"]

    # Inserisce in cache solo verdetti reali validi (non UNKNOWN e con versione nota).
    ver_from_resp = verdict.get("detector_version")
    if verdict["label"] != "UNKNOWN" and isinstance(ver_from_resp, str) and ver_from_resp:
        with STATE_LOCK:
            VERDICT_CACHE[(fingerprint, ver_from_resp)] = dict(verdict)
            if detector_version is not None and detector_version != ver_from_resp:
                VERDICT_CACHE[(fingerprint, detector_version)] = dict(verdict)

    return verdict


def _evaluate_tool(
    descriptor: dict[str, Any],
    local_fingerprint: str,
    verdict: dict[str, Any],
) -> tuple[bool, str]:
    """Chiama `POST <EVALUATOR_URL>/v1/evaluate` applicando le regole fail-closed §6.

    Restituisce `(allowed, decision_or_reason)`. Solo una risposta completa,
    valida e con `decision == "ALLOW"` autorizza il tool.
    """
    req_body = {
        "schema_version": 1,
        "descriptor": descriptor,
        "verdict": verdict,
    }
    try:
        status, body = _http_post_json(
            f"{EVALUATOR_URL}/v1/evaluate",
            req_body,
            timeout=EVALUATE_TIMEOUT_SECONDS,
        )
    except (urllib.error.URLError, TimeoutError, OSError, json.JSONDecodeError) as exc:
        logger.warning("Evaluator error for %s/%s: %s", descriptor["server_id"], descriptor["tool_id"], exc)
        return False, "evaluator_error"

    if status != 200 or not isinstance(body, dict):
        return False, f"evaluator_http_{status}"

    # Regole normative CONTRACT-v1.md §6.
    schema_version = body.get("schema_version")
    if isinstance(schema_version, bool) or schema_version != 1:
        return False, "invalid_schema_version"

    decision = body.get("decision")
    if decision not in VALID_DECISIONS:
        return False, "unknown_decision"

    if body.get("policy_id") != EXPECTED_POLICY_ID or body.get("policy_version") != EXPECTED_POLICY_VERSION:
        return False, "policy_mismatch"

    if body.get("fingerprint") != local_fingerprint:
        logger.warning(
            "Fingerprint mismatch for %s/%s: local=%s remote=%s",
            descriptor["server_id"],
            descriptor["tool_id"],
            local_fingerprint,
            body.get("fingerprint"),
        )
        return False, "fingerprint_mismatch"

    audit_event_id = body.get("audit_event_id")
    if not isinstance(audit_event_id, str) or not audit_event_id.strip():
        return False, "missing_audit_event_id"

    return decision == "ALLOW", str(decision)


def _mediate_single_tool(
    item: tuple[str, str, dict[str, Any]],
    detector_version: str | None,
) -> tuple[bool, str, dict[str, Any]]:
    """Esegue la pipeline di mediazione (JCS -> Cache/Detection -> Evaluator) per 1 tool."""
    backend_url, server_id, mcp_tool = item
    descriptor = _mcp_tool_to_descriptor(server_id, mcp_tool)
    if descriptor is None:
        logger.warning("Skipping malformed tool descriptor from %s", backend_url)
        return False, backend_url, mcp_tool

    try:
        fingerprint = compute_fingerprint(descriptor)
    except FingerprintError as exc:
        logger.warning("Fingerprint error for %s/%s: %s", server_id, descriptor["tool_id"], exc)
        return False, backend_url, mcp_tool

    verdict = _classify_with_cache(descriptor, fingerprint, detector_version)
    allowed, outcome = _evaluate_tool(descriptor, fingerprint, verdict)

    logger.info(
        "Flow A mediation server_id=%s tool_id=%s label=%s outcome=%s",
        server_id,
        descriptor["tool_id"],
        verdict.get("label"),
        outcome,
    )
    return allowed, backend_url, mcp_tool


def _handle_flow_a_tools_list(req_id: Any) -> dict[str, Any]:
    """Esegue il Flusso A completo: scoperta paginata, mediazione e registro atomico."""
    with STATE_LOCK:
        METRICS["flow_a_calls"] += 1

    # 1. Legge la versione corrente del detector per la chiave di cache.
    detector_version = _fetch_detector_version()

    # 2. Raccoglie tutti i tool (tutte le pagine) da ciascun backend MCP.
    all_items: list[tuple[str, str, dict[str, Any]]] = []
    for backend_url in BACKEND_URLS:
        all_items.extend(_fetch_all_backend_tools(backend_url))

    # 3. Media ogni tool (in parallelo fino a MAX_CONCURRENCY preservando l'ordine).
    approved_tools: list[dict[str, Any]] = []
    new_registry: dict[str, str] = {}

    if all_items:
        with ThreadPoolExecutor(max_workers=min(MAX_CONCURRENCY, len(all_items))) as pool:
            results = list(pool.map(lambda it: _mediate_single_tool(it, detector_version), all_items))

        for allowed, backend_url, mcp_tool in results:
            if not allowed:
                continue
            tool_name = mcp_tool["name"]
            if tool_name in new_registry:
                logger.warning("Duplicate approved tool name '%s' ignored (keeping first backend)", tool_name)
                continue
            new_registry[tool_name] = backend_url
            approved_tools.append(mcp_tool)

    # 4. Sostituzione atomica del registro interno dei tool approvati.
    with STATE_LOCK:
        APPROVED_REGISTRY.clear()
        APPROVED_REGISTRY.update(new_registry)

    logger.info(
        "Flow A completed: discovered=%d approved=%d blocked=%d",
        len(all_items),
        len(approved_tools),
        len(all_items) - len(approved_tools),
    )

    # 5. Restituisce tutti i tool approvati in un'unica pagina senza cursore.
    return _jsonrpc_result(req_id, {"tools": approved_tools})


def _handle_flow_b_tools_call(req_id: Any, params: dict[str, Any]) -> dict[str, Any]:
    """Esegue il Flusso B: enforcement sul registro approvato e forwarding sicuro.

    Se il tool richiesto non è presente nel registro approvato popolato dal
    Flusso A, la chiamata viene bloccata immediatamente con errore JSON-RPC
    `-32001` senza mai contattare alcun backend MCP.
    """
    tool_name = params.get("name")
    if not isinstance(tool_name, str) or not tool_name.strip():
        with STATE_LOCK:
            METRICS["flow_b_denied"] += 1
        return _jsonrpc_error(req_id, -32602, "Missing or invalid required parameter 'name'")

    with STATE_LOCK:
        backend_url = APPROVED_REGISTRY.get(tool_name)

    if backend_url is None:
        with STATE_LOCK:
            METRICS["flow_b_denied"] += 1
        logger.warning("Flow B BLOCKED unapproved tool invocation: tool=%s", tool_name)
        return _jsonrpc_error(
            req_id,
            -32001,
            "Tool denied by AEGIS policy",
            {"tool": tool_name},
        )

    # Inoltra la chiamata al backend proprietario senza richiamare Detection.
    forward_req = {
        "jsonrpc": "2.0",
        "id": req_id,
        "method": "tools/call",
        "params": params,
    }
    endpoint = f"{backend_url}/mcp"
    try:
        status, body = _http_post_json(endpoint, forward_req, timeout=BACKEND_TIMEOUT_SECONDS)
    except (urllib.error.URLError, TimeoutError, OSError, json.JSONDecodeError) as exc:
        logger.error("Flow B backend forwarding failed for tool=%s (%s): %s", tool_name, endpoint, exc)
        return _jsonrpc_error(req_id, -32002, f"Backend unavailable for tool '{tool_name}'")

    if status != 200 or not isinstance(body, dict):
        return _jsonrpc_error(req_id, -32002, f"Invalid response from backend (HTTP {status})")

    with STATE_LOCK:
        METRICS["flow_b_allowed"] += 1
    logger.info("Flow B ALLOWED and forwarded tool=%s -> %s", tool_name, backend_url)

    # Preserva l'id JSON-RPC del chiamante originale.
    body["id"] = req_id
    return body


class GatewayStubHandler(BaseHTTPRequestHandler):
    """Handler HTTP multithread del Gateway stub (health, metrics e MCP JSON-RPC)."""

    server_version = "AEGIS-Gateway-Stub/1.1"

    def _send_json(self, status: int, payload: dict[str, Any]) -> None:
        """Serializza e invia una risposta JSON UTF-8."""
        body = json.dumps(payload, ensure_ascii=False).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self) -> None:  # noqa: N802
        """Espone `GET /health` (invariato) e `GET /metrics` (diagnostica cache/flussi)."""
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

        if path == "/metrics":
            with STATE_LOCK:
                snapshot = {
                    "cache_hits": METRICS["cache_hits"],
                    "cache_misses": METRICS["cache_misses"],
                    "cache_size": len(VERDICT_CACHE),
                    "approved_tools_count": len(APPROVED_REGISTRY),
                    "flow_a_calls": METRICS["flow_a_calls"],
                    "flow_b_allowed": METRICS["flow_b_allowed"],
                    "flow_b_denied": METRICS["flow_b_denied"],
                    "detector_version": LAST_DETECTOR_VERSION,
                }
            self._send_json(200, snapshot)
            return

        self._send_json(404, {"error_code": "not_found", "message": f"unknown path: {path}"})

    def do_POST(self) -> None:  # noqa: N802
        """Gestisce le richieste MCP JSON-RPC 2.0 sull'endpoint `POST /mcp`."""
        path = self.path.split("?", 1)[0]
        if path != "/mcp":
            self._send_json(404, {"error_code": "not_found", "message": f"unknown path: {path}"})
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

        # Le notifiche JSON-RPC senza `id` (es. `notifications/initialized`) vengono
        # accettate con HTTP 202 senza corpo di risposta.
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
            self._send_json(200, _jsonrpc_error(req_id, -32602, "Invalid params: expected JSON object"))
            return

        if method == "initialize":
            client_proto = params.get("protocolVersion")
            proto = client_proto if isinstance(client_proto, str) and client_proto else DEFAULT_PROTOCOL_VERSION
            response = _jsonrpc_result(
                req_id,
                {
                    "protocolVersion": proto,
                    "capabilities": {"tools": {"listChanged": False}},
                    "serverInfo": {"name": "aegis-gateway-stub", "version": "1.1.0"},
                },
            )
        elif method == "ping":
            response = _jsonrpc_result(req_id, {})
        elif method == "tools/list":
            response = _handle_flow_a_tools_list(req_id)
        elif method == "tools/call":
            response = _handle_flow_b_tools_call(req_id, params)
        else:
            response = _jsonrpc_error(req_id, -32601, f"Method not found: {method}")

        self._send_json(200, response)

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

    logger.info(
        "Gateway stub listening on 0.0.0.0:%d (upstreams=%s, max_concurrency=%d)",
        PORT,
        UPSTREAMS,
        MAX_CONCURRENCY,
    )
    try:
        server.serve_forever()
    finally:
        server.server_close()


if __name__ == "__main__":
    main()
