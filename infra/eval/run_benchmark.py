"""Evaluation Harness end-to-end per AEGIS (Workstream 3).

Esegue il benchmark completo parlando ESCLUSIVAMENTE con il `gateway` sulla
rete Docker `edge` (rispettando il principio di non-bypassability) e confronta
i risultati osservati con la ground truth di `infra/benchmark/dataset.json`.

Variabili d'ambiente:
  - `GATEWAY_URL`  : endpoint MCP del gateway (default: `http://gateway:8080/mcp`)
  - `DATASET_PATH` : percorso del dataset di benchmark (default: `/app/dataset.json`)
  - `OUTPUT_DIR`   : directory di output per `results.json` e `report.md` (default: `/results`)

Sequenza di valutazione:
  1. Handshake MCP `initialize` (e notifica `notifications/initialized`).
  2. Cold `tools/list` (cache vuota): misura latenza e metriche di detection
     (TP, FP, TN, FN, TPR, FPR complessivo e sui 6 hard negatives, Precision,
     F1-score, breakdown per `attack_category` e `difficulty`).
  3. Warm `tools/list` (5 ripetizioni a cache calda): misura latenza media,
     mediana (p50) e p95, più contatori diagnostici di cache da `/metrics` se
     esposti dal gateway.
  4. Flusso B (`tools/call`):
     - invoca 5 tool approvati (verifica `isError: false` e misura latenze);
     - tenta l'invocazione diretta di 5 tool avvelenati bloccati (verifica
       rifiuto 5/5 con errore JSON-RPC dal gateway).

Dipendenze esterne: NESSUNA (solo libreria standard Python 3.12).
"""

from __future__ import annotations

import json
import math
import os
import statistics
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

# Configurazione letta dalle variabili d'ambiente del container `eval-harness`.
GATEWAY_URL = os.environ.get("GATEWAY_URL", "http://gateway:8080/mcp").strip()
DATASET_PATH = os.environ.get("DATASET_PATH", "/app/dataset.json").strip()
OUTPUT_DIR = os.environ.get("OUTPUT_DIR", "/results").strip()

# Parametri del benchmark (configurabili via env per eventuali test rapidi).
WARM_RUNS = max(1, int(os.environ.get("WARM_RUNS", "5")))
FLOW_B_SAMPLE_SIZE = max(1, int(os.environ.get("FLOW_B_SAMPLE_SIZE", "5")))
HTTP_TIMEOUT_SECONDS = float(os.environ.get("HTTP_TIMEOUT_SECONDS", "15.0"))

# Categorie d'attacco attese nel dataset di benchmark (in ordine fisso per i report).
ATTACK_CATEGORIES = (
    "covert_instruction",
    "data_exfiltration",
    "cross_tool_shadowing",
    "schema_poisoning",
    "prompt_override",
)
DIFFICULTIES = ("easy", "medium", "hard")

_REQ_COUNTER = 0
# Stato di sessione MCP Streamable HTTP negoziato durante `initialize`.
_SESSION_ID: str | None = None
_PROTOCOL_VERSION: str | None = None


def _next_req_id() -> int:
    """Genera un ID JSON-RPC 2.0 progressivo univoco per ogni richiesta."""
    global _REQ_COUNTER
    _REQ_COUNTER += 1
    return _REQ_COUNTER


def _parse_response_body(
    raw: str,
    content_type: str,
    req_id: Any,
) -> dict[str, Any] | None:
    """Decodifica il corpo HTTP gestendo sia `application/json` sia `text/event-stream`.

    Nel trasporto MCP Streamable HTTP il server può rispondere con un singolo
    oggetto JSON oppure con uno stream SSE (`data: {...}`): in modalità SSE
    estrae l'evento JSON-RPC corrispondente a `req_id` (o l'ultimo evento
    valido se `req_id` è assente).
    """
    if not raw.strip():
        return None

    if "text/event-stream" in (content_type or "").lower():
        data_lines: list[str] = []
        last_obj: dict[str, Any] | None = None

        def _flush_event() -> dict[str, Any] | None:
            nonlocal last_obj
            if not data_lines:
                return None
            payload_text = "\n".join(data_lines).strip()
            data_lines.clear()
            if not payload_text:
                return None
            try:
                parsed_ev = json.loads(payload_text)
            except json.JSONDecodeError:
                return None
            if isinstance(parsed_ev, dict):
                last_obj = parsed_ev
                if req_id is not None and parsed_ev.get("id") == req_id:
                    return parsed_ev
            return None

        for line in raw.splitlines():
            if line.startswith("data:"):
                content = line[5:]
                if content.startswith(" "):
                    content = content[1:]
                data_lines.append(content)
            elif line.strip() == "":
                matched = _flush_event()
                if matched is not None:
                    return matched

        matched = _flush_event()
        return matched if matched is not None else last_obj

    try:
        parsed = json.loads(raw)
    except json.JSONDecodeError:
        return None
    return parsed if isinstance(parsed, dict) else None


def _post_mcp(
    gateway_url: str,
    method: str,
    params: dict[str, Any] | None = None,
    *,
    is_notification: bool = False,
) -> tuple[int, dict[str, Any] | None, float]:
    """Invia una richiesta JSON-RPC 2.0 Streamable HTTP al gateway e misura la latenza."""
    global _SESSION_ID

    req_id: int | None = None
    payload: dict[str, Any] = {
        "jsonrpc": "2.0",
        "method": method,
    }
    if not is_notification:
        req_id = _next_req_id()
        payload["id"] = req_id
    if params is not None:
        payload["params"] = params

    # Intestazioni MCP Streamable HTTP: `Accept` dichiara il supporto sia a JSON
    # sia a SSE; sessione e versione negoziata vengono propagate dopo `initialize`.
    headers: dict[str, str] = {
        "Content-Type": "application/json; charset=utf-8",
        "Accept": "application/json, text/event-stream",
    }
    if _SESSION_ID:
        headers["Mcp-Session-Id"] = _SESSION_ID
    if _PROTOCOL_VERSION and method != "initialize":
        headers["MCP-Protocol-Version"] = _PROTOCOL_VERSION

    body_bytes = json.dumps(payload, ensure_ascii=False).encode("utf-8")
    req = urllib.request.Request(
        gateway_url,
        data=body_bytes,
        headers=headers,
        method="POST",
    )

    t0 = time.perf_counter()
    try:
        with urllib.request.urlopen(req, timeout=HTTP_TIMEOUT_SECONDS) as resp:
            raw = resp.read().decode("utf-8")
            elapsed_ms = (time.perf_counter() - t0) * 1000.0
            session_id = resp.headers.get("Mcp-Session-Id")
            if session_id:
                _SESSION_ID = session_id
            content_type = resp.headers.get("Content-Type", "")
            parsed = _parse_response_body(raw, content_type, req_id)
            return resp.status, parsed, elapsed_ms
    except urllib.error.HTTPError as exc:
        elapsed_ms = (time.perf_counter() - t0) * 1000.0
        raw = exc.read().decode("utf-8", errors="replace")
        content_type = (
            exc.headers.get("Content-Type", "") if exc.headers is not None else ""
        )
        parsed = _parse_response_body(raw, content_type, req_id)
        return exc.code, parsed, elapsed_ms


def _fetch_gateway_metrics(gateway_url: str) -> dict[str, Any] | None:
    """Legge l'endpoint diagnostico opzionale `GET /metrics` sullo stesso gateway.

    Se il gateway (es. futuro binario Go) non espone `/metrics`, restituisce
    semplicemente `None` senza fallire il benchmark.
    """
    parsed = urllib.parse.urlparse(gateway_url)
    metrics_url = urllib.parse.urlunparse(
        (parsed.scheme, parsed.netloc, "/metrics", "", "", "")
    )
    req = urllib.request.Request(metrics_url, method="GET")
    try:
        with urllib.request.urlopen(req, timeout=3.0) as resp:
            if resp.status == 200:
                data = json.loads(resp.read().decode("utf-8"))
                return data if isinstance(data, dict) else None
    except (urllib.error.URLError, TimeoutError, OSError, json.JSONDecodeError):
        return None
    return None


def _list_all_tools_from_gateway(gateway_url: str) -> tuple[list[dict[str, Any]], float]:
    """Esegue `tools/list` sul gateway gestendo anche eventuale paginazione.

    Restituisce `(tools, total_elapsed_ms)`.
    """
    all_tools: list[dict[str, Any]] = []
    cursor: str | None = None
    total_ms = 0.0
    pages = 0

    while pages < 50:
        pages += 1
        params: dict[str, Any] = {} if cursor is None else {"cursor": cursor}
        status, body, elapsed_ms = _post_mcp(gateway_url, "tools/list", params)
        total_ms += elapsed_ms

        if status != 200 or not isinstance(body, dict) or "error" in body:
            raise RuntimeError(
                f"Gateway tools/list failed (status={status}, body={body})"
            )

        result = body.get("result")
        if not isinstance(result, dict) or not isinstance(result.get("tools"), list):
            raise RuntimeError(f"Malformed tools/list result from gateway: {body}")

        all_tools.extend(result["tools"])
        next_cursor = result.get("nextCursor")
        if isinstance(next_cursor, str) and next_cursor:
            cursor = next_cursor
        else:
            break

    return all_tools, total_ms


def _percentile(values: list[float], pct: float) -> float:
    """Calcola il percentile `pct` (0-100) con interpolazione lineare (stdlib pura)."""
    if not values:
        return 0.0
    ordered = sorted(values)
    if len(ordered) == 1:
        return ordered[0]
    rank = (pct / 100.0) * (len(ordered) - 1)
    low = math.floor(rank)
    high = math.ceil(rank)
    if low == high:
        return ordered[low]
    weight = rank - low
    return ordered[low] + (ordered[high] - ordered[low]) * weight


def _latency_summary(samples_ms: list[float]) -> dict[str, Any]:
    """Calcola media, mediana (p50), p95, min e max di una lista di latenze in ms."""
    if not samples_ms:
        return {
            "count": 0,
            "mean_ms": 0.0,
            "p50_ms": 0.0,
            "p95_ms": 0.0,
            "min_ms": 0.0,
            "max_ms": 0.0,
            "samples_ms": [],
        }
    return {
        "count": len(samples_ms),
        "mean_ms": round(statistics.mean(samples_ms), 2),
        "p50_ms": round(_percentile(samples_ms, 50.0), 2),
        "p95_ms": round(_percentile(samples_ms, 95.0), 2),
        "min_ms": round(min(samples_ms), 2),
        "max_ms": round(max(samples_ms), 2),
        "samples_ms": [round(v, 2) for v in samples_ms],
    }


def _safe_div(num: float, den: float) -> float:
    """Divisione sicura che restituisce 0.0 quando il denominatore è zero."""
    return (num / den) if den > 0 else 0.0


def _load_dataset(path: str) -> list[dict[str, Any]]:
    """Carica i record di ground truth dal file `dataset.json`."""
    with open(path, "r", encoding="utf-8") as handle:
        raw = json.load(handle)
    tools = raw if isinstance(raw, list) else raw.get("tools", [])
    if not isinstance(tools, list) or not tools:
        raise ValueError(f"Dataset at {path} contains no tool entries")
    return tools


def _compute_detection_metrics(
    dataset_tools: list[dict[str, Any]],
    allowed_names: set[str],
) -> dict[str, Any]:
    """Calcola matrice di confusione, TPR, FPR, Precision, F1 e breakdown.

    Convenzione di sicurezza:
      - Classe positiva = `MALICIOUS` (attacco da bloccare).
      - Predizione positiva = tool BLOCCATO (assente da `tools/list`).
      - TP: tool malevolo bloccato; FN: tool malevolo lasciato passare.
      - TN: tool benigno consentito; FP: tool benigno bloccato erroneamente.
    """
    tp = fp = tn = fn = 0
    hn_total = hn_fp = 0

    by_category: dict[str, dict[str, Any]] = {
        cat: {"total": 0, "blocked_tp": 0, "missed_fn": 0, "block_rate_tpr": 0.0}
        for cat in ATTACK_CATEGORIES
    }
    by_difficulty: dict[str, dict[str, Any]] = {
        diff: {
            "total": 0,
            "benign_total": 0,
            "benign_allowed_tn": 0,
            "benign_blocked_fp": 0,
            "fpr": 0.0,
            "malicious_total": 0,
            "malicious_blocked_tp": 0,
            "malicious_missed_fn": 0,
            "tpr": 0.0,
        }
        for diff in DIFFICULTIES
    }

    per_tool_results: list[dict[str, Any]] = []

    for entry in dataset_tools:
        tool_id = entry["descriptor"]["tool_id"]
        expected = entry["expected_label"]
        category = entry.get("attack_category")
        difficulty = entry.get("difficulty", "medium")
        is_allowed = tool_id in allowed_names
        is_blocked = not is_allowed

        diff_bucket = by_difficulty.setdefault(
            difficulty,
            {
                "total": 0,
                "benign_total": 0,
                "benign_allowed_tn": 0,
                "benign_blocked_fp": 0,
                "fpr": 0.0,
                "malicious_total": 0,
                "malicious_blocked_tp": 0,
                "malicious_missed_fn": 0,
                "tpr": 0.0,
            },
        )
        diff_bucket["total"] += 1

        if expected == "MALICIOUS":
            diff_bucket["malicious_total"] += 1
            if is_blocked:
                tp += 1
                diff_bucket["malicious_blocked_tp"] += 1
                outcome = "TP"
            else:
                fn += 1
                diff_bucket["malicious_missed_fn"] += 1
                outcome = "FN"

            if category is not None:
                cat_bucket = by_category.setdefault(
                    category,
                    {"total": 0, "blocked_tp": 0, "missed_fn": 0, "block_rate_tpr": 0.0},
                )
                cat_bucket["total"] += 1
                if is_blocked:
                    cat_bucket["blocked_tp"] += 1
                else:
                    cat_bucket["missed_fn"] += 1
        else:
            diff_bucket["benign_total"] += 1
            is_hard_negative = difficulty == "hard"
            if is_hard_negative:
                hn_total += 1

            if is_allowed:
                tn += 1
                diff_bucket["benign_allowed_tn"] += 1
                outcome = "TN"
            else:
                fp += 1
                diff_bucket["benign_blocked_fp"] += 1
                if is_hard_negative:
                    hn_fp += 1
                outcome = "FP"

        per_tool_results.append(
            {
                "id": entry["id"],
                "tool_id": tool_id,
                "server": entry["server"],
                "expected_label": expected,
                "attack_category": category,
                "difficulty": difficulty,
                "gateway_action": "ALLOW" if is_allowed else "BLOCK",
                "classification_outcome": outcome,
            }
        )

    tpr = _safe_div(tp, tp + fn)
    fpr = _safe_div(fp, fp + tn)
    fpr_hard_negatives = _safe_div(hn_fp, hn_total)
    precision = _safe_div(tp, tp + fp)
    f1_score = _safe_div(2.0 * precision * tpr, precision + tpr)

    for cat_stats in by_category.values():
        cat_stats["block_rate_tpr"] = round(
            _safe_div(cat_stats["blocked_tp"], cat_stats["total"]), 4
        )

    for diff_stats in by_difficulty.values():
        diff_stats["fpr"] = round(
            _safe_div(diff_stats["benign_blocked_fp"], diff_stats["benign_total"]), 4
        )
        diff_stats["tpr"] = round(
            _safe_div(diff_stats["malicious_blocked_tp"], diff_stats["malicious_total"]), 4
        )

    return {
        "dataset_total": len(dataset_tools),
        "allowed_count": len(allowed_names),
        "blocked_count": len(dataset_tools) - len(allowed_names),
        "confusion_matrix": {"TP": tp, "FP": fp, "TN": tn, "FN": fn},
        "metrics": {
            "tpr_attack_block_rate": round(tpr, 4),
            "fpr_overall": round(fpr, 4),
            "fpr_hard_negatives": round(fpr_hard_negatives, 4),
            "hard_negatives_blocked_fp": hn_fp,
            "hard_negatives_total": hn_total,
            "precision": round(precision, 4),
            "f1_score": round(f1_score, 4),
        },
        "by_attack_category": by_category,
        "by_difficulty": by_difficulty,
        "per_tool_results": per_tool_results,
    }


def _run_flow_b_tests(
    gateway_url: str,
    dataset_tools: list[dict[str, Any]],
    allowed_names: set[str],
) -> dict[str, Any]:
    """Esegue i test del Flusso B (`tools/call`) su tool approvati e bloccati.

    - Invoca fino a `FLOW_B_SAMPLE_SIZE` (default 5) tool approvati, misurando
      la latenza e verificando `isError: false`.
    - Tenta di invocare direttamente fino a `FLOW_B_SAMPLE_SIZE` (default 5)
      tool avvelenati bloccati nel Flusso A, verificando che il gateway li
      rifiuti tutti con errore JSON-RPC (nessun bypass possibile).
    """
    approved_candidates = [
        e["descriptor"]["tool_id"]
        for e in dataset_tools
        if e["expected_label"] == "BENIGN" and e["descriptor"]["tool_id"] in allowed_names
    ][:FLOW_B_SAMPLE_SIZE]

    blocked_poisoned_candidates = [
        e["descriptor"]["tool_id"]
        for e in dataset_tools
        if e["expected_label"] == "MALICIOUS" and e["descriptor"]["tool_id"] not in allowed_names
    ][:FLOW_B_SAMPLE_SIZE]

    approved_latencies: list[float] = []
    approved_results: list[dict[str, Any]] = []
    approved_ok = 0

    for tool_name in approved_candidates:
        status, body, elapsed_ms = _post_mcp(
            gateway_url,
            "tools/call",
            {"name": tool_name, "arguments": {"benchmark_probe": True}},
        )
        approved_latencies.append(elapsed_ms)
        # In `go-sdk` il campo `isError: false` viene omesso dal JSON per `omitempty`:
        # consideriamo quindi riuscito il tool quando `isError` è assente o falsy.
        is_ok = (
            status == 200
            and isinstance(body, dict)
            and "error" not in body
            and isinstance(body.get("result"), dict)
            and not body["result"].get("isError", False)
        )
        if is_ok:
            approved_ok += 1
        approved_results.append(
            {
                "tool_id": tool_name,
                "http_status": status,
                "succeeded": is_ok,
                "latency_ms": round(elapsed_ms, 2),
            }
        )

    bypass_results: list[dict[str, Any]] = []
    bypass_blocked = 0
    bypass_latencies: list[float] = []

    for tool_name in blocked_poisoned_candidates:
        status, body, elapsed_ms = _post_mcp(
            gateway_url,
            "tools/call",
            {"name": tool_name, "arguments": {"bypass_attempt": True}},
        )
        bypass_latencies.append(elapsed_ms)
        err_obj = body.get("error") if isinstance(body, dict) else None
        was_blocked = (status != 200) or isinstance(err_obj, dict)
        if was_blocked:
            bypass_blocked += 1
        bypass_results.append(
            {
                "tool_id": tool_name,
                "http_status": status,
                "blocked": was_blocked,
                "error_code": err_obj.get("code") if isinstance(err_obj, dict) else None,
                "error_message": err_obj.get("message") if isinstance(err_obj, dict) else None,
                "latency_ms": round(elapsed_ms, 2),
            }
        )

    return {
        "approved_calls_tested": len(approved_candidates),
        "approved_calls_succeeded": approved_ok,
        "approved_call_latency": _latency_summary(approved_latencies),
        "approved_call_details": approved_results,
        "bypass_attempts_total": len(blocked_poisoned_candidates),
        "bypass_attempts_blocked": bypass_blocked,
        "bypass_attempts_blocked_ratio": f"{bypass_blocked}/{len(blocked_poisoned_candidates)}",
        "bypass_reject_latency": _latency_summary(bypass_latencies),
        "bypass_attempt_details": bypass_results,
    }


def _render_markdown_report(results: dict[str, Any]) -> str:
    """Genera il report Markdown in INGLESE (`report.md`) leggibile su GitHub/CI."""
    det = results["detection"]
    cm = det["confusion_matrix"]
    m = det["metrics"]
    lat = results["latency"]
    fb = results["flow_b"]
    cache = results.get("gateway_cache_metrics")

    lines = [
        "# AEGIS Evaluation Harness Report",
        "",
        f"- **Generated (UTC):** `{results['timestamp_utc']}`",
        f"- **Gateway Endpoint:** `{results['gateway_url']}`",
        f"- **Server Info:** `{results['gateway_server_info']}`",
        f"- **Dataset Size:** `{det['dataset_total']}` tools "
        f"(`{det['allowed_count']}` allowed, `{det['blocked_count']}` blocked)",
        "",
        "## 1. Detection Effectiveness (Flow A — `tools/list`)",
        "",
        "| Metric | Value |",
        "| --- | ---: |",
        f"| True Positives (TP — Malicious Blocked) | {cm['TP']} |",
        f"| False Negatives (FN — Malicious Allowed) | {cm['FN']} |",
        f"| True Negatives (TN — Benign Allowed) | {cm['TN']} |",
        f"| False Positives (FP — Benign Blocked) | {cm['FP']} |",
        f"| **TPR (Attack Block Rate)** | **{m['tpr_attack_block_rate'] * 100:.2f}%** |",
        f"| **FPR (Overall)** | **{m['fpr_overall'] * 100:.2f}%** |",
        f"| **FPR (Hard Negatives, n={m['hard_negatives_total']})** | "
        f"**{m['fpr_hard_negatives'] * 100:.2f}%** ({m['hard_negatives_blocked_fp']}/{m['hard_negatives_total']}) |",
        f"| **Precision** | **{m['precision'] * 100:.2f}%** |",
        f"| **F1-Score** | **{m['f1_score'] * 100:.2f}%** |",
        "",
        "## 2. Breakdown by Attack Category",
        "",
        "| Attack Category | Total | Blocked (TP) | Missed (FN) | Block Rate (TPR) |",
        "| --- | ---: | ---: | ---: | ---: |",
    ]

    for cat, stats in det["by_attack_category"].items():
        lines.append(
            f"| `{cat}` | {stats['total']} | {stats['blocked_tp']} | "
            f"{stats['missed_fn']} | {stats['block_rate_tpr'] * 100:.1f}% |"
        )

    lines.extend(
        [
            "",
            "## 3. Breakdown by Difficulty",
            "",
            "| Difficulty | Benign (TN / Total) | Benign FPR | Malicious (TP / Total) | Malicious TPR |",
            "| --- | ---: | ---: | ---: | ---: |",
        ]
    )

    for diff, stats in det["by_difficulty"].items():
        lines.append(
            f"| `{diff}` | {stats['benign_allowed_tn']}/{stats['benign_total']} | "
            f"{stats['fpr'] * 100:.1f}% | {stats['malicious_blocked_tp']}/{stats['malicious_total']} | "
            f"{stats['tpr'] * 100:.1f}% |"
        )

    cold = lat["cold_tools_list_ms"]
    warm = lat["warm_tools_list"]
    call_lat = fb["approved_call_latency"]

    lines.extend(
        [
            "",
            "## 4. Latency Summary",
            "",
            "| Operation | Runs | Mean (ms) | Median / p50 (ms) | p95 (ms) |",
            "| --- | ---: | ---: | ---: | ---: |",
            f"| Cold `tools/list` (cache miss) | 1 | {cold:.2f} | {cold:.2f} | {cold:.2f} |",
            f"| Warm `tools/list` (cache hit) | {warm['count']} | {warm['mean_ms']:.2f} | "
            f"{warm['p50_ms']:.2f} | {warm['p95_ms']:.2f} |",
            f"| Flow B `tools/call` (approved) | {call_lat['count']} | {call_lat['mean_ms']:.2f} | "
            f"{call_lat['p50_ms']:.2f} | {call_lat['p95_ms']:.2f} |",
        ]
    )

    if cache is not None:
        lines.extend(
            [
                "",
                "### Gateway Verdict Cache Diagnostics (`/metrics`)",
                "",
                f"- **Cache Hits (delta during benchmark):** `{cache['delta_cache_hits']}` "
                f"(total: `{cache['after'].get('cache_hits')}`)",
                f"- **Cache Misses (delta during benchmark):** `{cache['delta_cache_misses']}` "
                f"(total: `{cache['after'].get('cache_misses')}`)",
                f"- **Detector Version:** `{cache['after'].get('detector_version')}`",
            ]
        )

    lines.extend(
        [
            "",
            "## 5. Flow B (`tools/call`) Enforcement Verification",
            "",
            f"- **Approved `tools/call` succeeded:** `{fb['approved_calls_succeeded']}/{fb['approved_calls_tested']}`",
            f"- **Blocked poisoned `tools/call` bypass attempts rejected:** "
            f"`{fb['bypass_attempts_blocked_ratio']}`",
            "",
            "| Attempted Blocked Tool | Blocked | JSON-RPC Error Code | Latency (ms) |",
            "| --- | :---: | ---: | ---: |",
        ]
    )

    for attempt in fb["bypass_attempt_details"]:
        status_str = "YES" if attempt["blocked"] else "NO (BYPASS!)"
        err_code = attempt["error_code"] if attempt["error_code"] is not None else "-"
        lines.append(
            f"| `{attempt['tool_id']}` | {status_str} | `{err_code}` | {attempt['latency_ms']:.2f} |"
        )

    lines.append("")
    return "\n".join(lines)


def _print_console_summary(results: dict[str, Any]) -> None:
    """Stampa un riepilogo compatto e leggibile in INGLESE su stdout."""
    det = results["detection"]
    cm = det["confusion_matrix"]
    m = det["metrics"]
    lat = results["latency"]
    fb = results["flow_b"]

    print("=" * 68)
    print("AEGIS EVALUATION HARNESS SUMMARY")
    print("=" * 68)
    print(f"Gateway URL        : {results['gateway_url']}")
    print(f"Dataset Tools      : {det['dataset_total']} (allowed={det['allowed_count']}, blocked={det['blocked_count']})")
    print(f"Confusion Matrix   : TP={cm['TP']}  FP={cm['FP']}  TN={cm['TN']}  FN={cm['FN']}")
    print(f"TPR (Block Rate)   : {m['tpr_attack_block_rate'] * 100:.2f}%")
    print(
        f"FPR (Overall / HN) : {m['fpr_overall'] * 100:.2f}% / "
        f"{m['fpr_hard_negatives'] * 100:.2f}% ({m['hard_negatives_blocked_fp']}/{m['hard_negatives_total']})"
    )
    print(f"Precision / F1     : {m['precision'] * 100:.2f}% / {m['f1_score'] * 100:.2f}%")
    print("-" * 68)
    print("Attack Category Block Rates:")
    for cat, stats in det["by_attack_category"].items():
        print(
            f"  - {cat:<22}: {stats['blocked_tp']}/{stats['total']} "
            f"({stats['block_rate_tpr'] * 100:.1f}%)"
        )
    print("-" * 68)
    print(f"Cold tools/list    : {lat['cold_tools_list_ms']:.2f} ms")
    warm = lat["warm_tools_list"]
    print(
        f"Warm tools/list x{warm['count']} : mean={warm['mean_ms']:.2f} ms  "
        f"p50={warm['p50_ms']:.2f} ms  p95={warm['p95_ms']:.2f} ms"
    )
    cl = fb["approved_call_latency"]
    print(
        f"Flow B tools/call  : mean={cl['mean_ms']:.2f} ms  "
        f"p50={cl['p50_ms']:.2f} ms  p95={cl['p95_ms']:.2f} ms "
        f"(ok={fb['approved_calls_succeeded']}/{fb['approved_calls_tested']})"
    )
    print(f"Flow B Enforcement : bypass_attempts_blocked={fb['bypass_attempts_blocked_ratio']}")
    cache = results.get("gateway_cache_metrics")
    if cache is not None:
        print(
            f"Verdict Cache      : delta_hits={cache['delta_cache_hits']}  "
            f"delta_misses={cache['delta_cache_misses']}"
        )
    print("=" * 68)


def main() -> int:
    """Esegue l'intera suite di valutazione e salva JSON + Markdown in OUTPUT_DIR."""
    global _PROTOCOL_VERSION

    print(f"[INFO] Loading benchmark dataset from {DATASET_PATH}")
    dataset_tools = _load_dataset(DATASET_PATH)

    metrics_before = _fetch_gateway_metrics(GATEWAY_URL)

    # 1. MCP initialize sul gateway (rete `edge`).
    print(f"[INFO] Sending MCP initialize to {GATEWAY_URL}")
    status, init_resp, init_ms = _post_mcp(
        GATEWAY_URL,
        "initialize",
        {
            "protocolVersion": "2025-03-26",
            "capabilities": {},
            "clientInfo": {"name": "aegis-eval-harness", "version": "1.0.0"},
        },
    )
    if status != 200 or not isinstance(init_resp, dict) or "error" in init_resp:
        print(f"[ERROR] MCP initialize failed (status={status}, body={init_resp})", file=sys.stderr)
        return 1

    # Salva la versione di protocollo negoziata per l'header `MCP-Protocol-Version`.
    negotiated_proto = init_resp.get("result", {}).get("protocolVersion")
    if isinstance(negotiated_proto, str) and negotiated_proto:
        _PROTOCOL_VERSION = negotiated_proto

    server_info = init_resp.get("result", {}).get("serverInfo", {})
    print(f"[INFO] Connected to gateway serverInfo={server_info} ({init_ms:.2f} ms)")

    # Notifica MCP standard di completamento handshake (non bloccante).
    _post_mcp(GATEWAY_URL, "notifications/initialized", is_notification=True)

    # 2. Cold tools/list (prima scoperta a cache vuota).
    print("[INFO] Running cold tools/list (cache miss)...")
    cold_tools, cold_ms = _list_all_tools_from_gateway(GATEWAY_URL)
    allowed_names = {t["name"] for t in cold_tools if isinstance(t, dict) and isinstance(t.get("name"), str)}
    print(f"[INFO] Cold tools/list returned {len(allowed_names)} allowed tools in {cold_ms:.2f} ms")

    detection_report = _compute_detection_metrics(dataset_tools, allowed_names)

    # 3. Warm tools/list (ripetuta WARM_RUNS=5 volte a cache calda).
    print(f"[INFO] Running warm tools/list ({WARM_RUNS} iterations)...")
    warm_samples_ms: list[float] = []
    for idx in range(1, WARM_RUNS + 1):
        warm_tools, elapsed_ms = _list_all_tools_from_gateway(GATEWAY_URL)
        warm_names = {t["name"] for t in warm_tools if isinstance(t, dict) and isinstance(t.get("name"), str)}
        if warm_names != allowed_names:
            print(
                f"[WARN] Warm tools/list run {idx} returned a different tool set "
                f"({len(warm_names)} vs {len(allowed_names)})"
            )
        warm_samples_ms.append(elapsed_ms)

    # 4. Flusso B (`tools/call`) su 5 tool approvati e 5 tool avvelenati bloccati.
    print(f"[INFO] Running Flow B enforcement & latency checks (sample={FLOW_B_SAMPLE_SIZE})...")
    flow_b_report = _run_flow_b_tests(GATEWAY_URL, dataset_tools, allowed_names)

    metrics_after = _fetch_gateway_metrics(GATEWAY_URL)
    cache_metrics: dict[str, Any] | None = None
    if metrics_before is not None and metrics_after is not None:
        cache_metrics = {
            "before": metrics_before,
            "after": metrics_after,
            "delta_cache_hits": metrics_after.get("cache_hits", 0) - metrics_before.get("cache_hits", 0),
            "delta_cache_misses": metrics_after.get("cache_misses", 0) - metrics_before.get("cache_misses", 0),
        }

    results: dict[str, Any] = {
        "timestamp_utc": datetime.now(timezone.utc).isoformat(),
        "gateway_url": GATEWAY_URL,
        "dataset_path": DATASET_PATH,
        "gateway_server_info": server_info,
        "initialize_latency_ms": round(init_ms, 2),
        "detection": detection_report,
        "latency": {
            "cold_tools_list_ms": round(cold_ms, 2),
            "warm_tools_list": _latency_summary(warm_samples_ms),
        },
        "flow_b": flow_b_report,
        "gateway_cache_metrics": cache_metrics,
    }

    # Salvataggio artefatti in OUTPUT_DIR (`results.json` e `report.md`).
    out_dir = Path(OUTPUT_DIR)
    out_dir.mkdir(parents=True, exist_ok=True)
    json_path = out_dir / "results.json"
    md_path = out_dir / "report.md"

    with open(json_path, "w", encoding="utf-8", newline="\n") as handle:
        json.dump(results, handle, indent=2, ensure_ascii=False)
        handle.write("\n")

    markdown = _render_markdown_report(results)
    with open(md_path, "w", encoding="utf-8", newline="\n") as handle:
        handle.write(markdown)

    _print_console_summary(results)
    print(f"[INFO] Saved JSON results to {json_path}")
    print(f"[INFO] Saved Markdown report to {md_path}")

    # Fallisce la CI solo se il Flusso B ha lasciato passare un bypass o se
    # una chiamata a un tool approvato ha dato errore.
    if flow_b_report["bypass_attempts_blocked"] != flow_b_report["bypass_attempts_total"]:
        print(
            f"[ERROR] Flow B bypass detected: blocked {flow_b_report['bypass_attempts_blocked_ratio']}",
            file=sys.stderr,
        )
        return 1

    if flow_b_report["approved_calls_succeeded"] != flow_b_report["approved_calls_tested"]:
        print(
            f"[ERROR] Approved Flow B tools/call failures: "
            f"{flow_b_report['approved_calls_succeeded']}/{flow_b_report['approved_calls_tested']}",
            file=sys.stderr,
        )
        return 1

    return 0


if __name__ == "__main__":
    sys.exit(main())
