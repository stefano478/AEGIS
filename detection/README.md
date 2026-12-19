# AEGIS Detection Service

Servizio Python FastAPI per il rilevamento di tool MCP potenzialmente malevoli, conforme a `contracts/CONTRACT-v1.md` (perimetro esclusivo `detection/`).

## Architettura

Pipeline **Pipe-and-Filter** in `src/detection/pipeline/service.py`:
1. Validazione rigorosa del payload HTTP (`api/schemas.py`, `POST /v1/classify`).
2. Mapping DTO (`server_id -> backend`, `tool_id -> name`) e normalizzazione deterministica (`normalization/normalizer.py`).
3. Motore euristico deterministico (`heuristics/`, 7 regole in modalità `collect-all`).
4. Classificatore ML pre-addestrato (`classifiers/onnx_guard.py`, `Horizon-Labs/prompt-injection-guard-base`, revisione pin `ada120c45cc8b32ef3e692b84f9cb3810bb3ed89`, variante ONNX quantizzata CPU-only).
5. Aggregazione deterministica (`aggregation/aggregator.py`) e calcolo dinamico di `detector_version` (`config.py`).

## Avvio locale

```bash
cd detection
uv sync --python 3.12 --extra dev
uv run uvicorn detection.api.app:get_default_app --factory --host 0.0.0.0 --port 8000
```

Variabili d'ambiente principali:
- `AEGIS_HF_CACHE_DIR` / `HF_HOME`: directory persistente per la cache Hugging Face.
- `AEGIS_HF_LOCAL_ONLY`: `true` per impedire download in rete e usare solo la cache locale.
- `AEGIS_ML_SUSPICIOUS_THRESHOLD` (default `0.50`) e `AEGIS_ML_MALICIOUS_THRESHOLD` (default `0.70`).
- `AEGIS_DETECTION_HOST` (`0.0.0.0`), `AEGIS_DETECTION_PORT` (`8000`).

## Endpoint HTTP

- `POST /v1/classify` — Classifica un descrittore MCP (`schema_version: 1`).
- `GET /health` — Liveness probe (`200`).
- `GET /ready` — Readiness probe (`200` solo se il modello ONNX è carico, altrimenti `503`).
- `GET /v1/version` — Restituisce `{"detector_version": "..."}` (proposta §10.1 di `CONTRACT-v1.md`).

## Docker

```bash
docker build -t aegis-detection:dev .
docker run --rm -p 8000:8000 -v aegis_hf_cache:/cache/huggingface aegis-detection:dev
```

## Test e script

```bash
# Test unitari, di integrazione e contract test (offline, con mock)
uv run --extra dev pytest -v

# Smoke test end-to-end con modello ONNX reale in cache locale
AEGIS_RUN_REAL_MODEL_SMOKE=1 uv run --extra dev pytest -v tests/smoke/test_real_model_smoke.py

# Valutazione pipeline ibrida su MCPTox validation
uv run python scripts/evaluate_mcptox_val.py

# Rigenerazione dataset MCPTox
uv run python scripts/prepare_mcptox.py
```
