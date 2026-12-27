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

# Smoke test HTTP e verifica parallela con modello ONNX reale in cache locale
AEGIS_RUN_REAL_MODEL_SMOKE=1 uv run --extra dev pytest -v tests/smoke/test_real_model_smoke.py

# Valutazione pipeline ibrida su MCPTox validation
uv run python scripts/evaluate_mcptox_val.py

# Rigenerazione dataset MCPTox
uv run python scripts/prepare_mcptox.py
```

### Concorrenza, log e versione del Detector

`AEGIS_MAX_CONCURRENT_CLASSIFICATIONS` limita le classificazioni simultanee
(default `4`). Le variabili `AEGIS_ONNX_INTRA_OP_NUM_THREADS` e
`AEGIS_ONNX_INTER_OP_NUM_THREADS` accettano interi non negativi e valgono `0`
per mantenere il dimensionamento automatico ONNX Runtime. La modalità
`ORT_SEQUENTIAL` resta quella predefinita. Il parametro inter-op si applica al
parallelismo fra nodi quando ONNX è in modalità parallela. Le richieste
condividono un'unica sessione per processo.

Il test ONNX opzionale usa `AEGIS_HF_CACHE_DIR` per la cache locale e confronta
quattro input sequenziali e concorrenti. Una quinta richiesta verifica la coda.

L'entrypoint Uvicorn del servizio emette a INFO gli eventi JSON della
classificazione. `slot_wait_ms` misura la coda fino all'inizio del worker,
`pipeline_ms` il lavoro sincrono del worker e `total_ms` l'intervallo
dall'ingresso nella route fino all'evento. Il tempo `inference_ms` restituito dal
classificatore ONNX comprende anche la tokenizzazione e la preparazione delle
finestre. I log includono token e finestre quando disponibili, il numero di
classificazioni attive all'avvio del worker (o al momento dell'annullamento
in coda) e il contatore di richieste annullate per processo. I campi di
contenuto e i dettagli delle eccezioni sono esclusi. Una disconnessione
prima dell'inferenza annulla il lavoro ancora in coda. Se la pipeline è già
partita, termina conservando lo slot e registra un evento dopo la
disconnessione, senza inviare il verdetto.

Il manifesto in `config.py` contribuisce a `detector_version`. Quando una
modifica può cambiare un verdetto, uno score o i reason code, aggiornare la
versione di ciascun componente interessato nella stessa modifica:

| Versione | Quando aggiornarla |
| --- | --- |
| `NORMALIZATION_VERSION` | Cambiano il testo normalizzato o i segnali rilevati durante la normalizzazione. |
| `SCHEMA_EXTRACTION_VERSION` | Cambiano i campi schema estratti, i loro valori o il contesto passato al modello. |
| `CLASSIFIER_VERSION` | Cambia il comportamento di tokenizzazione, inferenza o calcolo dello score ML. |
| `AGGREGATION_VERSION` | Cambia la combinazione di score o segnali che determina il verdetto finale. |
| `RULES_VERSION` | Cambiano la logica o le evidenze prodotte da una regola, anche con lo stesso codice. |

Modello e revisione, parametri delle finestre, regole attive e soglie
contribuiscono già direttamente all'hash. Impostazioni operative come host,
concorrenza e percorsi locali sono escluse. Se un cambiamento operativo
modifica i risultati della classificazione, incrementare la versione del
componente interessato. Il Gateway usa `detector_version` per rivalutare il
catalogo quando cambia la semantica della classificazione.
