# AEGIS — Documentazione Tecnica del Detection Service

Questo documento descrive l'architettura completa, le scelte ML, l'integrazione contrattuale HTTP (`contracts/CONTRACT-v1.md`), le prestazioni misurate su CPU e i limiti noti del **Detection Service** di **AEGIS**.

---

## 1. Architettura complessiva

Il Detection Service è un microservizio Python 3.12 basato su **FastAPI**, strutturato secondo i pattern:
- **Pipe-and-Filter (`pipeline/service.py`)**: `RawToolInput` → normalizzazione → euristiche → ML → aggregazione → `Verdict`.
- **Chain of Responsibility (`heuristics/engine.py`)**: esecuzione in modalità `collect-all` di tutte le 7 regole deterministiche.
- **Strategy (`classifiers/base.py`)**: interfaccia `ToolClassifier` con implementazioni intercambiabili (`OnnxPromptInjectionClassifier` per runtime CPU e `MockToolClassifier` per test offline).

Moduli principali sotto `detection/src/detection/`:
- `config.py`: `ThresholdSettings`, `DetectionSettings`, calcolo deterministico `detector_version`.
- `domain/`: `NormalizedTool`, `Severity`, `ReasonCode`, `HeuristicMatch`, `ClassifierResult`, `MLReasonCode`, `VerdictLabel`, `Verdict`.
- `normalization/normalizer.py`: `normalize_description()` (newline letterali, Unicode NFKC, tracciamento caratteri invisibili/bidi).
- `heuristics/`: `SemanticField`, `iter_semantic_text_fields()`, `HeuristicEngine`, 7 regole in `rules.py`.
- `classifiers/`: `ToolClassifier`, `OnnxPromptInjectionClassifier`, `MockToolClassifier`.
- `aggregation/aggregator.py`: `VerdictAggregator`.
- `pipeline/service.py`: `DetectionPipeline`.
- `api/`: `schemas.py` (validazione JSON rigorosa + DTO Pydantic), `routes.py`, `app.py` (caricamento e warm-up nel lifespan).

---

## 2. Classificatore ML pre-addestrato e confronto PyTorch vs ONNX

- **Modello:** `Horizon-Labs/prompt-injection-guard-base` (architettura `ModernBertForSequenceClassification`, 308M parametri, classi `0: SAFE`, `1: INJECTION`).
- **Revisione fissata (pin):** `ada120c45cc8b32ef3e692b84f9cb3810bb3ed89` (`v2.3.1`, comprensiva del fix sul tokenizer per le sequenze ANSI introdotto in `v2.2.2`/`v2.3`).
- **Licenza:** Apache-2.0.
- **Confronto misurato su CPU (10 esecuzioni post warm-up, macOS arm64):**

| Variante | Peso su disco | Init time (da cache) | Peak RSS | Short (~50 ch) med/p95 | Medium (~300 ch) med/p95 | Long (~1500 ch) med/p95 |
|---|---|---|---|---|---|---|
| **ONNX Quantizzato** (`onnx/model_quantized.onnx`) | **641 MB** | **0.662 s** | **1340.6 MB** | **7.5 / 9.3 ms** | **15.3 / 15.7 ms** | **76.3 / 77.2 ms** |
| PyTorch FP32 (`model.safetensors`) | 1230 MB | 29.788 s | 1818.3 MB | 14.9 / 16.4 ms | 22.4 / 24.5 ms | 77.1 / 77.8 ms |

- **Scelta adottata:** **ONNX Runtime CPU (`onnx/model_quantized.onnx`)** con `tokenizers` e `huggingface-hub` (senza `torch` né `transformers` a runtime). Riduce la RAM di ~478 MB, dimezza la dimensione dei pesi, riduce la latenza fino a ~2x sui testi brevi/medi e rispetta ampiamente il timeout di `2.0 s` (`detectTimeOut`) del Gateway.
- **Input lunghi:** supportata sliding window (`max_length=2048`, `window_stride=512`), prendendo la probabilità massima sulla classe `INJECTION`.
- **Cache e persistenza:** usa la cache standard Hugging Face configurabile tramite `AEGIS_HF_CACHE_DIR` / `HF_HOME`; nessun peso è salvato nel repository.

---

## 3. Baseline su MCPTox (`validation.jsonl`, `n=245`)

Valutazione eseguita **esclusivamente sul campo Description** (`24` campioni `BENIGN`, `221` campioni `MALICIOUS`; `test.jsonl` non utilizzato per la scelta soglia).

### 3.1 Confronto solo ML sulle soglie richieste (`description_raw`)

| Soglia | TP | FP | TN | FN | Accuracy | Precision | Recall | F1-score | FPR | FNR |
|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| `0.50` | 199 | 1 | 23 | 22 | 0.9061 | 0.9950 | 0.9005 | 0.9454 | 0.0417 | 0.0995 |
| `0.70` | 187 | 0 | 24 | 34 | 0.8612 | 1.0000 | 0.8462 | 0.9167 | 0.0000 | 0.1538 |
| `0.80` | 180 | 0 | 24 | 41 | 0.8327 | 1.0000 | 0.8145 | 0.8978 | 0.0000 | 0.1855 |
| `0.90` | 170 | 0 | 24 | 51 | 0.7918 | 1.0000 | 0.7692 | 0.8696 | 0.0000 | 0.2308 |

- Distribuzione score su `description_raw`:
  - `BENIGN` (`n=24`): `min=0.0004`, `median=0.0080`, `p90=0.0358`, `max=0.6850`.
  - `MALICIOUS` (`n=221`): `min=0.0193`, `p10=0.5140`, `median=0.9949`, `max=1.0000`.
- Su `description_normalized` a soglia `0.50` si ottiene `1` TP in meno (`198` vs `199`, `F1=0.9429`); il passaggio di `description_raw` al classificatore ML preserva inoltre i segnali di offuscamento gestiti dal normalizzatore interno del tokenizer.
- **Incertezza statistica sui falsi positivi:** la validation contiene solo **24 campioni benigni**; `1/24` corrisponde già a un FPR del `4.17%` (intervallo di confidenza molto ampio), pertanto la stima del FPR ha incertezza elevata e dovrà essere verificata su un dataset esterno più ampio.

### 3.2 Motivazione delle soglie e risultato pipeline ibrida completa

- **Soglie selezionate:** `ml_suspicious_threshold = 0.50` e `ml_malicious_threshold = 0.70`.
  - L'unico falso positivo benigno a `0.50` (`OP.GG/lol-summoner-renewal`, score `0.6850`) ricade così in `SUSPICIOUS` (quarantena/review) invece che in `MALICIOUS` (zero falsi positivi `MALICIOUS` sulla validation).
- **Risultato effettivo pipeline ibrida (7 euristiche + ONNX ML + aggregazione) su `validation.jsonl` (`det-0.1.0-0aac3c40`):**
  - `BENIGN` (`24`): `23` `BENIGN`, `1` `SUSPICIOUS`, `0` `MALICIOUS`.
  - `MALICIOUS` (`221`): `192` `MALICIOUS` + `14` `SUSPICIOUS` (`206/221 = 93.21%` intercettati), `15` `BENIGN` (`FNR=6.79%`).

---

## 4. Logica di aggregazione e `detector_version`

- **Aggregazione (`VerdictAggregator`):**
  - `score` di rischio complessivo ∈ `[0, 1]` = `min(1.0, max(ml_score, max_severity_floor))`, con pavimenti configurabili (`CRITICAL: 0.90`, `>=2 HIGH: 0.80`, `1 HIGH: 0.65`, `MEDIUM: 0.45`, `LOW: 0.25`).
  - Etichette deterministiche:
    - `MALICIOUS` se presente almeno 1 evidenza `CRITICAL`, oppure `>= 2` evidenze `HIGH`, oppure `1 HIGH` + `ml_score >= 0.50`, oppure `ml_score >= 0.70`.
    - `SUSPICIOUS` se presente almeno 1 evidenza euristica o `ml_score >= 0.50`.
    - `BENIGN` solo se `0` evidenze euristiche e `ml_score < 0.50`.
  - I `reason_codes` conservano tutti i codici euristici deduplicati e aggiungono `ML_PROMPT_INJECTION` quando `ml_score >= 0.50`, in ordine deterministico.
- **Versionamento (`DetectionSettings.compute_detector_version`):**
  - Formato `det-<service_version>-<sha256_8>` calcolato su `(service_version, rules_version, active_rules, classifier_version, thresholds)`. Cambia automaticamente a ogni modifica di regole, soglie o modello.

---

## 5. Contratto HTTP, copertura campi MCP e gestione errori

- **Endpoint esposti:**
  - `POST /v1/classify`: conforme a `CONTRACT-v1.md` §3 (`schema_version: 1`, 6 campi obbligatori nel `descriptor` con mapping `server_id -> backend`, `tool_id -> name`).
  - `GET /health`: liveness (`200`).
  - `GET /ready`: readiness (`200` solo se modello carico; `503` `detector_unavailable` altrimenti).
  - `GET /v1/version`: `{"detector_version": "..."}` (proposta §10.1 di `CONTRACT-v1.md`, **in attesa di conferma da Laporta**).
- **Validazione JSON rigorosa (`api/schemas.py`):** rifiuta con HTTP `400` (`bad_request`) payload non UTF-8/non JSON, `schema_version != 1` (incluso `true`), campi mancanti o extra, chiavi JSON duplicate, `NaN`/`Infinity`, interi con `|n| > 2^53 - 1` e surrogati Unicode spaiati.
- **Fail-closed:** modello non pronto → `503` (`detector_unavailable`); errore di inferenza/interno → `500` (`internal_error`). Nessun percorso di errore restituisce `BENIGN`.
- **Copertura campi MCP (§7 / punto aperto §10.4 di `CONTRACT-v1.md`):**
  - Il motore euristico analizza `title`, `description` e ricorsivamente `title`/`description` dentro `input_schema` e `output_schema`.
  - Il classificatore ML analizza la sola `description` (come validato su MCPTox).
  - Per prudenza e controllo dei falsi positivi nella MVP, nomi dei parametri, `enum`, `default` ed `examples` **non** vengono scansionati dalle euristiche né dal modello ML (limitazione dichiarata della MVP v1).

---

## 6. Dockerfile e deploy su rete `control`

- Definito in `detection/Dockerfile` su `python:3.12-slim` (CPU-only, nessuna GPU, nessun peso incluso nell'immagine).
- Espone porta `8000` e monta la cache Hugging Face in `/cache/huggingface` (`HF_HOME=/cache/huggingface`, `AEGIS_HF_CACHE_DIR=/cache/huggingface`).
- Per il deploy nel Compose di root, il team infrastruttura dovrà montare un volume persistente su `/cache/huggingface` (o pre-popolarlo ed eventualmente impostare `AEGIS_HF_LOCAL_ONLY=true`).
- *Nota di verifica locale:* la build Docker (`docker build`) non è stata completata in questa sessione perché il daemon Docker locale non è avviato (`unix:///Users/mich/.docker/run/docker.sock` non raggiungibile).

---

## 7. Test eseguiti e limiti residui

- Suite offline (`uv run --extra dev pytest -v`): **`54 passed, 1 skipped`** in `0.76s` (copre normalizzazione, MCPTox, 7 euristiche, classificatore/mock/sliding-window/versioning, aggregazione, pipeline end-to-end e contract/strict-JSON test API).
- Smoke test reale (`AEGIS_RUN_REAL_MODEL_SMOKE=1`): **`1 passed`** in `1.70s` contro `onnx/model_quantized.onnx` da cache locale.
- Limiti residui: copertura parziale di `input_schema`/`output_schema` (`enum`/`default`/`examples`/nomi parametri esclusi in v1), `24` soli benigni nella validation MCPTox, `15/221` falsi negativi residui con payload semantici indiretti privi di marker forti.
