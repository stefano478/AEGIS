# AEGIS Detection Service — Implementation Progress

**Stato generale:** COMPLETATO (Fasi 0–6 completate nel perimetro `detection/` e `docs/detection_docs/`; build Docker non eseguita per daemon Docker spento)

---

## Fasi previste

| Fase | Descrizione | Stato |
|---|---|---|
| Fase 0 | Preparazione dataset MCPTox (`mcptox_v1`) e motore euristico (7 regole) | COMPLETATA |
| Fase 1 | Lettura `contracts/CONTRACT-v1.md`, verifica Gateway Go e creazione checkpoint | COMPLETATA |
| Fase 2 | Verifica revisione ML (`ada120c45cc8b32ef3e692b84f9cb3810bb3ed89`), benchmark CPU ONNX vs PyTorch e baseline MCPTox validation | COMPLETATA |
| Fase 3 | Implementazione `classifiers/` (`Protocol`, `OnnxPromptInjectionClassifier`, `MockToolClassifier`), `aggregation/`, `pipeline/` e `config.py` (`detector_version`) | COMPLETATA |
| Fase 4 | Implementazione API FastAPI (`/v1/classify`, `/health`, `/ready`, `/v1/version`) conforme a `CONTRACT-v1.md` con validazione JSON rigorosa | COMPLETATA |
| Fase 5 | Implementazione `detection/Dockerfile`, aggiornamento `pyproject.toml` e `detection/uv.lock` (Python 3.12) | COMPLETATA |
| Fase 6 | Suite completa di test (54 offline + 1 smoke test reale), valutazione ibrida su validation e documentazione in `docs/detection_docs/` e `detection/README.md` | COMPLETATA |

---

## Decisioni architetturali prese

1. **Runtime ML scelto:** `onnxruntime` CPU con `onnx/model_quantized.onnx` di `Horizon-Labs/prompt-injection-guard-base` @ `ada120c45cc8b32ef3e692b84f9cb3810bb3ed89` (`v2.3.1`, Apache-2.0), invece di PyTorch FP32, riducendo RSS di ~478 MB (1340.6 MB vs 1818.3 MB), dimezzando i pesi (641 MB vs 1230 MB) e migliorando la latenza breve/media (7.5 ms / 15.3 ms vs 14.9 ms / 22.4 ms).
2. **Input al classificatore ML vs Euristiche:** al modello ML viene passata `description_raw` (preservando il normalizzatore interno di `tokenizer.json` v2.3 per sequenze ANSI/tag Unicode, con F1=0.9454 vs 0.9429 a 0.50); alle euristiche viene passato `NormalizedTool` con `normalization_metadata`.
3. **Soglie validate su `mcptox_v1/validation.jsonl`:** `ml_suspicious_threshold=0.50` e `ml_malicious_threshold=0.70`, che isolano in `SUSPICIOUS` l'unico FP benigno (`0.6850`) mantenendo `0/24` FP su `MALICIOUS`.
4. **Versionamento (`detector_version`):** hash deterministico su `service_version`, `rules_version`, regole attive, versione modello/revisione e tutte le soglie (`det-0.1.0-0aac3c40`).
5. **Copertura schemi MCP (punto aperto §10.4):** mantenuta l'ispezione sui soli campi `title` e `description` (top-level e ricorsivi in `input_schema`/`output_schema`), escludendo nomi parametri/`enum`/`default`/`examples` per evitare falsi positivi nella MVP v1.

---

## File creati e modificati (in questa sessione)

- `detection/pyproject.toml` (modificato: `requires-python = ">=3.12,<3.15"`, dipendenze runtime/dev)
- `detection/uv.lock` (aggiornato via `uv lock --python 3.12`)
- `detection/Dockerfile` (creato)
- `detection/README.md` (aggiornato)
- `detection/src/detection/config.py` (creato)
- `detection/src/detection/domain/verdict.py` e `detection/src/detection/domain/__init__.py` (creati/aggiornati)
- `detection/src/detection/classifiers/{__init__.py,base.py,mock.py,onnx_guard.py}` (creati)
- `detection/src/detection/aggregation/{__init__.py,aggregator.py}` (creati)
- `detection/src/detection/pipeline/{__init__.py,service.py}` (creati)
- `detection/src/detection/api/{__init__.py,schemas.py,routes.py,app.py}` (creati)
- `detection/scripts/evaluate_mcptox_val.py` (creato)
- `detection/tests/unit/test_classifier.py` (creato)
- `detection/tests/unit/test_aggregation.py` (creato)
- `detection/tests/integration/test_pipeline.py` (creato)
- `detection/tests/integration/test_api.py` (creato)
- `detection/tests/smoke/test_real_model_smoke.py` (creato)
- `docs/detection_docs/detection-service-architecture.md` (creato)
- `docs/detection_docs/IMPLEMENTATION_PROGRESS.md` (creato e aggiornato)

---

## Test eseguiti e relativi risultati

- `uv run --extra dev pytest -v`: **54 passed, 1 skipped** (`0.76s`)
- `AEGIS_RUN_REAL_MODEL_SMOKE=1 uv run --extra dev pytest -v tests/smoke/test_real_model_smoke.py`: **1 passed** (`1.70s`)
- `uv run python scripts/evaluate_mcptox_val.py`: `BENIGN -> 23 BENIGN, 1 SUSPICIOUS, 0 MALICIOUS`; `MALICIOUS -> 192 MALICIOUS, 14 SUSPICIOUS, 15 BENIGN` (`206/221` intercettati)
- `docker build -t aegis-detection:dev .`: **FALLITO per ambiente locale** (`docker.sock` assente, daemon Docker non avviato).

---

## Problemi ancora aperti / da confermare con Laporta e Rinaldi

1. **Daemon Docker locale spento:** eseguire `docker build` su un ambiente con Docker attivo per verificare la build dell'immagine `detection/Dockerfile`.
2. **Conferma `GET /v1/version` (Laporta):** endpoint implementato come proposto in `CONTRACT-v1.md` §10.1 (`{"detector_version": "..."}`), in attesa di conferma formale.
3. **Allineamento `Fingerprint()` lato Gateway Go (Laporta):** `gateway/internal/domain/tool.go` usa ancora `json.Marshal` con `inputSchema`/`outputSchema` invece di JCS con `input_schema`/`output_schema` (§2.2 di `CONTRACT-v1.md`).
4. **Typo enum Go (Laporta):** `LabelSuspiscious`/`LabelMaliscious` in `gateway/internal/domain/decision.go` (non impatta il filo HTTP dove usiamo `"SUSPICIOUS"`/`"MALICIOUS"`).
5. **Conferma `Score` obbligatorio & `ReasonCode` (Rinaldi):** confermare che `score` numerico in `[0,1]` e i codici `HEUR_*` + `ML_PROMPT_INJECTION` siano allineati alle regole OPA/Evaluator, e decidere eventuali estensioni post-MVP ai campi `enum`/`default`/`examples`.
6. **Budget di memoria container:** il processo Python + ONNX Runtime raggiunge ~1.34 GB RSS di picco; prevedere almeno 1.5–2 GB di RAM per il container `detection` in Docker Compose.
