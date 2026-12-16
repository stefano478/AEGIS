# AEGIS Detection Service

Componente Python per l'analisi e il rilevamento di tool MCP potenzialmente malevoli (stato attuale: **Fase 2.2 — Motore euristico completo con tutte le 7 regole**).

## Struttura implementata finora

- `src/detection/normalization/normalizer.py`: normalizzazione deterministica (`normalize_description`).
- `src/detection/dataset/mcptox.py`: estrazione, deduplicazione, ponderazione e split anti-leakage di MCPTox.
- `src/detection/domain/`: `NormalizedTool`, `Severity`, `ReasonCode`, `HeuristicMatch`.
- `src/detection/heuristics/`: interfaccia `HeuristicRule`, `SemanticField` e attraversamento semantico degli schemi JSON, `HeuristicEngine` (`collect-all`, `create_default_engine()`) e tutte le `7` regole (`HEUR_INSTRUCTION_OVERRIDE`, `HEUR_IGNORE_PREVIOUS`, `HEUR_SENSITIVE_FILE_ACCESS`, `HEUR_CREDENTIAL_EXFILTRATION`, `HEUR_CROSS_TOOL_CHAINING`, `HEUR_ARGUMENT_TAMPERING`, `HEUR_SUSPICIOUS_WRAPPER`).

## Prerequisiti

- Python >= 3.11
- Repository `MCPTox-Benchmark/` presente nella directory padre di `AEGIS/` (sola lettura)

## Preparazione del dataset MCPTox (`mcptox_v1`)

Dalla directory `detection/`:

```bash
python3 scripts/prepare_mcptox.py
```

Opzioni disponibili:
- `--response-all`: percorso di `response_all.json` (default: `../../MCPTox-Benchmark/response_all.json`)
- `--pure-tool`: percorso opzionale di `pure_tool.json` per sola verifica di overlap
- `--output-dir`: directory di output (default: `training/runs/mcptox_v1`)
- `--seed`: seed per lo split per gruppi di server (default: `42`)

I file generati (`dataset_all.jsonl`, `dataset_ml.jsonl`, `edge_cases.jsonl`, `excluded_samples.jsonl`, `train.jsonl`, `validation.jsonl`, `test.jsonl`, `manifest.json`) vengono salvati in `training/runs/mcptox_v1/` (esclusi da Git tramite `.gitignore`).

## Esecuzione dei test unitari

Con `unittest` (stdlib):

```bash
PYTHONPATH=src python3 -m unittest discover -s tests/unit -v
```

Oppure con `pytest` (se installato):

```bash
pytest
```
