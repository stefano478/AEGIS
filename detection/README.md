# AEGIS Detection Service

Componente Python per l'analisi e il rilevamento di tool MCP potenzialmente malevoli (stato attuale: **Fase 1 — Preparazione del dataset MCPTox**).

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
