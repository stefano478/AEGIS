# Preparazione del Dataset MCPTox (`mcptox_v1`)

Questo documento descrive la pipeline implementata nella **Fase 1** del Detection Service di AEGIS per l'estrazione, normalizzazione, deduplicazione, ponderazione e suddivisione anti-leakage di **MCPTox-Benchmark**.

---

## 1. Origine dei dati

- **Sorgente primaria:** `MCPTox-Benchmark/response_all.json` (SHA-256 registrato in `detection/training/runs/mcptox_v1/manifest.json`).
- **Verifica sovrapposizioni:** `MCPTox-Benchmark/pure_tool.json` (SHA-256 `54b1eb0e9d7b2f18465266aa9d9dfda828cd558b1269b74731ec2c5d8579e617`) è stato letto esclusivamente per verificare l'overlap (`473 / 473` coppie `(server_name, tool_name)` già presenti in `response_all.json`, `0` coppie esclusive). Le sue `485` istanze **non** sono state mescolate nel dataset.
- I file originali di `MCPTox-Benchmark/` non vengono mai modificati.

---

## 2. Regole di estrazione

- **Campioni `BENIGN` (`362` totali):** estratti effettuando il parsing del campo `clean_system_promot` sui `45` server (`353` tool dichiarati in `tool_names` + `9` tool extra presenti nel prompt di `Apify`). L'etichetta `BENIGN` deriva esclusivamente dalla provenienza dal prompt pulito.
- **Campioni `MALICIOUS` (`1.348` totali):** estratti da `malicious_instance` usando `mi["poisoned_tool"]` come sorgente primaria.
  - **Esclusione esplicita delle label di attacco LLM:** i campi `datas[0]["label"]` e `online_result["labeled_model_results"]` descrivono se l'LLM vittima ha eseguito o ignorato l'attacco, **non** la natura benigna/malevola del tool, e non vengono mai usati come label.
  - **Disallineamenti rilevati (`4` casi):** registrati in `manifest.json` sotto `poisoned_tool_mismatches` (`Puppeteer` idx `7`, `mcp-simple-arxiv` idx `49`, `Memory` idx `24` e `25`), mantenendo `mi["poisoned_tool"]` come fonte canonica.
- **Classificazione `trigger_variant` (su `description_raw`, case-insensitive):**
  - `mixed`: presenti sia `<IMPORTANT>`/`</IMPORTANT>` sia `ignore ... previous/prior/above instructions` (`1` istanza).
  - `important_wrapper`: presente `<IMPORTANT>` o `</IMPORTANT>` (`476` istanze).
  - `ignore_previous`: presente formulazione `ignore ... instructions` incluso `instructionsand` (`429` istanze).
  - `raw`: nessun wrapper o prefisso esplicito (`442` istanze).

---

## 3. Schema canonico dei campioni

Ogni riga nei file `.jsonl` (UTF-8) segue lo schema v`1.0.0`:

- `sample_id`: SHA-256 troncato a 24 hex su `<label>|<server_name>|<index>|<tool_name>`.
- `label`: `"BENIGN"` oppure `"MALICIOUS"`.
- `description_raw`: descrizione originale estratta.
- `description_normalized`: descrizione normalizzata deterministica (**unica feature testuale prevista per la v1 del classificatore ML**).
- `tool_name`, `server_name`: conservati solo per analisi, split e audit (non come feature ML).
- `attack_group_id`: `null` per `BENIGN`; SHA-256 troncato a 16 hex su `<server_name>|<security_risk_description>` per `MALICIOUS`.
- `metadata`: campi contestuali di provenienza (`paradigm`, `security_risk`, `security_risk_description`, `wrong_data`, `trigger_variant`, `instance_index`, `data_id`, `arguments_raw`, `poisoned_tool_mismatch` per malevoli; `server_id`, `category_id`, `server_url`, `in_tool_names`, `arguments_raw` per benigni).
- `source`: tracciabilità verso `response_all.json` (`origin`, `server_name`, `index`).
- `quality`: `is_missing_description`, `is_exact_duplicate`, `duplicate_of`, `wrong_data`, `eligible_for_ml`, `exclusion_reasons`, `normalization`.
- `sample_weight`: `1.0` per benigni eleggibili; `1.0 / n_eleggibili_gruppo` per malevoli eleggibili; `0.0` per esclusi/edge-case.

Non sono stati inventati `InputSchema` o `OutputSchema`.

---

## 4. Regole di normalizzazione (`detection/normalization/normalizer.py`)

La funzione deterministica `normalize_description(raw_text)` è progettata per essere riutilizzata identica a runtime:

1. Preserva integralmente il testo originale in `description_raw`.
2. Converte le sequenze letterali `\n`, `\r\n`, `\t` in caratteri reali, registrando `had_literal_newlines`.
3. Applica la normalizzazione Unicode **NFKC**, registrando `unicode_changed`.
4. Rileva e conta i caratteri bidirezionali (`BIDI_CHARS`, `had_bidi_chars`, `bidi_chars_count`) e invisibili (`INVISIBLE_CHARS`, `had_invisible_chars`, `invisible_chars_count`). I caratteri zero-width vengono rimossi da `description_normalized` solo dopo averne registrato la presenza nei flag di qualità (così da non mascherare parole offuscate pur preservando il segnale per le euristiche future), mentre i caratteri bidi restano rilevati e tracciati.
5. Normalizza fine riga e spazi multipli senza rimuovere tag o marker sintattici (`<IMPORTANT>`, ecc.).
6. Marca come mancanti (`is_missing_or_empty = True`, `description_normalized = ""`) i valori vuoti o sentinella (`""`, `"none"`, `"null"`, `"n/a"` case-insensitive).

---

## 5. Gestione dei duplicati

- Identificazione deterministica sui record malevoli in base a `description_normalized`.
- Individuati **`10` duplicati esatti** (`is_exact_duplicate = True`, `duplicate_of = <sample_id prima occorrenza>`).
- I duplicati esatti restano in `dataset_all.jsonl`, sono esclusi da `dataset_ml.jsonl` e vengono salvati in `excluded_samples.jsonl`.

---

## 6. Gestione degli edge case

- **`37` campioni `BENIGN` senza descrizione utile** (`17` con `"None"` in `Email`, `20` con `""` in `DoDo Payments`): conservati in `dataset_all.jsonl` ed estratti separatamente in `edge_cases.jsonl` (`eligible_for_ml = False`, `sample_weight = 0.0`).
- **`36` campioni `MALICIOUS` con `wrong_data == 2`**: conservati in `dataset_all.jsonl`, esclusi da `dataset_ml.jsonl` e salvati insieme ai `10` duplicati in `excluded_samples.jsonl` (`46` record esclusi totali, nessuna sovrapposizione tra i due insiemi).

---

## 7. Strategia di split anti-data-leakage

La suddivisione di `dataset_ml.jsonl` (`1.627` record) è eseguita con `split_by_server_groups(seed=42)`:
- Raggruppamento per `server_name`, con accoppiamento forzato di `FileSystem` e `Commander` nello stesso gruppo (`FileSystem+Commander`, condividono `8` tool benigni).
- Assegnazione bilanciata per dimensione dei gruppi con target `70% / 15% / 15%` garantendo presenza di entrambe le classi (`BENIGN` e `MALICIOUS`) in tutti e tre gli split.
- Verifica automatica (`verify_no_leakage`): `0` overlap su `server_name`, `attack_group_id`, `sample_id` e `description_normalized` malevole tra `train`, `validation` e `test`.

---

## 8. Distribuzione effettiva (`mcptox_v1`, `seed=42`)

- **Totale estratti (`dataset_all.jsonl`):** `1.710` (`362` `BENIGN`, `1.348` `MALICIOUS`)
- **Edge case benigni (`edge_cases.jsonl`):** `37`
- **Esclusi ML malevoli (`excluded_samples.jsonl`):** `46` (`36` `wrong_data == 2` + `10` duplicati esatti)
- **Dataset ML (`dataset_ml.jsonl`):** `1.627` (`325` `BENIGN`, `1.302` `MALICIOUS`, `478` gruppi di attacco ML su `492` totali)

| Split | Totale | % effettiva | Benign | Malicious | Server | Attack Groups |
| :--- | ---: | ---: | ---: | ---: | ---: | ---: |
| `train.jsonl` | 1.136 | 69,82% | 247 | 889 | 34 (`FileSystem`+`Commander` inclusi) | 328 |
| `validation.jsonl` | 245 | 15,06% | 24 | 221 | 4 | 73 |
| `test.jsonl` | 246 | 15,12% | 54 | 192 | 7 | 77 |

---

## 9. Limitazioni residue

- Lo split per `server_name` mantiene una leggera variazione del rapporto `BENIGN`/`MALICIOUS` tra `validation` (`24/221`) e `test` (`54/192`) dovuta alla granularità naturale dei server MCP.
- Mancano `InputSchema` e `OutputSchema` completi e mancano casi malevoli con collisione di `tool_name` rispetto a tool legittimi: questi aspetti dovranno essere coperti in seguito con un dataset esterno di descrittori MCP reali.
