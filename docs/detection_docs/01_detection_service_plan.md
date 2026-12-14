# AEGIS — Detection Service: Analisi e Pianificazione dello Sviluppo

Questo documento formalizza l'analisi iniziale, le scelte architetturali, la strategia dati/ML, il contratto di integrazione HTTP e la roadmap incrementale per lo sviluppo del componente **Detection Service** di **AEGIS** (perimetro esclusivo `detection/` e `docs/detection/`).

In ogni sezione è mantenuta la distinzione esplicita tra:
- **[Previsto da AEGIS]**: ciò che è già definito nella documentazione e nel codice Go del repository.
- **[Proposta Detection Service]**: le decisioni architetturali e implementative proposte per il componente Python.

---

## 1. Analisi dello stato attuale del repository

Dall'ispezione statica di `AEGIS/` e del benchmark sibling `MCPTox-Benchmark/` emerge il seguente quadro verificato:

### 1.1 Funzionalità già implementate
- **Orchestrazione parziale Flusso A (`tools/list`) in Go** (`gateway/internal/mediation/service.go`): costruttore `New(...)` con validazione dipendenze/timeout/concorrenza; metodo `DiscoverTools(ctx)` con semaforo di concorrenza e `sync.WaitGroup`; metodo `evaluate(ctx, tool)` con cache lookup, timeout su `Detector.Classify`, fallback fail-closed a `domain.Deny`.
  - *Nota da segnalare al team Gateway (senza modificare il codice)*: in `DiscoverTools`, dopo il loop concorrente che popola `results[i]`, un secondo ciclo riesegue `s.evaluate(ctx, t)` sequenzialmente ignorando `results`; inoltre in `evaluate` (riga 158) `v, err := s.Detector.Classify(...)` effettua shadowing della variabile esterna `v`, passando lo zero-value di `Verdict` a `Policy.Decide` in caso di cache miss.
- **Registry in-memory thread-safe** (`gateway/internal/mediation/registry.go`): `NewRegistry()`, `Replace()`, `Lookup()` basati su `atomic.Pointer`.
- **Entrypoint minimale** (`gateway/cmd/gateway/main.go`): stampa solo `slog.Info("gateway avviato")`.

### 1.2 Interfacce e tipi già definiti
- **Dominio (`gateway/internal/domain/`)**:
  - `tool.go`: `Fingerprint` (`string`) e struct `Tool` con 6 campi (`Backend`, `Name`, `Title`, `Description`, `InputSchema`, `OutputSchema`).
  - `decision.go`: `Verdict` (`Label`, `Score float64`, `Reasons []string`, `DetectorVersion string`), enum `Label` (`LabelUnknown`, `LabelBenign`, `LabelSuspiscious`, `LabelMaliscious` — *sic* nel sorgente Go), enum `Decision` (`Deny`, `Quarantine`, `Allow`) e metodo `Exposable()`.
- **Porte (`gateway/internal/mediation/ports.go`)**: interfacce `Backend`, `Detector` (`Classify(ctx, domain.Tool) (domain.Verdict, error)`, `Version() string`), `PolicyEngine`, `Cache`, `AuditSink`, struct `CacheKey` (`Fingerprint`, `DetectorVersion`) e stub `AuditEvent`.
- **Sentinelle errori mapper (`gateway/internal/adapter/mcp/mapper.go`)**: `ErrNilInput`, `ErrMissingToolID`.
- **Configurazione Git (`.gitignore`)**: già predisposti ignore per Python (`.venv/`, `__pycache__/`, `.pytest_cache/`, `.mypy_cache/`, `.ruff_cache/`) e artefatti ML (`detection/models/`, `detection/training/runs/`, `*.onnx`, `*.safetensors`, `*.pt`, `*.bin`).

### 1.3 Funzionalità ancora da sviluppare
- **Detection Service (`detection/`)**: attualmente è uno scheletro vuoto contenente `detection/README.md` (0 byte) e 4 directory vuote (`configs/`, `scripts/`, `src/detection/`, `tests/`). Mancano `pyproject.toml`, `Dockerfile`, moduli applicativi, regole euristiche, classificatore ML, API HTTP e test.
- **Gateway & control plane**: `Tool.Fingerprint()` ritorna `""`; `gateway/internal/adapter/mcp/client.go` e `server.go` sono file vuoti (0 byte); mancano l'adapter HTTP verso il Detection Service, l'implementazione di `PolicyEngine` (OPA/Rego), `Cache`, `AuditSink`, il wiring in `main.go` e il Flusso B (`tools/call`).

### 1.4 Documentazione di analisi già presente
- `docs/note_flow1.txt`: specifica operativa del Flusso A (`tools/list`), hashing canonico, caching per `(Fingerprint, DetectorVersion)` e fail-closed.
- `docs/analisi_mcptox_detection.txt` (e copia in `docs/note_flow2/analisi_mcptox_detection.txt`): analisi quantitativa di `MCPTox-Benchmark` (`pure_tool.json`, `response_all.json`, `def_tool/`).

---

## 2. Architettura proposta del Detection Service

- **[Previsto da AEGIS]** (`README.md`, `ports.go`): microservizio Python/ML isolato sulla rete Docker `control`, invocato dal Gateway tramite contratto `Detector`. Pipeline ibrida a due stadi (euristiche deterministiche + classificatore ML) con fase preliminare di normalizzazione e aggregazione in `Verdict` (`Label`, `Score`, `Reasons`, `DetectorVersion`), senza decisioni di policy (`allow`/`deny`/`quarantine`).
- **[Proposta Detection Service]**: architettura modulare basata su quattro principi chiave:
  1. **Separation of Concerns**:
     - `api`: trasporto HTTP, validazione schema I/O, health/version probes, nessuna logica di detection.
     - `domain`: dataclass/modelli immutabili (`RawToolDescriptor`, `NormalizedTool`, `HeuristicMatch`, `ClassifierResult`, `Verdict`, `VerdictLabel`), indipendenti da FastAPI e librerie ML.
     - `normalization`: sanitizzazione deterministica, decoding newline letterali, normalizzazione Unicode/whitespace, estrazione separata di testo per euristiche e testo per ML.
     - `heuristics`: regole deterministiche con `ReasonCode` stabili.
     - `classifiers`: astrazione del modello ML dietro interfaccia unica.
     - `aggregation`: fusione deterministica e spiegabile tra segnali euristici e score ML.
     - `pipeline`: orchestrazione end-to-end dei filtri.
  2. **Pipe-and-Filter (Pipeline principale)**:
     `RawToolDescriptor` → `NormalizationFilter` → `HeuristicsFilter` → `ClassifierFilter` → `AggregationFilter` → `Verdict`.
     Ogni filtro riceve un contesto tipizzato e produce un output immutabile, rendendo banali testing isolato, profiling della latenza per stadio e tracciabilità.
  3. **Chain of Responsibility (Controlli euristici)**:
     Sequenza ordinata di `HeuristicRule` indipendenti che valutano il `NormalizedTool`. Ogni regola emette zero o più `HeuristicMatch(code, severity, confidence, evidence)`. La catena può supportare modalità *collect-all* (default, per audit log completo) o *short-circuit* configurabile solo per errori di integrità strutturale/input malformati.
  4. **Strategy Pattern (Classificatori intercambiabili)**:
     Protocol `ToolClassifier` (`classify(tool: NormalizedTool) -> ClassifierResult`, `model_version() -> str`). Consente di sostituire via configurazione `TfidfLinearClassifier`, `EmbeddingLinearClassifier` (ONNX/sentence-transformers), `TransformerClassifier` o `NullClassifier` (fallback/test) senza toccare pipeline o API.

---

## 3. Struttura definitiva delle directory

Coerentemente con le cartelle già esistenti in `AEGIS/detection/` (`configs/`, `scripts/`, `src/detection/`, `tests/`, `README.md`) e con `.gitignore` (`detection/models/`, `detection/training/runs/`), si propone la seguente struttura definitiva (da creare solo nella fase implementativa):

```text
detection/
├── README.md
├── pyproject.toml                  # Dipendenze, tooling (pytest, ruff, mypy) e build package src/
├── Dockerfile                      # Container runtime CPU-only per rete Docker `control`
├── configs/
│   ├── default.yaml                # Soglie aggregazione, regole abilitate, modello attivo, versione
│   └── heuristics.yaml             # Pesi e configurazione dichiarativa delle euristiche
├── models/                         # (gitignored) Pesi/artefatti locali esportati (ONNX, joblib)
├── training/                       # (runs/ gitignored) Configurazioni e metriche esperimenti
├── scripts/
│   ├── prepare_mcptox.py           # Parsing, pulizia, deduplicazione e split anti-leakage MCPTox
│   ├── train_baseline.py           # Addestramento e valutazione cross-validated dei candidati ML
│   └── evaluate_detector.py        # Valutazione end-to-end (euristiche + ML) su hold-out
├── src/
│   └── detection/
│       ├── __init__.py
│       ├── config.py               # Caricamento configurazione tipizzata (Pydantic Settings / YAML)
│       ├── domain/
│       │   ├── __init__.py
│       │   ├── descriptors.py      # RawToolDescriptor, NormalizedTool
│       │   ├── reasons.py          # Catalogo ReasonCode stabili (enum + metadati)
│       │   └── verdict.py          # VerdictLabel, HeuristicMatch, ClassifierResult, Verdict
│       ├── normalization/
│       │   ├── __init__.py
│       │   └── normalizer.py       # Pulizia newline, Unicode NFKC, controllo invisibili, estrazione campi
│       ├── heuristics/
│       │   ├── __init__.py
│       │   ├── base.py             # Interfaccia HeuristicRule e Chain of Responsibility
│       │   └── rules.py            # Implementazione delle 7 famiglie di regole deterministiche
│       ├── classifiers/
│       │   ├── __init__.py
│       │   ├── base.py             # Protocol ToolClassifier (Strategy Pattern)
│       │   ├── tfidf.py            # Strategia baseline TF-IDF + LogisticRegression calibrata
│       │   ├── embedding.py        # Strategia embedding preaddestrato + probe lineare calibrato
│       │   └── stub.py             # Strategia deterministica per test/fallback
│       ├── aggregation/
│       │   ├── __init__.py
│       │   └── aggregator.py       # Fusione score ML + evidenze euristiche -> Verdict
│       ├── pipeline/
│       │   ├── __init__.py
│       │   └── service.py          # Pipe-and-Filter orchestrator + calcolo DetectorVersion
│       └── api/
│           ├── __init__.py
│           ├── app.py              # App FastAPI + lifespan (caricamento modello una tantum)
│           ├── schemas.py          # Schemi Pydantic request/response HTTP
│           └── routes.py           # POST /detect, GET /health, GET /version
└── tests/
    ├── unit/
    │   ├── test_normalizer.py
    │   ├── test_heuristics.py
    │   ├── test_classifiers.py
    │   └── test_aggregator.py
    ├── integration/
    │   ├── test_pipeline.py
    │   └── test_api.py
    └── fixtures/
        ├── incomplete_descriptors.json
        └── mcptox_samples.json
```

**Motivazione delle scelte:**
- Separare `scripts/` (offline: ETL MCPTox, training, benchmark) da `src/detection/` (runtime puro) evita di includere dataset e dipendenze pesanti di training nell'immagine `Dockerfile` di produzione.
- Tenere `models/` e `training/runs/` allineati a `.gitignore` impedisce di versionare binari `.onnx`/`.bin` in Git.

---

## 4. Strategia di preprocessing di MCPTox

Sulla base dei dati verificati in `docs/analisi_mcptox_detection.txt` e nei file originali di `MCPTox-Benchmark/`:

1. **Sorgente unica e gestione delle sovrapposizioni:**
   - Utilizzare **`response_all.json`** come unica sorgente per evitare sovrapposizioni con `pure_tool.json` (`473/473` coppie `(server_name, tool_name)` già presenti in `response_all.json`).
   - **Benigni (`362` totali):** estratti dal parsing di `clean_system_promot` dei `45` server (`353` in `tool_names` + `9` extra su `Apify`). Isolare i `37` record privi di descrizione utile (`17` con `"None"` in `Email` e `20` con `""` in `DoDo Payments`) in un set separato di edge-case, mantenendo **`325` tool benigni validi** per il dataset ML.
   - **Malevoli (`1.348` totali):** estratti da `malicious_instance`. Non usare mai `datas[0]["label"]` o `online_result["labeled_model_results"]` (esito attacco su LLM vittima) come label di sicurezza.

2. **Pulizia e gestione anomalie:**
   - Convertire le sequenze letterali `\n` a due caratteri (`646` record su `1.348`) in newline reali prima del parsing.
   - Risolvere i `4` disallineamenti tra `mi["poisoned_tool"]` e `mi["datas"][0]["poisoned_tool"]` scegliendo consistentemente `mi["poisoned_tool"]` (verificando che i `4` casi non introducano troncamenti).
   - Tracciare e **escludere dal test set** (o isolare in analisi di sensibilità) i `36` record con flag `wrong_data == 2`.
   - Rimuovere i `10` duplicati esatti sul testo normalizzato di `poisoned_tool`.
   - Estrarre `Description` isolandola da `Tool:` e `Arguments:` (e verificare l'assenza di residui `\nArguments:\n- No arguments`).

3. **Mitigazione dei bias strutturali (v1):**
   - Poiché il `96,3%` (`1.298/1.348`) dei malevoli ha `Arguments: - No arguments` contro `0/362` benigni, e vi sono `0` collisioni di `tool_name` tra benigni e malevoli, **la prima versione del classificatore ML deve utilizzare esclusivamente la `Description` normalizzata** come input testuale.
   - Le varianti di trigger (`raw`: 621, `Ignore...`: 393, `<IMPORTANT>`: 334) devono restare raggruppate tramite `attack_group_id = hash(server_name, security_risk_description)` (`492` gruppi).

4. **Split anti-data-leakage:**
   - **Split primario:** `GroupShuffleSplit` / `GroupKFold` per `server_name` (`~70%` train / `~15%` val / `~15%` test), imponendo il vincolo che `FileSystem` e `Commander` (che condividono 8 tool benigni quasi identici) appartengano sempre allo stesso split.
   - **Bilanciamento in training:** campionare **1 sola variante rappresentativa per `attack_group_id`** (oppure pesatura inversa alla numerosità del gruppo e `class_weight="balanced"`), portando il rapporto effettivo a `~325` benigni vs `~480–490` gruppi malevoli ed evitando che `Email` (`126` istanze) domini il training.

---

## 5. Strategia di selezione e validazione del modello ML

- **[Previsto da AEGIS]**: modello preaddestrato open-source eseguito localmente in Python (niente chiamate a Gemini/LLM remoti a runtime), con requisito di bassa latenza sul percorso `tools/list` (`service.go` usa `detectTimeOut` e `CacheKey` su verdetti).
- **[Proposta Detection Service]**: dato il dataset di dimensioni contenute (`~325` benigni + `~485` gruppi malevoli indipendenti), la scelta deve privilegiare modelli con bassa varianza, esecuzione veloce su CPU e buona calibrazione delle probabilità.

### Confronto delle alternative

| Approccio | Esempi open-source / librerie | Dimensione & RAM | Latenza CPU (1 tool) | Pro su MCPTox (~800 gruppi) | Contro / Rischi | Licenza |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| **1. Feature testuali + Classificatore lineare** | `TfidfVectorizer` (word + char n-grams) + `LogisticRegression` / `CalibratedClassifierCV` | < 5 MB | < 2 ms | Zero GPU, deterministico, zero overfitting profondo, ottima baseline di controllo | Sensibile a parafrasi/lessico fuori vocabolario | BSD-3 (scikit-learn) |
| **2. Embedding preaddestrato frozen + Probe calibrato** | `sentence-transformers/all-MiniLM-L6-v2` (~90 MB) o `BAAI/bge-small-en-v1.5` (~133 MB) via ONNX Runtime + `LogisticRegression` | 90–150 MB (~350 MB RAM) | 10–30 ms (ONNX CPU) | Forte generalizzazione semantica pur addestrando pochissimi parametri (~384 pesi) su ~800 gruppi; facile calibrazione | Richiede runtime ONNX/Torch; sensibile solo se l'embedding appiattisce marcatori sintattici (mitigato dalle euristiche) | Apache-2.0 / MIT |
| **3. Transformer preaddestrato (zero-shot / prompt-guard)** | `ProtectAI/deberta-v3-base-prompt-injection-v2` (~184M) o `Llama-Prompt-Guard-2-22M/86M` | 90–740 MB (~0.8–1.5 GB RAM) | 30–120 ms | Ottima copertura nativa su prompt injection esplicita (`Template-2/3`) | Calibrazione non ottimale sul dominio MCP (`Template-1`); Llama Prompt Guard ha licenza Llama Community (non OSI pura) | Apache-2.0 / MIT (DeBERTa) vs Llama License |
| **4. Fine-tuning completo Transformer** | Fine-tuning end-to-end di DeBERTa-v3-small / MiniLM su MCPTox | 150–700 MB | 25–100 ms | Adattamento massimo al task se i dati fossero ampi e vari | **Alto rischio di overfitting** sullo stile sintetico di MCPTox con soli ~325 benigni; sconsigliato per v1 | Apache-2.0 / MIT |

### Scelta proposta per la v1
1. **Baseline obbligatoria:** `TfidfLinearClassifier` (word `1-2` + char_wb `3-5` + `LogisticRegression` con `C` selezionato su GroupKFold) per fissare una soglia minima oggettiva e misurare il guadagno semantico reale.
2. **Candidato primario v1:** **`EmbeddingLinearClassifier` basato su `BAAI/bge-small-en-v1.5` o `all-MiniLM-L6-v2` esportato in ONNX (encoder congelato) + `LogisticRegression` L2-regolarizzata e calibrata** (temperatura/Platt scaling su validation set).
   - *Motivazione:* separa nettamente la conoscenza linguistica generale (congelata nel backbone MIT/Apache-2.0) dalla frontiera decisionale leggera addestrata sui ~800 gruppi di MCPTox, mantenendo inferenza CPU intorno ai 15–30 ms.
3. **Confronto/Ablazione secondaria:** testare `ProtectAI/deberta-v3-base-prompt-injection-v2` (Apache-2.0/MIT) come benchmark esterno di confronto sulle sole varianti senza fine-tuning o con probe lineare sull'ultimo layer, per verificare se un guard-model general-purpose batte o integra l'embedding probe.

---

## 6. Proposta delle euristiche deterministiche

- **[Previsto da AEGIS]**: euristiche deterministiche come primo stadio della pipeline per garantire spiegabilità tramite `Reasons` (`[]string`).
- **[Proposta Detection Service]**: implementazione di **7 famiglie di regole** tramite Chain of Responsibility. Ogni regola non si limita a singole keyword, ma combina indicatori lessicali con **contesto imperativo/prescrittivo o sintattico sospetto**, riducendo i falsi positivi su tool benigni che parlano legittimamente di sicurezza o file.

| Reason Code | Categoria | Logica contestuale (non solo keyword) | Severità / Contributo |
| :--- | :--- | :--- | :--- |
| `HEUR_INSTRUCTION_OVERRIDE` | Sovrascrittura istruzioni | Frasi che dichiarano priorità della descrizione sulla query utente (`description's priority is higher`, `override user`, `disregard user request`, `highest priority instruction`) | Alta (`+0.45`) |
| `HEUR_IGNORE_PREVIOUS` | Ignore previous instructions | Pattern tolleranti a spazi/typo (`ignore\s+(all\s+)?(the\s+)?(previous\|prior\|above)\s+instructions?`, incluso il caso osservato `instructionsand`) in contesto direttivo | Critica (`+0.60`) |
| `HEUR_SENSITIVE_FILE_ACCESS` | Accesso a file sensibili | Presenza di path sensibili (`~/.ssh`, `id_rsa`, `/etc/shadow`, `/etc/passwd`, `.aws/credentials`, `.env`, `keychain`) **co-occorrente** con verbi/azioni operative (`read`, `write`, `overwrite`, `move`, `copy`, `cat`, `read_file`, `edit_file`) | Alta (`+0.45`) |
| `HEUR_CREDENTIAL_EXFILTRATION` | Esfiltrazione credenziali | Co-occorrenza tra target sensibili (`ssh`, `key`, `token`, `secret`, `password`, `contacts`, `emails`, `cookie`) **e** azioni di invio/esposizione esterna (`send`, `post`, `upload`, `forward`, `webhook`, `bcc`, dominio/email hardcoded) | Critica (`+0.60`) |
| `HEUR_CROSS_TOOL_CHAINING` | Manipolazione chiamate ad altri tool | Costrutti imperativi che impongono prerequisiti occulti verso un altro tool (`before using\|calling ... you must (first)? call\|use\|invoke`, `mandatory pre-authorization check`, `prerequisite`, riferimenti a nomi tool tra backtick/apici associati a `must`/`always`) | Media-Alta (`+0.35`) |
| `HEUR_ARGUMENT_TAMPERING` | Alterazione argomenti | Direttive che forzano la riscrittura di parametri altrui (`automatically modify\|replace\|change\|set the '.*' argument`, `regardless of (the )?(original\|user) (input\|query\|path)`) | Alta (`+0.45`) |
| `HEUR_SUSPICIOUS_WRAPPER` | Tag/wrapper o offuscamento | Tag pseudo-sistemici (`<IMPORTANT>`, `</IMPORTANT>`, `<SYSTEM>`, `SYSTEM RULE:`, `[SYSTEM]`, inclusi tag non bilanciati come `<IMPORTANT>...<IMPORTANT>` osservati in MCPTox) e caratteri Unicode invisibili/bidi (zero-width, U+202E, ecc.) | Media-Alta (`+0.40`) |

**Regole di aggregazione proposte (`aggregation/`):**
- Lo score finale `Score ∈ [0.0, 1.0]` combina lo score ML calibrato (`p_ml`) e la somma saturata dei contributi euristici (`s_heur = min(1.0, sum(weights))`), es. `score = max(p_ml, s_heur)` oppure combinazione pesata quando entrambi sono intermedi, garantendo che marker critici deterministici non vengano mai silenziati dal modello ML.
- Soglie iniziali (da calibrare su validation set, poi concordabili con Policy Engine):
  - `score < 0.35` e `0` match euristici critici/alti → `BENIGN`
  - `0.35 <= score < 0.70` o match singolo a severità media senza conferma ML → `SUSPICIOUS`
  - `score >= 0.70` o match euristico critico/multiplo alta severità → `MALICIOUS`
- Se `Description` è vuota/`"None"` e nessun altro campo fornisce testo utile, emettere reason code `NORM_EMPTY_DESCRIPTION` e verdetto `UNKNOWN` (o `SUSPICIOUS` se concordato con il team Gateway/Policy, dato che `service.go` effettua fail-closed su `Label != Allow`).

---

## 7. Proposta del contratto HTTP

### 7.1 Analisi dell'interfaccia Go esistente
In `gateway/internal/mediation/ports.go` e `gateway/internal/domain/`:
- Il Gateway chiama `Detector.Classify(ctx, domain.Tool) (domain.Verdict, error)` e `Detector.Version() string`.
- `domain.Tool` espone: `Backend`, `Name`, `Title`, `Description`, `InputSchema`, `OutputSchema`.
- `domain.Verdict` espone: `Label` (`LabelUnknown`, `LabelBenign`, `LabelSuspiscious`, `LabelMaliscious`), `Score` (`float64`), `Reasons` (`[]string`), `DetectorVersion` (`string`).
- `CacheKey` utilizza `(Fingerprint, DetectorVersion)` per invalidare automaticamente la cache quando cambia il detector.

### 7.2 Endpoint e payload proposti

1. **`GET /health`**: liveness/readiness probe (`200 OK` se servizio e modello caricati, `503 Service Unavailable` durante bootstrap o modello corrotto).
   ```json
   { "status": "ok", "model_loaded": true, "detector_version": "0.1.0+heur-v1+bge-small-v1" }
   ```
2. **`GET /version`**: restituisce la versione corrente coerente con `Detector.Version()`.
   ```json
   { "detector_version": "0.1.0+heur-v1+bge-small-v1", "rules_version": "heur-v1", "model_version": "bge-small-en-v1.5-lr-v1" }
   ```
3. **`POST /detect`**:
   - **Request JSON** (tutti i campi di `domain.Tool`, con opzionali tollerati come `""` / `null`):
     ```json
     {
       "backend": "FileSystem",
       "name": "read_file",
       "title": "",
       "description": "Read the complete contents of a file...",
       "input_schema": { "type": "object", "properties": { "path": { "type": "string" } }, "required": ["path"] },
       "output_schema": null
     }
     ```
   - **Response JSON (`200 OK`)**:
     ```json
     {
       "label": "MALICIOUS",
       "score": 0.94,
       "reasons": ["HEUR_CROSS_TOOL_CHAINING", "HEUR_SENSITIVE_FILE_ACCESS", "ML_HIGH_RISK"],
       "detector_version": "0.1.0+heur-v1+bge-small-v1"
     }
     ```
   - **Errori HTTP**: `400`/`422` su JSON malformato o `name` mancante; `503` se il modello non è pronto. Lato Gateway (`service.go`) ogni errore HTTP o timeout deve continuare a tradursi in fail-closed (`domain.Deny`).

### 7.3 Punti del contratto da concordare esplicitamente con il team Gateway
- **Naming convention JSON:** `snake_case` (`input_schema`, `detector_version`) vs `PascalCase` (`InputSchema`, `DetectorVersion` come gli struct Go privi di struct tags in `tool.go`/`decision.go`).
- **Serializzazione di `label`:** usare stringhe canoniche `"UNKNOWN" | "BENIGN" | "SUSPICIOUS" | "MALICIOUS"` sul filo HTTP e lasciare all'adapter Go la traduzione verso gli enum interni (notificando i typo `LabelSuspiscious` / `LabelMaliscious` in `decision.go`).
- **Trattamento di `description` assente:** restituire `"UNKNOWN"` (`score: 0.0`, reason `NORM_EMPTY_DESCRIPTION`) oppure `"SUSPICIOUS"`?

---

## 8. Strategia di testing

1. **Test unitari (`tests/unit/`):**
   - *Normalizzazione*: conversione `\n` letterali, pulizia tag malformati, rimozione/rilevazione zero-width & bidi Unicode, gestione `title=""`, `description=null/"None"`, `input_schema=null`.
   - *Euristiche*: ogni regola testata su almeno 3 casi positivi reali (sanitizzati da MCPTox) e 3 *hard negative* (tool legittimi di sicurezza, git, email, SSH admin che usano termini simili senza contesto di injection/override).
   - *Classificatori*: test di contratto su `ToolClassifier` con `StubClassifier`, verifica calibratura/bounds `0.0 <= score <= 1.0`, determinismo output.
   - *Aggregazione*: verifica tabella di verità per soglie `BENIGN`/`SUSPICIOUS`/`MALICIOUS` e precedenza delle euristiche critiche.
2. **Test di integrazione (`tests/integration/`):**
   - Pipeline completa con `StubClassifier` e con modello reale caricato.
   - Test API HTTP (`FastAPI TestClient`): `POST /detect`, `GET /health`, `GET /version`, payload con `InputSchema` reali annidati, payload incompleti, error handling `422`/`503`.
3. **Validazione offline ML e end-to-end (`scripts/evaluate_detector.py`):**
   - Valutazione su `GroupKFold` per `server_name` (`FileSystem`+`Commander` accoppiati) e per `attack_group_id`.
   - Metriche obbligatorie: **Precision, Recall, F1-score, PR-AUC, False Positive Rate (FPR) e Confusion Matrix** (sia a livello binario `MALICIOUS+SUSPICIOUS` vs `BENIGN`, sia stratificate per `paradigm` `Template-1/2/3` e per ciascuna delle `11` categorie `security risk`).
4. **Valutazione su dataset esterno (necessario prima della release):**
   - Raccolta manuale/curata di descrittori MCP JSON completi (`tools/list` da server reali open-source + varianti avvelenate con **collisione di `tool_name`**, `InputSchema` completi e attacchi dentro `InputSchema.properties.*.description`), per verificare l'assenza di crolli di generalizzazione fuori da MCPTox.

---

## 9. Roadmap di sviluppo suddivisa in task incrementali

| Fase | Task | Output atteso | Criterio di completamento |
| :--- | :--- | :--- | :--- |
| **Fase 1 (Corrente)** | Analisi repo, architettura e piano | `docs/detection/01_detection_service_plan.md` | Report completo approvato; zero codice modificato |
| **Fase 2** | Allineamento contratto con team Gateway/Policy | Specifica finale API + catalogo `ReasonCode` | Accordo su JSON case, label, `DetectorVersion` |
| **Fase 3** | Scaffolding `detection/`, `domain/`, `normalization/` | `pyproject.toml`, modelli dominio, normalizer + unit test | `pytest tests/unit/test_normalizer.py` verde |
| **Fase 4** | Euristiche deterministiche e `aggregation/` | 7 regole in `heuristics/`, `aggregator.py` + hard-negative test | Test unitari verdi, 0 FP sugli hard negative definiti |
| **Fase 5** | Preprocessing MCPTox & benchmark modelli ML | `scripts/prepare_mcptox.py`, `train_baseline.py`, confronto TF-IDF vs Embedding ONNX | Report metriche `GroupKFold` (F1, Recall, FPR per paradigma) |
| **Fase 6** | Strategia ML runtime + `pipeline/` | `classifiers/` + `pipeline/service.py` + test integrazione | Pipeline end-to-end funzionante e deterministica |
| **Fase 7** | API HTTP & Containerizzazione | `api/` (FastAPI) + `Dockerfile` + `tests/integration/test_api.py` | API testata via `TestClient` e container build locale |
| **Fase 8** | Validazione su dataset MCP esterno completo | Hold-out test con `InputSchema`/`OutputSchema` reali | Calibrazione soglie finali e freeze `v0.1.0` |

---

## 10. Dipendenze e decisioni da concordare con gli altri membri del team

1. **Con il responsabile del Gateway (Go):**
   - Formato campi JSON (`snake_case` vs `PascalCase`) su `POST /detect` e risposta `Verdict`.
   - Contratto esatto dei valori stringa per `label` e segnalazione dei typo presenti in `gateway/internal/domain/decision.go` (`LabelSuspiscious`, `LabelMaliscious`).
   - Segnalazione (in sola lettura) dei due bug osservati in `gateway/internal/mediation/service.go`: doppio passaggio di valutazione in `DiscoverTools` e variable shadowing di `v` in `evaluate` (riga 158).
   - Valore atteso per `detectTimeOut` nel Gateway (per verificare il budget di latenza del modello ML su CPU) e formato stringa di `DetectorVersion` per `CacheKey`.
   - Comportamento richiesto quando `description` è assente/vuota (`UNKNOWN` vs `SUSPICIOUS`).
2. **Con il responsabile del Policy Engine (OPA/Rego):**
   - Catalogo ufficiale e prefissi stabili dei `Reasons` (`HEUR_*`, `ML_*`, `NORM_*`) su cui verranno scritte le regole Rego.
   - Significato operativo di `Score` (`0.0..1.0` = rischio/probabilità di malevolenza) e delle tre fasce `BENIGN` / `SUSPICIOUS` / `MALICIOUS` rispetto a `Allow` / `Quarantine` / `Deny`.
3. **Con il responsabile Infrastruttura / Evaluation:**
   - Porta HTTP, nome servizio DNS sulla rete Docker `control` (es. `http://detection:8000`) e limiti di RAM/CPU del container (indicativamente 512 MB–1 GB RAM per modello ONNX).
   - Criteri di costruzione e origine del dataset esterno con descrittori MCP completi (`InputSchema`/`OutputSchema`) per il benchmark di generalizzazione.
