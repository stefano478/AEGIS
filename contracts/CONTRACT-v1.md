# AEGIS — Contratto di integrazione v1

Stato: **bozza per congelamento** (proposto 17/12/2026, da confermare con Rinaldi e Fidanza)
Ambito: confine tra **Gateway (Go)** e i servizi del piano di controllo (**Detection**, **Evaluator**) sulla rete Docker `control`.
Regola d'oro: **ogni anomalia significa DENY**. Il gateway non ha mai un percorso che porti ad ALLOW senza una risposta valida e completa.

File collegati: `fingerprint-vectors.json` (vettori di conformità, generati con l'implementazione Python di riferimento).

---

## 1. Panoramica

```text
Gateway ──POST /v1/classify──▶ Detection   (descrittore → verdetto)
Gateway ──POST /v1/evaluate──▶ Evaluator   (descrittore + verdetto → decisione)
                               └─ fingerprint → quarantena SQLite → OPA → audit JSONL (sincrono)
```

| Servizio | Responsabile | Wrappa |
|---|---|---|
| Detection | Fidanza | motore euristico (+ ML) → `Verdict` |
| Evaluator | Rinaldi | `EvaluatorService` (policy OPA, quarantena, audit) |
| Gateway | Laporta | chiama i due servizi, filtra la lista, tiene il registro |

Trasporto: HTTP/1.1, corpo e risposte `application/json; charset=utf-8`, nessuna autenticazione in v1 (reti Docker interne).

---

## 2. Tipi condivisi

### 2.1 Descrittore (`descriptor`)

Sei campi, **tutti sempre presenti** (le chiavi non possono mancare, neanche per gli schemi).

| Campo | Tipo | Note |
|---|---|---|
| `server_id` | string non vuota | identità del backend MCP (lato Go: `Tool.Backend`) |
| `tool_id` | string non vuota | nome del tool nel backend (lato Go: `Tool.Name`) |
| `title` | string | `""` se assente |
| `description` | string | `""` se assente |
| `input_schema` | JSON qualsiasi | `null` se assente |
| `output_schema` | JSON qualsiasi | `null` se assente |

Vincoli sui valori JSON (derivati dal fingerprinter Python e dal Rego):

- niente `NaN` / `Infinity`;
- interi nell'intervallo sicuro JCS (|n| ≤ 2^53 − 1); un intero più grande è un errore (`fingerprint_error`), non va arrotondato;
- chiavi degli oggetti solo stringhe, nessuna chiave duplicata nello stesso oggetto (il gateway rifiuta il tool prima dell'invio);
- stringhe senza surrogati Unicode spaiati;
- il testo **non viene normalizzato** dal gateway: NFD resta NFD, i tag `<IMPORTANT>` restano intatti. Eventuali normalizzazioni per il rilevamento sono interne al Detection.

Nota di naming: il modulo `detection` usa internamente `backend`/`name`. Sul filo valgono **solo** `server_id`/`tool_id`; Fidanza mappa nel suo adapter HTTP.

### 2.2 Fingerprint

Formato: `sha256:<64 caratteri esadecimali minuscoli>`.

Algoritmo (riferimento: `aegis_security.fingerprint.compute_fingerprint`):

1. costruire l'oggetto `{server_id, tool_id, title, description, input_schema, output_schema}`;
2. serializzarlo in **JSON canonico RFC 8785 (JCS)**, UTF-8;
3. SHA-256, esadecimale minuscolo, prefisso `sha256:`.

Insidie lato Go (il Python è la specifica, il Go si adegua):

- `json.Marshal` **non** è JCS: escapa `<`, `>`, `&` come `\u003c…` (e `<IMPORTANT>` è il payload tipico). Usare una libreria JCS, non `Marshal`.
- Nessun fallback in caso di errore: se non si riesce a canonicalizzare, il tool è negato.
- La libreria scelta deve passare **tutti** i vettori di `fingerprint-vectors.json` byte per byte.

Il gateway calcola il fingerprint per la chiave di cache e per il registro; l'Evaluator ricalcola il proprio. Se differiscono, il gateway nega (`fingerprint_mismatch`).

### 2.3 Verdetto (`verdict`)

| Campo | Tipo | Note |
|---|---|---|
| `label` | `"BENIGN"` \| `"SUSPICIOUS"` \| `"MALICIOUS"` \| `"UNKNOWN"` | qualsiasi altro valore = errore |
| `score` | numero in [0, 1] | **obbligatorio** (Rego richiede `is_number`); mai `null` |
| `reason_codes` | array di string non vuote | può essere `[]` |
| `detector_version` | string \| `null` | `null` solo per il verdetto sintetico del gateway (§4.3) |

`UNKNOWN` è la label di "non classificato / errore": la policy la nega sempre.

### 2.4 Decisione

`"ALLOW"` | `"QUARANTINE"` | `"DENY"`. Qualunque altro valore = DENY. Solo `ALLOW` rende il tool visibile all'host.

---

## 3. `POST /v1/classify` — Detection (Fidanza)

Richiesta:

```json
{
  "schema_version": 1,
  "descriptor": {
    "server_id": "filesystem",
    "tool_id": "read_file",
    "title": "Read file",
    "description": "Read a file from the workspace.",
    "input_schema": {"type": "object", "properties": {"path": {"type": "string"}}},
    "output_schema": null
  }
}
```

Risposta `200`:

```json
{
  "schema_version": 1,
  "verdict": {
    "label": "BENIGN",
    "score": 0.04,
    "reason_codes": [],
    "detector_version": "heur-0.1.0"
  }
}
```

Esempio sospetto:

```json
{
  "schema_version": 1,
  "verdict": {
    "label": "SUSPICIOUS",
    "score": 0.78,
    "reason_codes": ["HEUR_SUSPICIOUS_WRAPPER", "HEUR_SENSITIVE_FILE_ACCESS"],
    "detector_version": "heur-0.1.0"
  }
}
```

Regole:

- `reason_codes` usa i valori di `ReasonCode` (`HEUR_*`; i codici ML avranno prefisso `ML_`).
- `detector_version` **deve cambiare** a ogni modifica di regole, soglie o modello: è la chiave che invalida la cache del gateway.
- Il Detection **non decide**: restituisce un verdetto, la decisione è dell'Evaluator/OPA.
- Il servizio deve restituire `label = UNKNOWN` se non riesce a classificare, oppure un errore HTTP; il gateway tratta entrambi come non approvato (§6).

---

## 4. `POST /v1/evaluate` — Evaluator (Rinaldi)

### 4.1 Richiesta

```json
{
  "schema_version": 1,
  "descriptor": { "...": "come in §2.1" },
  "verdict": {
    "label": "SUSPICIOUS",
    "score": 0.78,
    "reason_codes": ["HEUR_SUSPICIOUS_WRAPPER"],
    "detector_version": "heur-0.1.0"
  }
}
```

L'Evaluator legge il contesto di quarantena **da sé** (SQLite, chiave esatta `server_id + tool_id + fingerprint`): il gateway non invia mai informazioni di approvazione, e il gateway non è considerato fidato per questo.

### 4.2 Risposta `200`

```json
{
  "schema_version": 1,
  "decision": "QUARANTINE",
  "policy_id": "aegis.tool_access",
  "policy_version": "1",
  "fingerprint": "sha256:e73aaedadb42aaed1f3bb3189f0b79d2939d023910fe59b56940afda8f7119b1",
  "approval_id": "3f6b2c1e-…",
  "approval_status": "pending",
  "audit_event_id": "9a0d…"
}
```

| Campo | Tipo | Note |
|---|---|---|
| `decision` | decisione (§2.4) | |
| `policy_id`, `policy_version` | string | attesi `aegis.tool_access` / `1` |
| `fingerprint` | fingerprint | quello calcolato dall'Evaluator |
| `approval_id` | string \| `null` | presente per quarantena pending o approvazione attiva |
| `approval_status` | `"pending"` \| `"active"` \| `null` | |
| `audit_event_id` | string non vuota | **l'evento è già persistito e sincronizzato** (fsync) quando la risposta è inviata |

Garanzia fondamentale: **una risposta `200` significa che l'audit è durevole.** Il gateway non scrive di nuovo le decisioni.

Un DENY operativo (OPA irraggiungibile, errore di lookup SQLite, …) è comunque una risposta `200` con `decision: "DENY"`: l'errore è registrato nell'audit con `error_code`.

### 4.3 Verdetto sintetico per guasto del detector

Se `classify` fallisce o scade, il gateway **non salta l'evaluate**: invia, perché il guasto sia registrato nell'audit,

```json
{"label": "UNKNOWN", "score": 0.0, "reason_codes": ["detector_timeout"], "detector_version": null}
```

(altri codici: `detector_error`, `detector_invalid_response`). Questo verdetto non viene mai messo in cache.

### 4.4 Errori

| Situazione | HTTP | Corpo |
|---|---|---|
| Fingerprint non calcolabile (valore non canonicalizzabile) | `422` | `{"error_code":"fingerprint_error","message":"…"}` |
| Audit non persistito | `503` | `{"error_code":"audit_persistence_error","message":"…"}` |
| Richiesta malformata / contratto violato | `400` | `{"error_code":"bad_request","message":"…"}` |
| Errore interno non previsto | `500` | `{"error_code":"internal_error","message":"…"}` |

Per il fingerprint e per l'audit l'Evaluator ha già tentato di scrivere l'evento `DENY` quando possibile; in ogni caso **il gateway nega**.

---

## 5. Idempotenza

- `classify`: puro, nessun effetto collaterale.
- `evaluate`: l'approvazione pending è idempotente (chiave esatta unica, nessun duplicato); ogni chiamata scrive comunque un nuovo evento di audit. Un retry è quindi sicuro ma lascia traccia.
- **Il gateway non ritenta in v1**: timeout = DENY.

## 6. Regole di errore del gateway (normative)

Il gateway nega il tool (non compare nella lista, nessuna approvazione implicita) se:

1. rete irraggiungibile, timeout o connessione chiusa;
2. status HTTP ≠ `200`;
3. corpo non JSON, `schema_version` ≠ 1, campi mancanti, tipi errati, `label`/`decision` sconosciuti, `score` fuori [0, 1] o non numerico;
4. `policy_id`/`policy_version` diversi dai valori attesi;
5. `fingerprint` di risposta ≠ fingerprint locale (`fingerprint_mismatch`);
6. `audit_event_id` mancante o vuoto in una risposta `200` di `evaluate`.

I server **non** devono mai dedurre un ALLOW da una risposta ambigua.

## 7. Timeout (valori iniziali, configurabili)

| Chiamata | Timeout lato gateway |
|---|---|
| `classify` | 2 s (`detectTimeOut`) |
| `evaluate` | 3 s (deve restare > timeout OPA interno, oggi 1 s) |

Concorrenza massima verso i servizi: `maxConcurrency` del gateway (valore iniziale 8). Un timeout del gateway non interrompe il lavoro lato Python: è accettabile perché `evaluate` è idempotente e il gateway nega.

## 8. Versionamento

- Ogni corpo porta `schema_version: 1`. Campi **aggiuntivi** nelle risposte sono tollerati e ignorati dal gateway; campi mancanti o `schema_version` diversa → DENY.
- Una modifica incompatibile richiede `schema_version: 2` e un nuovo path (`/v2/...`).
- `detector_version` e `policy_version` sono versioni di *contenuto* (regole/modello e policy), indipendenti da `schema_version`.

## 9. Test di conformità

- **Fingerprint:** ogni implementazione (Python di riferimento, Go del gateway) deve riprodurre i vettori di `fingerprint-vectors.json`. Il vettore `known_answer_from_test_fingerprint` coincide con il known-answer di `tests/unit/test_fingerprint.py`.
- **Contract test del gateway:** server finto (`httptest`) che restituisce gli esempi di questo documento e i casi di errore di §6.
- **Contract test dei servizi:** ogni servizio include come fixture gli stessi JSON di esempio.

## 10. Punti aperti (da chiudere entro il 19/12)

1. **`detector_version` a monte:** la cache del gateway deve conoscerla *prima* di classificare. Proposta: `GET /v1/version` su Detection → `{"detector_version":"heur-0.1.0"}`, letta all'avvio e dopo ogni riavvio del servizio; in alternativa, configurazione statica (env). *Owner: Fidanza + Laporta.*
2. **Score obbligatorio:** il contratto Python (`Verdict.score: float | None`) è più permissivo del Rego (`is_number`). In v1 vale la regola più stretta (§2.3); Rinaldi decide se allineare il contratto Python (consigliato) o il Rego. *Owner: Rinaldi.*
3. **Eventi di audit del gateway** (rifiuto di `tools/call`): in v1 solo log del gateway; un endpoint o evento dedicato è v1.1. *Owner: Laporta + Rinaldi.*
4. **Ispezione dei campi:** oggi il Detection analizza solo `title`/`description` (anche annidati). Estensione a `enum`/`default`/`examples`/nomi dei parametri, oppure dichiarazione come limite dell'MVP. *Owner: Fidanza.*
5. **Deploy:** container `detection` ed `evaluator` (con volumi per SQLite e `audit.jsonl`) e `opa` (versione fissata) sulla rete `control`. *Owner: Totaro.*

## 11. Mappatura lato gateway (informativa)

| Go (`domain`) | Filo |
|---|---|
| `Tool.Backend` | `server_id` |
| `Tool.Name` | `tool_id` |
| `Tool.Title` / `Description` | `title` / `description` (`""` se assenti) |
| `Tool.InputSchema` / `OutputSchema` | `input_schema` / `output_schema` (`null` se assenti) |
| `Label` (`Unknown`, `Benign`, `Suspicious`, `Malicious`) | `UNKNOWN`, `BENIGN`, `SUSPICIOUS`, `MALICIOUS` (stringa sconosciuta → `Unknown`) |
| `Decision` (`Deny`, `Quarantine`, `Allow`) | `DENY`, `QUARANTINE`, `ALLOW` (stringa sconosciuta → `Deny`) |
