# AEGIS Security Console

Client Go indipendente per la dimostrazione di AEGIS da terminale. La console offre sette sezioni, una verifica HTTP del Gateway, la Discovery del catalogo MCP e l’esecuzione confermata dei tool attraverso il Gateway.

## Avvio

Da questa directory, con Go 1.25 o successivo e un terminale interattivo:

```sh
go run ./cmd/security-console
```

Per compilare un binario eseguibile:

```sh
go build -o security-console ./cmd/security-console
./security-console
```

La console si avvia anche se il Gateway è irraggiungibile. In Panoramica mostra l'URL interrogato, l'esito della sonda e l'ora locale dell'ultima verifica conclusa. È possibile ripetere la sonda in qualsiasi momento fuori dal campo di ricerca. Usa `GET /health` con un timeout di tre secondi.

Il Gateway restituisce HTTP 200 con corpo `ok` quando è pronto e HTTP 503 con corpo `unavailable` quando risponde ma non è pronto. La console distingue questi esiti dalle altre risposte HTTP, dai timeout e dagli errori di connessione.

## Configurazione

L'indirizzo predefinito è `http://127.0.0.1:8080`. La precedenza è flag, variabile d'ambiente, valore predefinito.

```sh
go run ./cmd/security-console -gateway https://gateway.example.org
AEGIS_CONSOLE_GATEWAY_URL=https://gateway.example.org go run ./cmd/security-console
go run ./cmd/security-console -help
```

Specificare l'URL di base HTTP o HTTPS, per esempio `http://127.0.0.1:8080`. La console ricava `/health` e `/mcp` da tale URL.

Nell'ambiente con entrambi gli stack di integrazione, la porta `8080` appartiene allo stack baseline. Per puntare allo stack di validazione `aegis-integration-fixed`, pubblicato sul loopback nella configurazione verificata:

```sh
go run ./cmd/security-console -gateway http://127.0.0.1:18080
```

## Navigazione

- `1`–`7` oppure un clic nella barra laterale aprono, in ordine, Panoramica, Discovery, Esecuzione tool, Quarantena, Audit log, Benchmark e Architettura.
- `↑` e `↓` cambiano sezione con il focus sulla barra laterale, selezionano una riga nella tabella o fanno scorrere un pannello di testo. È possibile scorrere anche con il mouse.
- `Tab` e `Maiusc+Tab` spostano il focus tra la barra laterale e il pannello principale. In Discovery il ciclo comprende anche ricerca, tabella e dettagli.
- In Discovery, `/` porta alla ricerca per nome o descrizione. `Invio` passa dalla ricerca alla tabella o dalla tabella ai dettagli. `Esc` riporta il focus dalla ricerca o dai dettagli alla tabella.
- `F5` aggiorna il catalogo in Discovery e in Esecuzione tool. In Discovery funziona anche `Ctrl+R` fuori dalla ricerca. Nelle altre sezioni `F5` ripete la verifica del Gateway. Fuori dai campi di input, `R` ripete la verifica in ogni sezione.
- Fuori dai campi di input, `Q` chiude la console. `Ctrl+C` la chiude da qualsiasi pannello. `Esc` chiude prima un dialogo o riporta il focus ai controlli del pannello.

## Discovery

Il primo accesso alla sezione apre una sessione Streamable HTTP tramite l'[SDK MCP ufficiale v1.9.1](https://pkg.go.dev/github.com/modelcontextprotocol/go-sdk@v1.9.1/mcp), la versione del Gateway. La console propone il protocollo `2025-11-25` per l'handshake `initialize`, usa la versione negoziata e segue i cursori di `tools/list` fino all'ultima pagina. Accetta risposte JSON o SSE alle richieste. Ogni aggiornamento apre una nuova sessione sullo stesso endpoint, con un timeout complessivo di 30 secondi per handshake e acquisizione e un limite di 8 MiB per risposta HTTP. La sessione viene chiusa al termine. Le richieste MCP sono dirette al Gateway configurato e i redirect vengono rifiutati.

Al completamento la console presenta il numero di tool, il protocollo e il tempo trascorso dall'inizio della negoziazione all'ultima pagina. Una richiesta fallita conserva, quando disponibile, il catalogo precedente e lo contrassegna come tale. La tabella e il pannello dettagli mostrano nome, descrizione e JSON Schema di input e, se presente, di output. La console rende letterale il markup dei descrittori e visualizza i caratteri di controllo come escape. Nei terminali più stretti, i dettagli passano sotto la tabella o si aprono con `Invio` quando l'altezza è ridotta.

Il catalogo contiene solo i tool che il Gateway ha esposto. L'assenza di un tool non esprime una decisione DENY. Le decisioni di blocco saranno consultabili tramite l'integrazione con l'audit.

## Esecuzione tool · Flow B

Apri **Esecuzione tool** con `3`. In **Modalità normale** seleziona un tool dal catalogo del Gateway. Il pannello Richiesta mostra lo schema di input e un editor multilinea per gli argomenti. La console richiede un oggetto JSON valido e verifica lo schema disponibile, inclusi i riferimenti interni. I riferimenti esterni vengono rifiutati localmente.

Per il fixture dimostrativo usa il pulsante **Modalità normale** per passare a **Test di sicurezza**, quindi inserisci manualmente l’identificativo. La modalità accetta i nomi del [dataset dimostrativo AEGIS v1.0.0](../infra/benchmark/dataset.json), anche quando il Gateway non li espone in Discovery. Per un tool assente dal catalogo la console convalida l’oggetto JSON. Entrambe le modalità passano dallo stesso endpoint `/mcp` del Gateway.

- **Esegui** o `F9` apre la conferma per il tool e gli argomenti correnti. Il pulsante predefinito è **Annulla**. La richiesta parte solo selezionando **Esegui** nel dialogo.
- `F6` o **Annulla attesa** annulla l’operazione locale. Ogni conferma può spedire una sola invocazione e il client non ripete `tools/call` automaticamente. Il timeout di 30 secondi copre l’inizializzazione e l’invocazione. Dopo un annullamento o un timeout l’esito remoto resta da verificare.
- La Risposta mostra l’esito, la durata, il codice HTTP e, quando ricevuto, il codice e il messaggio JSON-RPC. Se l’inizializzazione fallisce, mostra la durata di quella fase. Il risultato MCP è JSON formattato e il contenuto è reso come testo letterale.
- La **Cronologia sessione** permette di rivedere le risposte delle chiamate confermate. Dati e cronologia restano in memoria fino alla chiusura. `F7` sposta il focus tra Richiesta e Risposta, anche nei terminali più stretti.

Gli esiti distinguono chiamata riuscita, rifiuto HTTP o JSON-RPC, errore MCP del tool (`isError`), errore di comunicazione, timeout e annullamento. Un errore JSON-RPC generico indica il rifiuto della richiesta. La console riporta l’eventuale blocco segnalato dal Gateway come messaggio ricevuto. Gli eventi espliciti del Gateway sono consultabili in Audit. La sola assenza di eventi non dimostra l’assenza di inoltro.

Nella prova end-to-end con l'immagine locale `aegis-gateway:final-validation-4bb4936` sulla porta `18080`, `git_status_summary` ha restituito una risposta MCP riuscita e `format_json_pretty` ha restituito un rifiuto con messaggio di blocco del Gateway. I server dimostrativi simulano l’esecuzione. La prova ha effettuato queste due invocazioni senza eseguire il benchmark.

## Audit log e Quarantena

La console parte in sola lettura. Per consultare lo stack di validazione, seleziona esplicitamente il progetto Docker Compose e il suo Gateway:

```sh
go run ./cmd/security-console -gateway http://127.0.0.1:18080   -admin-project aegis-integration-fixed
```

Le pagine **Audit log** (`5`) e **Quarantena** (`4`) mostrano la fonte e l’ora di acquisizione. `F5` aggiorna entrambe. Usa `/` per cercare, `Tab` per spostare il focus tra ricerca, filtro, azione, tabella e dettagli, e `Invio` per passare dalla tabella ai dettagli. Il filtro Audit seleziona ALLOW, DENY o QUARANTINE. Quarantena offre i filtri pending e active. Nei terminali bassi, la vista alterna tabella e dettagli in base al focus.

La fonte Docker usa i soli servizi Gateway ed Evaluator del progetto selezionato. Legge i percorsi dei volumi definiti da Compose tramite comandi fissi. Per leggere la quarantena, crea una copia coerente tramite l’API di backup SQLite con il database originale aperto in modalità di sola lettura. I comandi originali `quarantine-admin list` e `show` operano sulla copia. La console utilizza il Docker CLI del sistema con le autorizzazioni dell’operatore.

### Snapshot e integrità

```sh
go run ./cmd/security-console -admin-project aegis-integration-fixed   -export-admin-snapshot ./aegis.snapshot.json
go run ./cmd/security-console -admin-snapshot ./aegis.snapshot.json
```

Lo snapshot contiene copie esatte degli archivi, l’output della CLI di quarantena, la fonte dichiarata e il timestamp di acquisizione. Il file di esportazione viene creato con accesso per il solo proprietario e richiede un nome libero. La vista identifica esplicitamente lo snapshot come importato. `F5` rilegge il file. Archivi mancanti, oltre il limite di 32 MiB o incompleti generano un errore per la rispettiva fonte.

Con `V` in Audit, il verificatore originale controlla gli esatti byte dell’Evaluator visualizzati in quel momento, su una copia temporanea. La modalità Docker usa la CLI installata nell’Evaluator. Per uno snapshot importato serve l’installazione locale della CLI originale `quarantine-admin` nel PATH. Il risultato di verifica viene azzerato all’aggiornamento. Il registro Gateway usa un formato distinto e resta fuori da questa verifica.

### Correlazione e approvazione

Audit collega `policy_audit_event_id` del Gateway a `event_id` dell’Evaluator. I dettagli mostrano i campi registrati, inclusi fingerprint, verdetto, score, motivazioni e policy quando presenti. Discovery mostra un precedente audit per nome di tool, con server e timestamp. Le nuove chiamate di Esecuzione tool associano i propri eventi Gateway tramite il valore univoco inserito nel campo MCP `clientInfo.version`, registrato dal Gateway come `client_version`. Gli identificativi di richiesta delle vecchie sessioni possono ripetersi. I rifiuti JSON-RPC, la presenza o assenza di un tool nel catalogo e l’assenza di eventi non determinano automaticamente una decisione o un mancato inoltro. UNKNOWN resta distinto da MALICIOUS.

Per abilitare l’approvazione sul progetto attivo aggiungi `-admin-actor ID` all’avvio. Seleziona una richiesta pending e premi `F9`. Il dialogo mostra richiesta, server, tool, fingerprint, fonte e identificativo amministratore. La conferma invoca solo `quarantine-admin approve` sul progetto selezionato. L’identificativo attribuisce l’operazione nell’audit. L’autorizzazione effettiva al Docker CLI resta quella del sistema operativo. Le sorgenti importate restano in sola lettura.

## Integrazioni disponibili nel progetto

| Sorgente | Funzionalità esistente | Uso nella console |
| --- | --- | --- |
| [Gateway](../gateway/internal/adapter/mcp/server.go) | Readiness HTTP e MCP Streamable HTTP. `tools/list` elenca i tool approvati e `tools/call` passa dal controllo del Gateway. | Verifica di `/health`, Discovery e invocazione confermata dei tool attive. |
| [Detection](../detection/README.md) e [contratto v1](../contracts/CONTRACT-v1.md) | Classificazione dei descrittori e contratto tra Gateway, Detection ed Evaluator, con decisioni ALLOW, DENY e QUARANTINE. | Legenda delle decisioni. Le API di classificazione e valutazione appartengono al piano di controllo. |
| [Security Components](../security-components/docs/application-layer-v1.md) | Quarantena SQLite, CLI amministrativa `list`, `show`, `approve` e verifica dell'audit JSONL dell'Evaluator. Il Gateway mantiene un proprio registro. | Consultazione, verifica dell’audit Evaluator e approvazione tramite la CLI originale. |
| [Evaluation Harness](../infra/eval/run_benchmark.py) | Benchmark via Gateway con esportazione di `results.json` e `report.md`. | Importazione, dashboard storica e confronto attivi. |
| [Docker Compose](../docker-compose.yml) | Il Gateway pubblica la porta 8080. I backend MCP e il piano di controllo usano reti interne. | Topologia statica nella pagina Architettura. |

## Dashboard Benchmark

Apri **Benchmark** con `6`. La console legge `results.json` dell’Evaluation Harness in sola lettura. Il file Markdown `report.md` è il riepilogo dello stesso run per la lettura umana. La dashboard usa il JSON per mantenere la provenienza e la semantica dei singoli campi.

```sh
go run ./cmd/security-console -benchmark-dir ../infra/eval/results
go run ./cmd/security-console -benchmark-results /percorso/run/results.json
go run ./cmd/security-console -benchmark-results /percorso/run/results.json -benchmark-baseline /percorso/baseline/results.json
```

La directory predefinita è `../infra/eval/results` rispetto alla directory corrente. La console cerca `results.json` nella directory e nelle sue sottodirectory immediate. **Risultato** e **Baseline** selezionano due sorgenti, includendo i percorsi indicati nei flag. `F5` ricerca e rilegge i file. `Tab` ruota il focus, `Invio` apre i dettagli della riga e `Esc` torna alla tabella. Dal selettore **Vista**, o con `]`, si passa fra Sintesi, Categorie, Difficoltà, Tool, Latenze, Flow B e Confronto. Panoramica conserva il riepilogo dell’ultimo risultato importato con successo, separato dallo stato HTTP live.

Accuracy deriva dalla matrice di confusione. I valori assenti o con denominatore noto uguale a zero compaiono come `n.d.`. Il confronto usa punti percentuali per i tassi e millisecondi per le latenze. I dettagli segnalano le differenze osservabili di dataset, server e configurazione. Il formato Harness non attesta la parità di hardware o condizioni di misura.

### Riscontri della validazione

`-benchmark-evidence` abilita la lettura facoltativa degli artefatti accanto a ciascun `results.json`. La console richiede `benchmark-started.txt` e `benchmark-finished.txt` per ricondurre il timestamp del report alla finestra raccolta. Collega i verdetti tramite `policy_audit_event_id` e `event_id` dei due audit. Quando presenti, mostra anche configurazione Detection e checksum dataset documentati negli artefatti.

Il risultato di Flow A descrive la visibilità via `tools/list`. Il rifiuto Flow B è un esito osservato dall’Harness via HTTP o JSON-RPC. Il riscontro indipendente usa il DENY nell’audit Gateway e i log raccolti da entrambi i backend, con riscontro positivo sulle chiamate riuscite nello stesso periodo. Il dettaglio riferisce l’assenza di ricezione nei log raccolti, circoscritta a questi artefatti. La console preserva la distinzione tra UNKNOWN, timeout Detection e ground truth MALICIOUS. L’importazione degli artefatti Benchmark è separata dall’audit amministrativo della console.

Per importare un report di validazione già disponibile sul proprio filesystem:

```sh
go run ./cmd/security-console -benchmark-results /percorso/validazione/results.json -benchmark-evidence
```

### Limiti prestazionali osservati

Nel report storico della validazione con 40 tool, una discovery cold ha richiesto circa 10,30 s. Le cinque acquisizioni warm hanno registrato una media di 3,29 ms e un p95 di 6,31 ms. Sono misure di quel run, con un campione cold singolo. Cache, carico, modello Detection e ambiente possono variare, quindi le latenze tra report restano dati descrittivi.

In una prova interattiva sul Gateway di validazione, la console ha osservato 14 tool in 16,229 s. Nella finestra audit compatibile, sette valutazioni hanno avuto verdetto `UNKNOWN` con motivo `detector_timeout` e decisione `DENY`. L’audit non misura la durata lato client. In questi casi il comportamento fail-closed può ridurre temporaneamente il catalogo esposto, anche per tool benigni. Il caricamento e le letture della console restano asincroni, con annullamento dell’attesa disponibile dalla TUI.

## Layout e focus

Panoramica separa lo stato osservato del Gateway, il catalogo MCP acquisito in Discovery e l’ultimo benchmark importato. Architettura mostra le reti e i collegamenti definiti in Docker Compose come topologia statica. La sonda live riguarda il solo Gateway configurato.

La sidebar indica la pagina selezionata con `›`. Il focus cambia il bordo dei pannelli, l’intestazione dei riquadri dell’editor o lo stile del controllo. Gli esiti di sicurezza riportano etichette testuali anche con colori limitati. Ampiezza e fedeltà della palette dipendono dal terminale.

Nei terminali stretti la sidebar si abbrevia. Discovery, Audit, Quarantena e Benchmark possono mostrare lista e inspector uno alla volta. Seleziona una riga e premi `Invio` per aprirne i dettagli, poi `Esc` per tornare alla lista. In Esecuzione `F7` alterna richiesta e risposta. I dettagli lunghi scorrono con frecce, pagina su/giù o rotella del mouse.

Le scorciatoie testuali si sospendono durante l’editing e nei selettori. `Ctrl+C` viene inoltrato al widget quando stai scrivendo, per lasciare disponibile la copia locale nell’editor. Fuori dall’editing, `Q` o `Ctrl+C` chiudono la console. `F6` annulla la sonda o la lettura contestuale in corso e annulla l’attesa di una chiamata MCP. Un’importazione già impegnata in una lettura locale può terminare in background e il risultato annullato viene scartato. La conferma di un’operazione amministrativa resta separata.

## Rifiniture finali

Panoramica aggiunge ai dati live e storici i KPI dell’ultima acquisizione amministrativa disponibile. Fonte e ora di acquisizione accompagnano i conteggi di audit e quarantena. Audit apre il dettaglio strutturato. `J` alterna dettagli e JSON integrale, mantenendo le correlazioni tra i due registri. Il verde indica la verifica positiva dell’Evaluator sullo snapshot corrente. Il rosso segnala una verifica fallita o non riuscita. In sola lettura **Approva** è disabilitato. Nel Benchmark le barre indicano i valori misurati e il pannello Dettagli della Sintesi mostra la matrice di confusione 2×2.

## Struttura e test

- `cmd/security-console` avvia il client.
- `internal/ui`, `internal/navigation`, `internal/config` e `internal/state` contengono l'interfaccia, le sezioni, la configurazione e lo stato della sonda.
- `internal/gateway` implementa la sonda HTTP, `internal/mcp` la Discovery e l’esecuzione dei tool e `internal/admin` adatta le sorgenti amministrative.

```sh
go mod tidy
go vet ./...
go build ./...
go test ./...
go test -race ./...
```

I test HTTP usano server effimeri su loopback. Coprono la negoziazione, la chiusura della sessione, la paginazione con pagine vuote e cursori ripetuti, le risposte JSON e SSE, gli errori, la disconnessione, i timeout e la visualizzazione di descrittori non fidati. Per Flow B verificano successo, rifiuti HTTP e JSON-RPC, errore del tool, Gateway irraggiungibile, annullamento, invio singolo, validazione degli argomenti, conferma nella TUI e neutralizzazione dei risultati.
