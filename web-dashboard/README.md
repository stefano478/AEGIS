# AEGIS Web Dashboard

Prototipo locale della Security Console. La dashboard si apre in modalità Demo. La modalità Live è una scelta esplicita nella testata. I report di benchmark rimangono snapshot separati dai dati operativi.

## Avvio

Richiede npm e Node.js 20.19+, 22.13+ o 24+ nelle rispettive linee LTS.

```sh
cd ~/AEGIS-web-dashboard/web-dashboard
npm ci
npm run dev
```

Aprire [http://127.0.0.1:3100](http://127.0.0.1:3100). Con la porta occupata, avviare con `NEXT_TELEMETRY_DISABLED=1 npm exec -- next dev --hostname 127.0.0.1 --port 3101`.

```sh
npm run typecheck
npm run lint
npm run build
```

## Pagine

| Pagina | Funzioni |
|---|---|
| Panoramica | Indicatori del report selezionato e decisioni recenti della sessione demo |
| Discovery | Catalogo esposto, decisioni di blocco da audit e schemi del dataset AEGIS |
| Esecuzione tool | Editor JSON, validazione degli argomenti, conferma, esiti sintetici ALLOW e DENY e cronologia |
| Quarantena | Registro demo, filtri e transizione confermata da PENDING ad ACTIVE |
| Audit log | Eventi della sessione, dettaglio, JSON e correlazione Gateway–Evaluator |
| Benchmark | Metriche, matrice, grafici, latenze, Flow B, risultati per tool e confronto storico |
| Architettura | Topologia Compose, componenti selezionabili e percorsi Flow A e Flow B |

Per provare i dati fra le pagine, in **Esecuzione tool** confermare la richiesta già compilata in modalità Normale, poi ripetere in Test di sicurezza. Entrambi gli esiti compaiono nell’Audit log. In **Quarantena**, una conferma aggiorna lo stato della richiesta e aggiunge l’evento di approvazione demo della sorgente Evaluator. L’approvazione cambia il registro dimostrativo. Il catalogo storico e i relativi scenari restano fissati alla validazione. Le correlazioni Gateway–Evaluator sono illustrabili dagli eventi Discovery precaricati.

## Dati e importazione

- `src/lib/evidence/catalog.json` conserva i 40 descrittori originali di `infra/benchmark/dataset.json`. Le evidenze sono state incrociate con gli audit Gateway ed Evaluator del 29 dicembre tramite server, tool, fingerprint osservato e ID di policy. Il catalogo esposto deriva dagli ALLOW effettivi. Ground truth, verdetto e decisione hanno campi distinti.
- `src/lib/evidence/baseline.json` e `final.json` derivano dai risultati archiviati in `~/AEGIS-archive/benchmark/2026-12-27` e `~/AEGIS-archive/validazione-finale/2026-12-29`. L’accuracy è `(TP + TN) / totale` e riguarda il campione sintetico. La validazione finale documenta un timeout Detection con fallback fail-closed. La baseline non documenta il numero di timeout.
- In **Benchmark**, scegliere **Importa results.json** e selezionare un file del formato dell’Evaluation Harness. La lettura avviene nel browser, con limite di 2 MB. La validazione confronta esiti per tool, matrice, metriche aggregate, raggruppamenti, latenza e conteggi Flow B. Un errore mantiene il report attivo. Un import valido aggiorna Benchmark e Panoramica. Il confronto storico e Discovery usano sempre le evidenze archiviate. Per il file importato non vengono dedotti timeout o fingerprint.
- Gli esempi di operazioni e audit sono simulati. La latenza simulata usa valori fissi per scenario. Lo stato di integrità audit è una descrizione dimostrativa, senza verifica della catena.

## Struttura

- `src/app/` contiene App Router, i token di design e gli stili delle nuove viste.
- `src/components/workbench/` contiene le viste dimostrative e i controlli condivisi. `src/components/live/` contiene le viste Live. Le primitive shadcn/ui risiedono in `src/components/ui/`.
- `src/lib/demo-state.tsx` coordina lo stato in memoria. `benchmark-report.ts` e `argument-validation.ts` validano i dati locali. I descrittori e il JSON sono resi letteralmente.
- La mappa Architettura segue `docker-compose.yml` e il contratto AEGIS. La modalità Demo usa soltanto dati locali.


## Configurazione Live

Copiare `.env.example` in `.env.local` e configurare le fonti server-side. Il file locale è ignorato da Git. Avviare il server mantenendo il bind su `127.0.0.1` e aprire l’URL esatto di `AEGIS_WEB_ORIGIN`.

| Variabile | Uso |
|---|---|
| `AEGIS_WEB_ORIGIN` | Origine HTTP canonica, di default `http://127.0.0.1:3100`. La porta deve corrispondere al server Next.js. |
| `AEGIS_LIVE_GATEWAY` | Origine HTTP loopback del Gateway, senza percorso. Il backend usa `/health` e `/mcp`. |
| `AEGIS_LIVE_PROJECT` | Unico progetto Docker Compose autorizzato per audit e quarantena. La porta 8080 del servizio Gateway deve essere pubblicata sull’endpoint loopback configurato. Lasciare vuoto per usare solo Gateway e report Harness. |
| `AEGIS_DOCKER_SOCKET` | Socket Unix locale facoltativo. Su Docker Desktop il default è `~/.docker/run/docker.sock` se presente, altrimenti `/var/run/docker.sock`. |
| `AEGIS_BENCHMARK_REPORT` | Percorso assoluto a un `results.json` già generato dall’Evaluation Harness. La lettura non avvia il benchmark e non scrive report. |
| `AEGIS_LIVE_APPROVALS`, `AEGIS_ADMIN_ACTOR` | La quarantena è in sola lettura salvo abilitazione esplicita con valore `1` e identificativo amministratore valido. La CLI resta soggetta ai permessi Docker del processo. |

I Route Handler controllano Host, Origin e Fetch Metadata. L’attivazione Live richiede un header dedicato e crea un cookie HttpOnly SameSite Strict e un token CSRF. Una chiamata o approvazione richiede inoltre un ticket monouso con scadenza a 90 secondi misurata su orologio monotono. Il browser invia solo argomenti e identificativi tipizzati. Il corpo JSON delle operazioni è limitato a 64 KiB e la lettura a 5 secondi. Gli indirizzi, il progetto, i percorsi e le operazioni Docker restano lato server. Avviare sempre il server su loopback, mai dietro un proxy pubblico.

### Semantiche operative

- Panoramica usa la risposta a `/health` per la readiness del Gateway. Conteggi e orari di catalogo, quarantena e audit provengono dalle relative acquisizioni. La dashboard non deduce lo stato dei singoli componenti interni dalla readiness del Gateway.
- Discovery apre una sessione Streamable HTTP, propone MCP `2025-11-25`, usa la versione negoziata e segue tutti i cursori fino alla fine. Il limite complessivo è 30 s. Le risposte JSON e SSE sono accettate entro 8 MiB. Il catalogo è la risposta del Gateway, mentre server, fingerprint e blocchi possono essere annotati dalle evidenze audit disponibili. In caso di errore un catalogo precedente è marcato come tale.
- Esecuzione normale usa il catalogo live della sessione. Test di sicurezza accetta gli identificativi del dataset AEGIS. Il server valida l’oggetto JSON e lo schema quando disponibile. Supporta JSON Schema draft 7 e 2020-12 con riferimenti locali. Schemi asincroni, riferimenti esterni o con validazione tramite espressioni regolari vengono rifiutati. `format` è annotativo. Dopo la conferma il backend invia un solo `tools/call`, senza retry. Timeout e annullamento non garantiscono l’annullamento remoto. L’identificativo `clientInfo.version` permette di cercare i corrispondenti eventi Gateway.
- Audit collega `policy_audit_event_id` a `event_id`. La CLI originale verifica esattamente i byte catturati dall’Evaluator, fino a 32 MiB. Il registro Gateway resta fuori da questa verifica. La tabella mostra fino a 600 eventi recenti per fonte, più gli eventuali riferimenti correlati.
- Quarantena usa il helper della TUI per copiare il database via API SQLite in modalità read-only, poi invoca `quarantine-admin list/show` sulla copia. Un’eventuale approvazione abilitata usa solo il comando `quarantine-admin approve` sul container autorizzato. Il percorso di test non approva mai richieste reali.
- La scheda non passa automaticamente da Live a Demo. Il cambio esplicito in Demo revoca la sessione operativa e interrompe o scarta le risposte ancora in corso. Le cronologie operative e le selezioni dei report sono separate per modalità.

## Validazione locale

Il test Node usa la build di produzione e un Gateway MCP effimero su loopback. Controlla handshake SSE, negoziazione, paginazione, chiusura della sessione, Host, Origin, CSRF, limiti JSON, errori MCP, timeout, scadenza e riuso dei ticket, concorrenza e revoca delle sessioni. Per una verifica interattiva della stessa build usare `npm run start`, poi aprire l’URL locale e scegliere Demo o Live.

```sh
npm run lint
npm run typecheck
npm run build
npm run test:live
```

Per riprodurre lo stack di convalida usato in Fase 3, con Docker Desktop attivo e le immagini `results-test-83078e4` già presenti:

```sh
docker compose -p aegis-web-live-p3 -f ../docker-compose.yml -f validation/compose.live.override.yml   up -d --no-build --pull never --wait gateway
```

L’override usa la porta host `127.0.0.1:19080`, reti e volumi operativi dedicati, e la cache modello `aegis-results-test_hf_cache` montata in sola lettura. Non avvia l’Evaluation Harness. Il report della convalida web può provenire da una precedente esecuzione dell’Harness sullo stack compatibile. Lo stack di test mantiene i suoi audit e dati SQLite dedicati.


## Confini della validazione finale

La build può essere usata sul computer locale con il Gateway e Docker autorizzati dall’operatore. Il socket Docker conferisce al processo web i permessi Docker dell’utente. Il binding loopback e i controlli HTTP proteggono il confine del browser, mentre la macchina e la configurazione locale restano fidate. L’attivazione Live non costituisce autenticazione per un servizio condiviso.

L’annullamento interrompe l’attesa e invalida le conferme non utilizzate quando si esce da Live. Una richiesta già inoltrata può avere un esito remoto. L’audit Gateway e, quando disponibile, la correlazione per versione client consentono di consultarlo. I report caricati rappresentano prove concluse e rimangono distinguibili nelle due modalità.

Il [report della Fase 4](validation/REPORT.md) riporta i test sulla build, la verifica sullo stack isolato e il confronto con la TUI.
