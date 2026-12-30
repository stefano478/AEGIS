# AEGIS Web Dashboard · Validazione della Fase 4

La verifica del 30 dicembre 2026 ha usato la build di produzione da `experiment/web-dashboard`, base `83078e4`, su macOS arm64 con Node.js 20.19.3 e Chromium. La dashboard ascolta su `127.0.0.1:3100`. L’unico Gateway operativo usato dalla prova era quello del progetto isolato `aegis-web-live-p3`, sulla porta `127.0.0.1:19080`, con immagini `results-test-83078e4`.

## Esiti funzionali osservati

| Area | Esito |
|---|---|
| Panoramica | Risposta HTTP 200 da `/health`, readiness e aggiornamento degli orari di acquisizione. Il report Harness resta una fonte storica separata. |
| Discovery | Protocollo MCP `2025-11-25` e 19 tool nella prova end-to-end. Una successiva acquisizione per gli screenshot ne ha esposti 20. Verificati paginazione, descrittori e distinzione tra catalogo ed evidenze di blocco. |
| Esecuzione live | `list_directory_entries` è riuscito con HTTP 200 ed è stato ricevuto una volta da `mcp-honest`. `format_json_pretty` è stato rifiutato con JSON-RPC `-32603` e decisione `DENY` nell’audit Gateway. Nei log di entrambi i backend non è comparsa la ricezione del tool rifiutato nella finestra osservata. |
| Audit | Filtri e passaggio tra eventi correlati verificati nella UI. Lo snapshot della prova conteneva 166 eventi Gateway e 160 eventi Evaluator. Il verificatore originale ha confermato 160 record Evaluator, fino alla sequenza 160. Il registro Gateway resta fuori da quella verifica. |
| Quarantena | Acquisizione SQLite in sola lettura tramite CLI originale. Lo snapshot era vuoto. Le approvazioni reali erano disabilitate. |
| Benchmark | Letto il report Harness esistente del 30 dicembre, 36/40 corretti. Verificati il confronto storico, la selezione del report e l’importazione di file validi e non validi. Il report originale è stato letto senza rieseguire l’Harness. |
| Architettura | Consultati componente, collegamenti e commutazione Flow A/Flow B sulla mappa Compose. |
| Demo/Live | Le sette viste Demo hanno superato la regressione. Una lettura Harness e una risposta di esecuzione fixture trattenute durante il cambio di modalità non hanno aggiornato la vista o la cronologia della sessione successiva. Le selezioni dei report sono separate per modalità. |

Le sette viste Live sono state controllate a 1440, 834, 390 e 320 px. Nei 28 controlli non è comparso overflow orizzontale del documento. Le rifiniture hanno riguardato etichette dei filtri, stato di acquisizione e messaggio dello snapshot di quarantena vuoto. Gli screenshot completi coprono desktop, tablet e mobile.

## Controlli di sicurezza

| Controllo | Evidenza e confini |
|---|---|
| Loopback, Host e Origin | Listener IPv4 su `127.0.0.1` per web e Gateway. Rifiutati Host estranei, Origin estranee e richieste browser da una porta considerata same-site ma con origine distinta. HEAD non emette una sessione. |
| CSRF e conferme | Origin esatta sui POST, cookie HttpOnly/SameSite Strict e token di sessione. Testati CSRF errato, conferma mancante, scadenza a 90 secondi con orologio alterato nella sola fixture, concorrenza, riuso, revoca e chiusura del trasporto in corso. |
| SSRF, percorsi e comandi | L’API accetta solo operazioni predefinite e rifiuta query e campi non previsti. Il server usa l’origine loopback configurata e rifiuta i redirect. Il report è un file regolare configurato lato server. Docker è invocato con argomenti strutturati, comandi fissi e un socket Unix locale. Nessun input browser seleziona il progetto, l’endpoint o il file letto dal server. |
| Input e visualizzazione | Verificati corpo oltre 64 KiB, media type errato, schema incoerente e timeout del trasporto. La lettura del corpo web ha un limite di 5 secondi, indipendente dai timeout AEGIS. Descrittore, schema e risultato sono stati resi come testo con fixture browser contenenti markup inerte. |
| Separazione e autorizzazioni | Zero richieste browser fuori dall’origine Next.js durante la prova. Le invocazioni passano da `tools/call` sul Gateway. I test negativi di approvazione hanno usato soltanto fixture isolate. Nessuna approvazione reale è stata eseguita. |
| Dipendenze | Ajv aggiornato da 8.17.1 a 8.21.0 dopo la segnalazione moderata iniziale. Il controllo finale del lockfile ha riportato zero advisory. [Advisory Ajv](https://github.com/advisories/GHSA-2g4f-4pwh-qvx6) |

La validazione è circoscritta a queste configurazioni e prove. La macchina locale, la configurazione server e i permessi del socket Docker sono parte del confine di fiducia. L’annullamento dopo l’inoltro interrompe l’attesa del client. Lo stato remoto resta verificabile tramite audit. [OWASP CSRF](https://cheatsheetseries.owasp.org/cheatsheets/Cross-Site_Request_Forgery_Prevention_Cheat_Sheet.html) · [OWASP SSRF](https://cheatsheetseries.owasp.org/cheatsheets/Server_Side_Request_Forgery_Prevention_Cheat_Sheet.html)

## Confronto con la TUI

### Misure

La TUI originale è stata compilata da `83078e4` con Go 1.27.5 e avviata in uno pseudoterminale contro lo stesso Gateway. Nella Panoramica ha mostrato «Raggiungibile e operativo». Il server web ha risposto alle richieste della Panoramica e a `/health` tramite l’adattatore Live.

| Misura locale | TUI | Web |
|---|---:|---:|
| RSS mediana di cinque campioni dei singoli processi | 2,2 MiB | 55,0 MiB |
| Dimensione dell’artefatto locale | 14,0 MiB per il binario Go | 15,4 MiB per `.next/server` e `.next/static` |

L’RSS è un campione puntuale di macOS, con la TUI in Panoramica e Node campionato subito dopo una richiesta alla pagina e alla sonda Live. La misura del web esclude il browser. Le dimensioni web escludono Node.js e `node_modules`. Questi dati non misurano il consumo complessivo né le prestazioni sotto carico.

### Valutazioni qualitative

| Aspetto | TUI Go | Dashboard web |
|---|---|---|
| Copertura | Discovery, invocazione MCP, audit, quarantena e benchmark. Supporta esportazione e importazione di snapshot amministrativi e acquisizione di evidenze da directory. | Le sette aree operative sono presenti. Aggiunge Demo autonoma, grafici e mappa interattiva. L’acquisizione amministrativa usa il progetto Compose configurato. |
| Utilizzo | Navigazione da tastiera adatta a sessioni in terminale e operatori abituati alle scorciatoie. | Controlli visibili, filtri e dialoghi accessibili da mouse, tastiera e touch. Il cambio di modalità è esplicito. |
| Leggibilità | Inspector testuali utili per dettagli, log e terminali remoti. La viewport influenza la densità di lettura. | Grafici, matrice 2×2 e pannelli affiancati facilitano il confronto. Su mobile i pannelli passano in colonna. |
| Errori | Messaggi nel contesto operativo e annullamento da tastiera. | Stato di caricamento, rifiuto, timeout e risultato MCP distinti. Una precedente acquisizione resta riconoscibile se l’aggiornamento fallisce. |
| Dipendenze | Un binario Go per la piattaforma di destinazione. Docker è richiesto per le fonti amministrative live. | Node.js, dipendenze npm e browser. Audit e quarantena richiedono anche l’accesso Docker locale. |
| Superficie d’attacco | Il client esegue connessioni in uscita e accede a Docker quando configurato. | Aggiunge un listener HTTP, sessioni del browser, rendering DOM, dipendenze JS e Route Handler che fanno da ponte verso Docker. I controlli sopra limitano questa superficie al contesto locale. |
| Portabilità | Richiede un binario compatibile e un terminale adatto. Adatta a terminali remoti. | UI responsiva verificata in Chromium. Il backend richiede Node.js e per l’amministrazione un socket Docker Unix. Altri motori browser e piattaforme non sono stati verificati. |

## Stato di consegna

TypeScript, lint senza avvisi, suite di test, build di produzione e prove Chromium sulla build sono passati. Le modifiche sono tutte in `web-dashboard/`, sul branch `experiment/web-dashboard`. Il core, la TUI, `main`, i backup e gli stack preesistenti sono stati preservati. La build locale resta attiva e il branch resta disponibile per la decisione di integrazione.
