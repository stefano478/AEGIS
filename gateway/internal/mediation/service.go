package mediation

import (
	"context"
	"errors"
	"fmt"
	"log/slog" // libreria per log facilmente leggibilie
	"sync"
	"time"

	"github.com/stefano478/AEGIS/gateway/internal/domain"
)

// Si tratta di un'iniezione di dipendenze molto utile poichè particolarmente modulare e sostituibile
// con mock di test o stub
// NOTE: Utile per la parte teorica, tutti questi elementi sono interfacce definite nel file ports.go
type Deps struct {
	Backend  Backend
	Detector Detector
	Policy   PolicyEngine
	Cache    Cache
	Audit    AuditSink
	Registry *Registry
	Log      *slog.Logger
}

// In questo caso viene fatto embedding dello struct di Deps all'interno di Service, in modo da poter
// accedervi tramite Service stesso
type Service struct {
	Deps
	detectTimeout time.Duration
	policyTimeout time.Duration
	// Aggiungiamo una nuova proprietà all'interno di Service
	maxConcurrency int //NOTE: Fondamentale poichè teoricamente la funzione evaluate deve intersecarsi con il classificatore ML e le policy
	// Le chiamate devono essere effettuate in parallelo
}

// Introduciamo un nuovo tipo personalizzato, si tratta di ciò che teoricamente dovrebbe uscire dalla funzione di valutazione
type evalResult struct {
	tool     domain.Tool
	fp       domain.Fingerprint
	decision domain.Decision
}

// New rifiuta le dipendenze mancanti, in modo da fallire direttamente all'avvio, invece che in produzione
// Al livello strutturale si tratta di un costruttore, da notare che il metodo
// dovrebbe ritornare un puntatore allo struct Service, tuttavia in caso di
// dipendenza mancante, abbiamo come valore di ritorno un puntatore nullo
// inoltre inserire la tupla puntatore, errore, ci permette di capire al volo
// che se l'errore è diverso da nil, allora anche il puntatore restituito
// sarà nil
func New(d Deps, detectTimeout time.Duration, policyTimeout time.Duration, maxConcurrency int) (*Service, error) {
	//NOTE: La validazione diretta dei campi risulta più efficiente rispetto all'utilizzo di reflect
	if d.Backend == nil || d.Detector == nil || d.Policy == nil || d.Cache == nil || d.Audit == nil || d.Registry == nil || d.Log == nil {
		return nil, errors.New("mediation: Missing dependency")
	} // La presenza di due if sequenziali aumenta l'idiomacità
	if detectTimeout <= 0 {
		return nil, errors.New("mediation: Timeout must be positive")
	}
	if maxConcurrency <= 0 {
		return nil, errors.New("mediation: Max Concurrency must be greater than zero") //TODO: va bene passarlo così?
	}
	return &Service{Deps: d, detectTimeout: detectTimeout, policyTimeout: policyTimeout, maxConcurrency: maxConcurrency}, nil
}

// DiscoverTools implementa il flusso A (orchestrazione dei passi dal 3 al 10, vedi note per chiarimenti)
// Primo passo: propagazione del contesto fino alla funzione di service agganciata all'interfaccia Backend
// in questo modo riceviamo la lista di tools passando come argomento il contesto attuale
func (s *Service) DiscoverTools(ctx context.Context) ([]domain.Tool, error) {
	tools, err := s.Backend.ListTools(ctx)
	if err != nil {
		return nil, fmt.Errorf("discovery: %w", err) // niente lista parziale
	}
	// andiamo a configurare le strtegie di programmazione concorrente
	// questa dichiarazione ci permette di istanziare un semaforo contatore di Dijkstra inizializzato in base al valore di maxConcurrency
	// facciamo ciò per gestire le richieste conccorrenti ad una risorsa finita. Questa dichirazione è il modo idiomatico di go per
	// definire un semaforo, noi creiamo un canale che trasporta valori di tipo struct vuota, idealmente non lo stiamo appesantendo,
	// dato che uno struct vuoto occupa 0 byte, il discorso sta nella presenza stessa dello sruct e non nello spazio che esso occupa
	sem := make(chan struct{}, s.maxConcurrency)
	results := make([]evalResult, len(tools))

	// In questa sezione viene esguito quello che viene chiamato modello Fork Join, in cui il flusso si dirama in K flussi concorrenti
	// per poi ricongiungersi alla barriera wg.Wait()
	var wg sync.WaitGroup
loop: // questa qui è una label
	for i, t := range tools {
		// Se il contesto padre è già scaduto, inutile schedulare altri tool
		if ctx.Err() != nil {
			break loop
		}

		// Acquisizione slot del semaforo rispettando la cancellazione del context
		// In questo caso abbiamo due funzioni canonich per la gestione del semaforo, ovvero fase di acquisizione e di rilascio
		select {
		// questa è un'acquisizione bloccante pura, il costrutto select ci permette di gestire due casistiche:
		// se vogliamo, una sorta di costrutto switch per concorrenza
		// ESEMPIO: la goroutine A ha occupato il canale, quando arriva la B e il suo contesto è ancora valido, questa rimane
		// in attesa, sulla soglia del select, difatti la goroutine A sta ancora terminando il suo lavoro con la funzione
		// evaluate, appena questo lavoro viene terminato, scatta la routine in defer, ovvero la funzione anonima che
		// libera un posto sul canale, permettendo alla goroutine B di entrare e poter operare
		case sem <- struct{}{}:
		case <-ctx.Done():
			break loop // i label permettono di semplificare le operazioni di movimento tra sezioni di codice (goto, break, continue)
		}
		//NOTE: Questa tecnica risulta un'abbreviazione, include al suo interno già il wg.Add e garantisce il Done anche in caso di interruzioni imprevise o return
		wg.Go(func() {
			defer func() { <-sem }() // rilascio dello slot
			results[i] = s.evaluate(ctx, t)
		})
	}
	wg.Wait()

	// Se la richiesta dell'host è stata annullata a metà, non aggiornare il Registry con uno stato parziale
	if err := ctx.Err(); err != nil {
		return nil, fmt.Errorf("discovery canceled: %w", err)
	}

	//NOTE: Questa qui è una preallocazione con capacità nota, leggi bene quanto segue
	// nel primo caso approved, abbiamo la creazione di una mappa, questa non ha un'indicazione specifica di capacità
	// come accade nel caso dello slice. In questo caso un'indicazione spcifica con len(tools) è fattibile poichè il
	// massimo di tool approvati è naturalmente pari al numero totale di tools che sono stati recuperati con la
	// precedente chiamata a funzione
	approved := make(map[string]domain.Fingerprint, len(tools))
	// nel caso di exposed, stiamo andando a preallocare spazio per uno slice e non per una mappa, pertanto
	// per questo motivo inseriamo come secondo argomento la lunghezza iniziale dello slice (che è in realtà
	// un puntatore all'array sottostante) e come terzo la lunghezza massima dello slice
	exposed := make([]domain.Tool, 0, len(tools))

	// Modifica al ciclo for, anzichè iterare di nuovo sulla lista completa di tools, andiamo a ragionare su
	// quella già filtrata dalle goroutines, quindi l'array di results
	for _, r := range results {
		if !r.decision.Exposable() {
			continue
		}
		approved[r.tool.Name] = r.fp
		exposed = append(exposed, r.tool)
	}

	s.Registry.Replace(approved)
	return exposed, nil
}

func (s *Service) evaluate(ctx context.Context, t domain.Tool) evalResult {
	// Ora t.Fingerprint() restituisce sia il fingerprint che un errore
	fp, err := t.Fingerprint()
	if err != nil {
		s.Log.Warn("tool denied", "tool", t.Name, "reason", "fingerprint_error", "error", err)
		return evalResult{tool: t, decision: domain.Deny} // fp vuoto, non esposto
	}
	// Inseriamo una closure deny, questa concentra tutti i percorsi di fallimento in un unico punto
	//NOTE: Ricordiamo che una closure è una funzione anonima che sfrutta variabili con uno scope esterno a questa, tramite riferimento
	deny := func(reason string, err error) evalResult {
		s.Log.Warn("tool denied", "tool", t.Name, "reason", reason, "error", err)
		//TODO: Da rivedere il record per la policy di audit con reason e versione del detector
		return evalResult{tool: t, fp: fp, decision: domain.Deny}
	}
	key := CacheKey{Fingerprint: fp, DetectorVersion: s.Detector.Version()}
	v, hit := s.Cache.Get(ctx, key) // in questo modo evitiamo il fenomento di shadowing di v
	detectorFailed := false
	if !hit {
		dctx, cancel := context.WithTimeout(ctx, s.detectTimeout)
		var err error
		//WARN: Attenzione all'operatore := si tratta di dichiarazione e assegnazione
		// in questo caso bisogna usare solo quello di dichiarazione =
		v, err = s.Detector.Classify(dctx, t)
		cancel()
		switch {
		case err == nil:
			if v.DetectorVersion == key.DetectorVersion {
				s.Cache.Put(ctx, key, v)
			} else {
				s.Log.Warn("detector version changed during classification: verdict not cached",
					"tool", t.Name, "key_version", key.DetectorVersion, "verdict_version", v.DetectorVersion)
			}
		case ctx.Err() != nil:
			// il chiamante ha annullato, non serve ricorrere alla policy
			return deny("canceled", ctx.Err())
		default:
			reason := detectorFailureReason(err)
			s.Log.Warn("detector failed: UNKNOWN verdict forwarded to policy",
				"tool", t.Name, "reason", reason, "error", err)
			v = domain.UnknownVerdict(reason) // mai in cache
			detectorFailed = true
		}
	}
	// NUOVO: timeout anche sulla policy
	pctx, pcancel := context.WithTimeout(ctx, s.policyTimeout)
	out, err := s.Policy.Decide(pctx, t, v)
	pcancel()
	if err != nil {
		return deny("policy error", err)
	}
	// NUOVO: controllo incrociato dell'impronta (contratto §6 punto 5)
	if out.Fingerprint != fp {
		return deny("fingerprint_mismatch", fmt.Errorf("local %q, policy %q", fp, out.Fingerprint))
	}
	// NUOVO: difesa a strati. Con un verdetto sintetico, un Allow è un errore della policy.
	if detectorFailed && out.Decision.Exposable() {
		return deny("policy_allowed_unknown_verdict", nil)
	}

	s.Log.Info("tool evaluated", "tool", t.Name, "decision", out.Decision,
		"policy_id", out.PolicyID, "policy_version", out.PolicyVersion,
		"approval_id", out.ApprovalID, "audit_event_id", out.AuditEventID)
	return evalResult{tool: t, fp: fp, decision: out.Decision}

}

// Funzione di classificazione dell'errore
func detectorFailureReason(err error) string {
	switch {
	case errors.Is(err, context.DeadlineExceeded):
		return ReasonDetectorTimeout
	case errors.Is(err, ErrDetectorUnavailable):
		return ReasonDetectorUnavailable
	case errors.Is(err, ErrDetectorInvalidResponse):
		return ReasonDetectorInvalidResponse
	default:
		return ReasonDetectorError
	}
}
