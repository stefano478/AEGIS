package mediation

import (
	"context"
	"errors"
	"fmt"
	"log/slog" // libreria per log facilmente leggibilie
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
	detectTimeOut time.Duration
}

// New rifiuta le dipendenze mancanti, in modo da fallire direttamente all'avvio, invece che in produzione
// Al livello strutturale si tratta di un costruttore, da notare che il metodo
// dovrebbe ritornare un puntatore allo struct Service, tuttavia in caso di
// dipendenza mancante, abbiamo come valore di ritorno un puntatore nullo
// inoltre inserire la tupla puntatore, errore, ci permette di capire al volo
// che se l'errore è diverso da nil, allora anche il puntatore restituito
// sarà nil
func New(d Deps, detectTimeOut time.Duration) (*Service, error) {
	//NOTE: La validazione diretta dei campi risulta più efficiente rispetto all'utilizzo di reflect
	if d.Backend == nil || d.Detector == nil || d.Policy == nil || d.Cache == nil || d.Audit == nil || d.Registry == nil || d.Log == nil {
		return nil, errors.New("mediation: Missing dependency")
	} // La presenza di due if sequenziali aumenta l'idiomacità
	if detectTimeOut <= 0 {
		return nil, errors.New("mediation: Timeout must be positive")
	}
	return &Service{Deps: d, detectTimeOut: detectTimeOut}, nil
}

// DiscoverTools implementa il flusso A (orchestrazione dei passi dal 3 al 10, vedi note per chiarimenti)
// Primo passo: propagazione del contesto fino alla funzione di service agganciata all'interfaccia Backend
// in questo modo riceviamo la lista di tools passando come argomento il contesto attuale
func (s *Service) DiscoverTools(ctx context.Context) ([]domain.Tool, error) {
	tools, err := s.Backend.ListTools(ctx)
	if err != nil {
		return nil, fmt.Errorf("discovery: %w", err) // niente lista parziale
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

	//TODO: classificazione in parallelo
	// In questa sezione il ciclo lavora sull'intera lista di tools che abbiamo a disposizione e utilizziamo la funzione
	// evaluate per decidere se inserire il tool nella mappa approved o nello slice exposed
	for _, t := range tools {
		d := s.evaluate(ctx, t)
		if !d.Exposable() {
			continue
		}
		approved[t.Name] = t.Fingerprint()
		exposed = append(exposed, t)
	}
	s.Registry.Replace(approved)
	return exposed, nil
}

// EVALUATE: ogni errore dei collaboratori diventa Deny
func (s *Service) evaluate(ctx context.Context, t domain.Tool) domain.Decision {
	key := CacheKey{Fingerprint: t.Fingerprint(), DetectorVersion: s.Detector.Version()}

	v, hit := s.Cache.Get(ctx, key)
	if !hit {
		dctx, cancel := context.WithTimeout(ctx, s.detectTimeOut)
		defer cancel()

		var err error
		v, err := s.Detector.Classify(dctx, t)
		if err != nil {
			//TODO: log + audit da NON METTERE in cache
			return domain.Deny
		}
		s.Cache.Put(ctx, key, v)
	}

	d, err := s.Policy.Decide(ctx, t, v)
	if err != nil {
		return domain.Deny
	}
	//TODO: s.Audit.Record
	return d
}
