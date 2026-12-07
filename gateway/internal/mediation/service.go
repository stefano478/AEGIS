package mediation

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"time"

	"github.com/stefano478/AEGIS/gateway/internal/domain"
)

type Deps struct {
	Backend Backend
	Detector Detector
	Policy PolicyEngine
	Cache Cache
	Audit AuditSink
	Registry *Registry
	Log *slog.Logger
}

type Service struct {
	Deps
	detectTimeOut time.Duration
}

// New rifiuta le dipendenze mancanti, in modo da fallire direttamente all'avvio, invece che in produzione
func New(d Deps, detectTimeOut time.Duration) (*Service, error) {
	//NOTE: La validazione diretta dei campi risulta più efficiente rispetto all'utilizzo di reflect
	if (d.Backend == nil || d.Detector == nil || d.Policy == nil || d.Cache == nil || d.Audit == nil || d.Registry == nil || d.Log == nil) {
		return nil, errors.New("mediation: Missing dependency")
	}
	return &Service{Deps: d, detectTimeOut: detectTimeOut}, nil
}

//DiscoverTools implementa il flusso A (orchestrazione dei passi dal 3 al 10, vedi note per chiarimenti)
func (s *Service) DiscoverTools(ctx context.Context) ([]domain.Tool, error) {
	tools, err := s.Backend.ListTools(ctx)
	if err != nil {
		return nil, fmt.Errorf("discovery: %w", err) // niente lista parziale
	}

	approved := make(map[string]domain.Fingerprint, len(tools))
	exposed := make([]domain.Tool, 0, len(tools))

	//TODO: classificazione in parallelo
	for _, t := range tools {
		d := s.
	}
}

//EVALUATE: ogni errore dei collaboratori diventa Deny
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

}
