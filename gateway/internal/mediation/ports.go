package mediation

import (
	"context"
	"errors"

	"github.com/stefano478/AEGIS/gateway/internal/domain"
)

// BACKEND: diventa la sorgente del tool
type Backend interface {
	ListTools(ctx context.Context) ([]domain.Tool, error)
	//TODO: Qui sta da implementare la parte del FLUSSO B
}

// DETECTOR: classifica un tool. Version entra nella chiave di cache
type Detector interface {
	Classify(ctx context.Context, t domain.Tool) (domain.Verdict, error)
	Version() string
}

// Errori che un adapter Detector può avvolgere con %w per far distinguere la causa.
var (
	ErrDetectorUnavailable     = errors.New("detector unavailable")      // es. HTTP 503
	ErrDetectorInvalidResponse = errors.New("detector invalid response") // risposta che viola il contratto
)

// Reason code del verdetto sintetico (contratto §4.3).
const (
	ReasonDetectorTimeout         = "detector_timeout"
	ReasonDetectorUnavailable     = "detector_unavailable"
	ReasonDetectorInvalidResponse = "detector_invalid_response"
	ReasonDetectorError           = "detector_error"
)

// POLICYENGINE: trasforma il verdetto in una decisione
type PolicyEngine interface {
	Decide(ctx context.Context, t domain.Tool, v domain.Verdict) (domain.PolicyOutcome, error)
}

// CACHEKEY: impronta + versione del detector
type CacheKey struct {
	Fingerprint     domain.Fingerprint
	DetectorVersion string
}

// CACHE: Memorizza i verdetti, non le decisioni
type Cache interface {
	Get(ctx context.Context, k CacheKey) (domain.Verdict, bool)
	Put(ctx context.Context, k CacheKey, v domain.Verdict)
}

// AUDITSINK: registra ciò che accade per la tracciabilità
type AuditSink interface {
	Record(ctx context.Context, e AuditEvent)
}

// TODO: Definire la natura di AuditEvent come tipo strutturato
type AuditEvent struct {
	// Da definire
}
