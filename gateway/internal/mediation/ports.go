package mediation

import (
	"context"
	"errors"
	"time"

	"github.com/stefano478/AEGIS/gateway/internal/domain"
)

// BACKEND: sorgente del catalogo corrente dei tool.
// L'esecuzione vera di tools/call resta in mcpadapter.Forwarder così mediation non
// dipende da mcp.CallToolResult né da json.RawMessage.
type Backend interface {
	ListTools(ctx context.Context) ([]domain.Tool, error)
}

// DETECTOR: classifica un tool. Version entra nella chiave di cache.
type Detector interface {
	Classify(ctx context.Context, t domain.Tool) (domain.Verdict, error)
	Version() string
}

// Errori sentinella che gli adapter e il bridge possono controllare con errors.Is.
var (
	ErrDetectorUnavailable        = errors.New("detector unavailable")
	ErrDetectorInvalidResponse    = errors.New("detector invalid response")
	ErrDetectorRefresh            = errors.New("detector version refresh failed")
	ErrDetectorVersionUnverified  = errors.New("detector version is not verified")
	ErrDetectorAuthorizationStale = errors.New("detector verification changed before admission")

	// Flusso B
	ErrToolBlocked     = errors.New("tool blocked")
	ErrNotInRegistry   = errors.New("tool not approved in registry")
	ErrToolRemoved     = errors.New("tool no longer present on backend")
	ErrRugPullDetected = errors.New("tool fingerprint changed (rug pull)")
	ErrBackendMismatch = errors.New("tool backend differs from approved entry")
	ErrDuplicateLive   = errors.New("duplicate tool name returned by backend")
	ErrCatalogStale    = errors.New("discovery invalidated by concurrent revocation")
	ErrAuditFailed     = errors.New("audit persistence failed")
)

// Reason code del verdetto sintetico (contratto §4.3) e degli eventi di Flusso B.
const (
	ReasonDetectorTimeout            = "detector_timeout"
	ReasonDetectorUnavailable        = "detector_unavailable"
	ReasonDetectorInvalidResponse    = "detector_invalid_response"
	ReasonDetectorError              = "detector_error"
	ReasonDetectorVersionUnverified  = "detector_version_unverified"
	ReasonDetectorAuthorizationStale = "detector_authorization_stale"

	ReasonNotInRegistry   = "not_in_registry"
	ReasonToolRemoved     = "tool_removed"
	ReasonRugPullDetected = "rug_pull_detected"
	ReasonBackendMismatch = "backend_mismatch"
	ReasonDuplicateLive   = "duplicate_tool_name"
	ReasonBackendError    = "backend_list_error"
	ReasonFingerprintErr  = "fingerprint_error"
	ReasonInvalidName     = "invalid_tool_name"
	ReasonAuthorized      = "authorized"
	ReasonExecutedOK      = "executed_ok"
	ReasonToolIsError     = "tool_returned_error"
	ReasonForwardError    = "forward_error"
	ReasonEmptyResult     = "empty_backend_result"
)

type PolicyEngine interface {
	Decide(ctx context.Context, t domain.Tool, v domain.Verdict) (domain.PolicyOutcome, error)
}

type CacheKey struct {
	Fingerprint     domain.Fingerprint
	DetectorVersion string
}

type Cache interface {
	Get(ctx context.Context, k CacheKey) (domain.Verdict, bool)
	Put(ctx context.Context, k CacheKey, v domain.Verdict)
}

// CallMeta trasporta i metadati di una richiesta tools/call senza payload grezzi.
// ClientName/ClientVersion sono autodichiarati dall'host (NON autenticati).
type CallMeta struct {
	RequestID       string
	ProtocolVersion string
	ClientName      string
	ClientVersion   string
	ArgsSHA256      string // "sha256:<hex>", vuoto se non ci sono argomenti
	ArgsBytes       int
}

type AuditEventType string

const (
	AuditDiscoveryEvaluated AuditEventType = "discovery_evaluated"
	AuditDiscoveryDenied    AuditEventType = "discovery_denied"
	AuditCallAllowed        AuditEventType = "call_allowed"
	AuditCallDenied         AuditEventType = "call_denied"
	AuditCallOutcome        AuditEventType = "call_outcome"
)

// AuditEvent è l'evento strutturato persistito dal gateway.
// Solo tipi primitivi sicuri per json.Marshal (niente any, niente float64 NaN).
type AuditEvent struct {
	Timestamp           time.Time          `json:"timestamp"`
	EventType           AuditEventType     `json:"event_type"`
	RequestID           string             `json:"request_id,omitempty"`
	ProtocolVersion     string             `json:"protocol_version,omitempty"`
	ClientName          string             `json:"client_name,omitempty"`
	ClientVersion       string             `json:"client_version,omitempty"`
	Backend             string             `json:"backend,omitempty"`
	Tool                string             `json:"tool,omitempty"`
	Decision            string             `json:"decision,omitempty"`
	Reason              string             `json:"reason,omitempty"`
	ExpectedFingerprint domain.Fingerprint `json:"expected_fingerprint,omitempty"`
	ObservedFingerprint domain.Fingerprint `json:"observed_fingerprint,omitempty"`
	ArgsSHA256          string             `json:"args_sha256,omitempty"`
	ArgsBytes           int                `json:"args_bytes,omitempty"`
	DetectorVersion     string             `json:"detector_version,omitempty"`
	PolicyID            string             `json:"policy_id,omitempty"`
	PolicyVersion       string             `json:"policy_version,omitempty"`
	ApprovalID          string             `json:"approval_id,omitempty"`
	PolicyAuditEventID  string             `json:"policy_audit_event_id,omitempty"`
	DurationMs          int64              `json:"duration_ms,omitempty"`
	Error               string             `json:"error,omitempty"`
}

// AuditSink persiste gli eventi di tracciabilità. Restituisce errore se la scrittura
// fallisce così che il chiamante possa bloccare in fail-closed (es. call_allowed).
type AuditSink interface {
	Record(ctx context.Context, e AuditEvent) error
}
