// Package policyadapter implementa la porta mediation.PolicyEngine parlando HTTP con
// l'Evaluator (contratto v1 §4): POST /v1/evaluate.
//
// L'Evaluator è il punto in cui il verdetto del detector diventa una DECISIONE
// (ALLOW / QUARANTINE / DENY), e in cui ogni decisione viene scritta nell'audit PRIMA
// di rispondere. Per questo la regola di questo adapter è ancora più severa di quella del
// Detector: in caso di QUALSIASI dubbio restituisce un errore e un PolicyOutcome vuoto,
// il cui zero value è Deny. Non esiste un percorso che produca Allow da una risposta
// incompleta, ambigua o inattesa.
package policyadapter

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"

	"github.com/stefano478/AEGIS/gateway/internal/adapter/wire"
	"github.com/stefano478/AEGIS/gateway/internal/domain"
	"github.com/stefano478/AEGIS/gateway/internal/mediation"
)

const (
	maxResponseBytes = 1 << 20 // come per il Detector: una risposta valida pesa < 1 KiB
	maxIDLen         = 128     // tetto di sanità per id e versioni ricevuti dal servizio

	// Valori attesi dal contratto §4.2. Una policy diversa da quella attesa viene negata
	// (§6 punto 4): se Rinaldi pubblica una nuova versione di Rego, il gateway se ne
	// accorge e non si fida finché non viene aggiornata la configurazione.
	defaultPolicyID      = "aegis.tool_access"
	defaultPolicyVersion = "1"

	defaultIdleConns = 16
)

// Config raccoglie i parametri dell'adapter. Valori a zero = default.
type Config struct {
	BaseURL               string // es. "http://evaluator:8001"
	ExpectedPolicyID      string
	ExpectedPolicyVersion string
	MaxIdleConnsPerHost   int
}

// Client implementa mediation.PolicyEngine. Non ha stato mutabile: è sicuro da usare
// da più goroutine (DiscoverTools lo chiama in parallelo).
type Client struct {
	baseURL       string
	policyID      string
	policyVersion string
	http          *http.Client
}

// Verifica a compile-time che *Client rispetti la porta.
var _ mediation.PolicyEngine = (*Client)(nil)

// New crea il client. A differenza del Detector NON contatta il servizio all'avvio:
// il contratto non prevede un endpoint di versione per l'Evaluator, e un Evaluator
// irraggiungibile produce comunque un rifiuto sicuro a ogni valutazione.
func New(cfg Config) (*Client, error) {
	u, err := url.Parse(cfg.BaseURL)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
		return nil, fmt.Errorf("policy: invalid base URL %q", cfg.BaseURL)
	}
	id, ver := cfg.ExpectedPolicyID, cfg.ExpectedPolicyVersion
	if id == "" {
		id = defaultPolicyID
	}
	if ver == "" {
		ver = defaultPolicyVersion
	}
	idle := cfg.MaxIdleConnsPerHost
	if idle <= 0 {
		idle = defaultIdleConns
	}

	tr := http.DefaultTransport.(*http.Transport).Clone()
	tr.MaxIdleConnsPerHost = idle

	return &Client{
		baseURL:       strings.TrimRight(cfg.BaseURL, "/"),
		policyID:      id,
		policyVersion: ver,
		http: &http.Client{
			Transport: tr, // niente Client.Timeout: la scadenza arriva dal context (pctx di evaluate)
			// Nessun redirect: un servizio interno non ne ha motivo.
			CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
		},
	}, nil
}

// Decide implementa mediation.PolicyEngine.
//
// Niente retry: ogni chiamata a /v1/evaluate scrive un evento di audit, e un retry
// automatico produrrebbe eventi duplicati e consumerebbe il budget di tempo (3 s, §7).
// Un errore è sempre un rifiuto del tool.
func (c *Client) Decide(ctx context.Context, t domain.Tool, v domain.Verdict) (domain.PolicyOutcome, error) {
	payload, err := json.Marshal(evaluateRequest{
		SchemaVersion: wire.SchemaVersion,
		Descriptor:    wire.DescriptorFromTool(t),
		Verdict:       wire.VerdictFromDomain(v),
	})
	if err != nil {
		// Succede, per esempio, con uno score NaN: json.Marshal lo rifiuta.
		return domain.PolicyOutcome{}, fmt.Errorf("policy: encode request: %w", err)
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.baseURL+"/v1/evaluate", bytes.NewReader(payload))
	if err != nil {
		return domain.PolicyOutcome{}, fmt.Errorf("policy: build request: %w", err)
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json")

	resp, err := c.http.Do(req)
	if err != nil {
		// %w conserva la catena: errors.Is(err, context.DeadlineExceeded) resta vero.
		return domain.PolicyOutcome{}, fmt.Errorf("policy: request failed: %w", err)
	}
	defer resp.Body.Close()

	body, err := io.ReadAll(io.LimitReader(resp.Body, maxResponseBytes+1))
	if err != nil {
		return domain.PolicyOutcome{}, fmt.Errorf("policy: reading body: %w", err)
	}
	if len(body) > maxResponseBytes {
		return domain.PolicyOutcome{}, fmt.Errorf("policy: body larger than %d bytes", maxResponseBytes)
	}

	// Contratto §4.4: 422 fingerprint_error, 503 audit_persistence_error, 400 bad_request,
	// 500 internal_error. Per il gateway sono tutti lo stesso esito (rifiuto): l'error_code
	// serve solo a capire dai log che cosa è successo.
	if resp.StatusCode != http.StatusOK {
		return domain.PolicyOutcome{}, fmt.Errorf("policy: HTTP %d error_code=%q", resp.StatusCode, errorCode(body))
	}

	var r evaluateResponse
	if err := decodeJSON(body, &r); err != nil {
		return domain.PolicyOutcome{}, fmt.Errorf("policy: invalid response: %w", err)
	}
	out, err := r.toOutcome(c.policyID, c.policyVersion)
	if err != nil {
		return domain.PolicyOutcome{}, fmt.Errorf("policy: invalid response: %w", err)
	}
	return out, nil
}

// --- Tipi del filo (privati) ---

type evaluateRequest struct {
	SchemaVersion int             `json:"schema_version"`
	Descriptor    wire.Descriptor `json:"descriptor"`
	Verdict       wire.Verdict    `json:"verdict"`
}

// evaluateResponse usa puntatori per distinguere "assente/null" da "valore zero".
// Esempio: un decision assente non deve diventare "" né, peggio, un valore ammesso.
type evaluateResponse struct {
	SchemaVersion  *int    `json:"schema_version"`
	Decision       *string `json:"decision"`
	PolicyID       *string `json:"policy_id"`
	PolicyVersion  *string `json:"policy_version"`
	Fingerprint    *string `json:"fingerprint"`
	ApprovalID     *string `json:"approval_id"`     // nullable
	ApprovalStatus *string `json:"approval_status"` // nullable: "pending" | "active"
	AuditEventID   *string `json:"audit_event_id"`
}

// toOutcome valida tutto ciò che il contratto §4.2 e §6 impone, poi costruisce l'outcome.
func (r evaluateResponse) toOutcome(wantPolicyID, wantPolicyVersion string) (domain.PolicyOutcome, error) {
	if r.SchemaVersion == nil || *r.SchemaVersion != wire.SchemaVersion {
		return domain.PolicyOutcome{}, errors.New("missing or unsupported schema_version")
	}
	if r.Decision == nil {
		return domain.PolicyOutcome{}, errors.New("missing decision")
	}
	decision, ok := domain.ParseDecision(*r.Decision) // conversione esatta, default sicuro (G5)
	if !ok {
		return domain.PolicyOutcome{}, fmt.Errorf("unknown decision %q", *r.Decision)
	}

	if r.PolicyID == nil || *r.PolicyID != wantPolicyID {
		return domain.PolicyOutcome{}, errors.New("unexpected or missing policy_id")
	}
	if r.PolicyVersion == nil || *r.PolicyVersion != wantPolicyVersion {
		return domain.PolicyOutcome{}, errors.New("unexpected or missing policy_version")
	}
	if r.Fingerprint == nil || !validFingerprint(*r.Fingerprint) {
		return domain.PolicyOutcome{}, errors.New("missing or malformed fingerprint")
	}
	// Il 200 deve significare "audit già persistito" (§4.2): senza l'id dell'evento
	// quella garanzia non è dimostrata, quindi la risposta non è accettabile.
	if r.AuditEventID == nil || *r.AuditEventID == "" || len(*r.AuditEventID) > maxIDLen {
		return domain.PolicyOutcome{}, errors.New("missing or invalid audit_event_id")
	}

	out := domain.PolicyOutcome{
		Decision:      decision,
		PolicyID:      *r.PolicyID,
		PolicyVersion: *r.PolicyVersion,
		Fingerprint:   domain.Fingerprint(*r.Fingerprint),
		AuditEventID:  *r.AuditEventID,
	}
	if r.ApprovalID != nil {
		if *r.ApprovalID == "" || len(*r.ApprovalID) > maxIDLen {
			return domain.PolicyOutcome{}, errors.New("invalid approval_id")
		}
		out.ApprovalID = *r.ApprovalID
	}
	if r.ApprovalStatus != nil {
		if *r.ApprovalStatus != "pending" && *r.ApprovalStatus != "active" {
			return domain.PolicyOutcome{}, fmt.Errorf("invalid approval_status %q", *r.ApprovalStatus)
		}
		out.ApprovalStatus = *r.ApprovalStatus
	}
	return out, nil
}

// validFingerprint controlla il formato del contratto §2.2: "sha256:" + 64 hex minuscoli.
// Qui si verifica solo la FORMA: il confronto con l'impronta calcolata in locale lo fa
// evaluate (fingerprint_mismatch).
func validFingerprint(s string) bool {
	const prefix = "sha256:"
	if len(s) != len(prefix)+64 || !strings.HasPrefix(s, prefix) {
		return false
	}
	for _, r := range s[len(prefix):] {
		if !(r >= '0' && r <= '9' || r >= 'a' && r <= 'f') {
			return false
		}
	}
	return true
}

// decodeJSON decodifica UN SOLO valore JSON e rifiuta i dati residui. I campi sconosciuti
// sono tollerati (contratto §8). Duplicata dall'adapter del Detector: con un terzo adapter
// varrebbe la pena estrarla in un pacchetto condiviso.
func decodeJSON(body []byte, v any) error {
	dec := json.NewDecoder(bytes.NewReader(body))
	if err := dec.Decode(v); err != nil {
		return err
	}
	if _, err := dec.Token(); err != io.EOF {
		return errors.New("trailing data after JSON value")
	}
	return nil
}

// errorCode estrae error_code dal corpo di un errore, troncato: il messaggio libero
// arriva da un servizio esterno e non va riversato nei log.
func errorCode(body []byte) string {
	var e struct {
		ErrorCode string `json:"error_code"`
	}
	if json.Unmarshal(body, &e) != nil {
		return ""
	}
	if len(e.ErrorCode) > 64 {
		return e.ErrorCode[:64]
	}
	return e.ErrorCode
}
