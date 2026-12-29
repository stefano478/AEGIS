package mediation

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"sync"
	"time"

	"github.com/stefano478/AEGIS/gateway/internal/domain"
)

const (
	// Tempo massimo concesso per la persistenza di un singolo evento di audit:
	// evita che un sink lento o bloccato trattenga indefinitamente una goroutine.
	auditWriteTimeout = 2 * time.Second

	// Reason code interni del servizio (non esposti come contratto esterno in ports.go).
	reasonCanceled             = "canceled"
	reasonPolicyError          = "policy_error"
	reasonFingerprintMismatch  = "fingerprint_mismatch"
	reasonPolicyAllowedUnknown = "policy_allowed_unknown_verdict"
	reasonCatalogStale         = "catalog_stale"
	reasonDiscoveryFailed      = "discovery_failed"
)

// Deps raccoglie tutte le porte (Clean Architecture / dependency injection) su cui
// opera Service. Ogni dipendenza è sostituibile con mock/stub nei test unitari.
type Deps struct {
	Backend  Backend
	Detector Detector
	Policy   PolicyEngine
	Cache    Cache
	Audit    AuditSink
	Registry *Registry
	Log      *slog.Logger
}

// Service orchestra la mediazione completa di AEGIS:
//   - Flusso A (DiscoverTools): discovery, esclusione collisioni, classificazione
//     parallela, policy OPA/Rego, audit e sostituzione atomica del Registry;
//   - Flusso B (AuthorizeCall / RecordCallOutcome): verifica sul Registry, re-fetch
//     live, rilevamento rug pull tramite fingerprint, revoca immediata e audit.
type Service struct {
	Deps
	detectTimeout  time.Duration
	policyTimeout  time.Duration
	verifyTimeout  time.Duration
	maxConcurrency int

	// discoverMu serializza le esecuzioni di DiscoverTools: impedisce che una
	// discovery partita prima ma più lenta sovrascriva lo snapshot di una più recente.
	discoverMu sync.Mutex
}

// evalResult trasporta l'esito interno di evaluate verso il punto di raccolta
// della barriera wg.Wait() senza condividere stato mutabile tra goroutine.
type evalResult struct {
	tool     domain.Tool
	fp       domain.Fingerprint
	decision domain.Decision
}

// New valida fail-fast tutte le dipendenze e i timeout all'avvio: evita di partire
// con un gateway mal configurato che fallirebbe silenziosamente a runtime
// (ad esempio policyTimeout == 0 farebbe scadere subito ogni chiamata OPA).
func New(
	d Deps,
	detectTimeout time.Duration,
	policyTimeout time.Duration,
	verifyTimeout time.Duration,
	maxConcurrency int,
) (*Service, error) {
	if d.Backend == nil || d.Detector == nil || d.Policy == nil ||
		d.Cache == nil || d.Audit == nil || d.Registry == nil || d.Log == nil {
		return nil, errors.New("mediation: missing dependency")
	}
	if detectTimeout <= 0 {
		return nil, errors.New("mediation: detectTimeout must be positive")
	}
	if policyTimeout <= 0 {
		return nil, errors.New("mediation: policyTimeout must be positive")
	}
	if verifyTimeout <= 0 {
		return nil, errors.New("mediation: verifyTimeout must be positive")
	}
	if maxConcurrency <= 0 {
		return nil, errors.New("mediation: maxConcurrency must be greater than zero")
	}
	return &Service{
		Deps:           d,
		detectTimeout:  detectTimeout,
		policyTimeout:  policyTimeout,
		verifyTimeout:  verifyTimeout,
		maxConcurrency: maxConcurrency,
	}, nil
}

// DiscoverTools implementa il Flusso A:
//  1. acquisisce discoverMu e cattura baseEpoch PRIMA di interrogare il backend;
//  2. scarica il catalogo corrente, esclude eventuali nomi duplicati (scrivendo un
//     evento discovery_denied con ReasonDuplicateLive per ognuno) e prosegue con gli altri;
//  3. valuta i tool univoci in parallelo (fork-join limitato da un semaforo di
//     capacità maxConcurrency);
//  4. se ctx è stato annullato, abortisce senza toccare il Registry;
//  5. sostituisce in blocco il Registry tramite Replace(approved, baseEpoch): se nel
//     frattempo è avvenuta una revoca (rug pull in Flusso B), Replace restituisce false
//     e la discovery fallisce in modo fail-closed senza resuscitare tool compromessi.
func (s *Service) DiscoverTools(ctx context.Context) ([]domain.Tool, error) {
	s.discoverMu.Lock()
	defer s.discoverMu.Unlock()

	if err := ctx.Err(); err != nil {
		return nil, fmt.Errorf("discovery canceled: %w", err)
	}

	// Epoca letta PRIMA del ListTools: qualunque Revoke avvenuta da qui in poi
	// invaliderà questo snapshot al momento di Replace.
	baseEpoch := s.Registry.Epoch()

	tools, err := s.Backend.ListTools(ctx)
	if err != nil {
		return nil, fmt.Errorf("discovery: %w", err) // nessuna lista parziale
	}
	if err := ctx.Err(); err != nil {
		return nil, fmt.Errorf("discovery canceled: %w", err)
	}

	// Difesa in profondità: esclude solo i tool in collisione così che un backend
	// malevolo non possa oscurare il resto del catalogo.
	counts := make(map[string]int, len(tools))
	for _, t := range tools {
		counts[t.Name]++
	}
	unique := make([]domain.Tool, 0, len(tools))
	for _, t := range tools {
		if counts[t.Name] > 1 {
			fp, fpErr := t.Fingerprint()
			if fpErr != nil {
				fp = ""
			}
			cause := fmt.Errorf("%w: %d occurrences", ErrDuplicateLive, counts[t.Name])
			s.Log.Warn("tool denied",
				"tool", t.Name,
				"backend", t.Backend,
				"reason", ReasonDuplicateLive,
				"occurrences", counts[t.Name],
				"error", cause,
			)
			s.recordDiscoveryDenied(ctx, t, "", "", fp, nil, ReasonDuplicateLive, cause)
			continue
		}
		unique = append(unique, t)
	}

	// Semaforo contatore (struct{} occupa 0 byte) per limitare la concorrenza
	// verso il detector ML e il policy engine.
	sem := make(chan struct{}, s.maxConcurrency)
	results := make([]evalResult, len(unique))

	var wg sync.WaitGroup
loop:
	for i, t := range unique {
		if ctx.Err() != nil {
			break loop
		}

		// Acquisizione dello slot rispettando la cancellazione del context.
		select {
		case sem <- struct{}{}:
		case <-ctx.Done():
			break loop
		}

		// wg.Go (Go 1.25+) gestisce internamente Add/Done garantendo il rilascio
		// anche in caso di uscite anticipate.
		wg.Go(func() {
			defer func() { <-sem }()
			results[i] = s.evaluate(ctx, t)
		})
	}
	wg.Wait()

	// Se la discovery è stata annullata a metà, non aggiornare mai il Registry
	// con uno snapshot incompleto.
	if err := ctx.Err(); err != nil {
		return nil, fmt.Errorf("discovery canceled: %w", err)
	}

	// Preallocazione con capacità massima nota (al più tutti i tool univoci).
	approved := make(map[string]RegistryEntry, len(unique))
	exposed := make([]domain.Tool, 0, len(unique))

	for _, r := range results {
		if !r.decision.Exposable() {
			continue
		}
		approved[r.tool.Name] = RegistryEntry{
			Backend:     r.tool.Backend,
			Fingerprint: r.fp,
		}
		exposed = append(exposed, r.tool)
	}

	// Firma aggiornata di Registry.Replace: controlla baseEpoch e copia la mappa.
	if !s.Registry.Replace(approved, baseEpoch) {
		return nil, fmt.Errorf("discovery: %w", ErrCatalogStale)
	}
	return exposed, nil
}

// evaluate esegue fingerprint, lookup cache, classificazione ML, chiamata OPA/Rego,
// verifiche incrociate e audit per un singolo tool durante il Flusso A.
func (s *Service) evaluate(ctx context.Context, t domain.Tool) evalResult {
	fp, err := t.Fingerprint()
	if err != nil {
		s.Log.Warn("tool denied", "tool", t.Name, "backend", t.Backend, "reason", ReasonFingerprintErr, "error", err)
		s.recordDiscoveryDenied(ctx, t, "", "", "", nil, ReasonFingerprintErr, err)
		return evalResult{tool: t, decision: domain.Deny}
	}

	// Closure locale per concentrare log e audit dei percorsi di rifiuto.
	deny := func(reason, detVer string, expectedFP, observedFP domain.Fingerprint, out *domain.PolicyOutcome, cause error) evalResult {
		s.Log.Warn("tool denied", "tool", t.Name, "backend", t.Backend, "reason", reason, "error", cause)
		s.recordDiscoveryDenied(ctx, t, detVer, expectedFP, observedFP, out, reason, cause)
		return evalResult{tool: t, fp: fp, decision: domain.Deny}
	}

	key := CacheKey{Fingerprint: fp, DetectorVersion: s.Detector.Version()}
	v, hit := s.Cache.Get(ctx, key)
	detectorFailed := false
	if !hit {
		dctx, cancel := context.WithTimeout(ctx, s.detectTimeout)
		var classifyErr error
		v, classifyErr = s.Detector.Classify(dctx, t)
		cancel()

		switch {
		case classifyErr == nil:
			// Se la versione del detector è cambiata durante Classify, non inquiniamo
			// la cache sotto la vecchia chiave.
			if v.DetectorVersion == key.DetectorVersion {
				s.Cache.Put(ctx, key, v)
			} else {
				s.Log.Warn("detector version changed during classification: verdict not cached",
					"tool", t.Name, "key_version", key.DetectorVersion, "verdict_version", v.DetectorVersion)
			}
		case ctx.Err() != nil:
			// Cancellazione del chiamante (distinta dal timeout interno dctx):
			// inutile invocare la policy.
			return deny(reasonCanceled, "", "", fp, nil, ctx.Err())
		default:
			reason := detectorFailureReason(classifyErr)
			s.Log.Warn("detector failed: UNKNOWN verdict forwarded to policy",
				"tool", t.Name, "reason", reason, "error", classifyErr)
			v = domain.UnknownVerdict(reason) // mai salvato in cache
			detectorFailed = true
		}
	}

	pctx, pcancel := context.WithTimeout(ctx, s.policyTimeout)
	out, err := s.Policy.Decide(pctx, t, v)
	pcancel()
	if err != nil {
		return deny(reasonPolicyError, v.DetectorVersion, "", fp, nil, err)
	}

	// Controllo incrociato dell'impronta (contratto §6 punto 5): rifiuta se l'Evaluator
	// ha firmato un descrittore diverso da quello calcolato in locale.
	if out.Fingerprint != fp {
		return deny(
			reasonFingerprintMismatch,
			v.DetectorVersion,
			fp,
			out.Fingerprint,
			&out,
			fmt.Errorf("local %q, policy %q", fp, out.Fingerprint),
		)
	}

	// Difesa a strati: un verdetto sintetico UNKNOWN non può mai diventare Allow.
	if detectorFailed && out.Decision.Exposable() {
		return deny(reasonPolicyAllowedUnknown, v.DetectorVersion, "", fp, &out, nil)
	}

	// Audit del risultato di valutazione:
	//   - per Allow usiamo ctx (fail-closed se la scrittura fallisce o ctx è annullato);
	//   - per Deny/Quarantine usiamo WithoutCancel per garantire la traccia su disco
	//     anche se l'host ha chiuso la connessione.
	evt := AuditEvent{
		Timestamp:           time.Now().UTC(),
		EventType:           AuditDiscoveryEvaluated,
		Backend:             t.Backend,
		Tool:                t.Name,
		Decision:            out.Decision.String(),
		ObservedFingerprint: fp,
		DetectorVersion:     v.DetectorVersion,
		PolicyID:            out.PolicyID,
		PolicyVersion:       out.PolicyVersion,
		ApprovalID:          out.ApprovalID,
		PolicyAuditEventID:  out.AuditEventID,
	}
	auditBaseCtx := ctx
	if !out.Decision.Exposable() {
		auditBaseCtx = context.WithoutCancel(ctx)
	}
	actx, acancel := context.WithTimeout(auditBaseCtx, auditWriteTimeout)
	auditErr := s.Audit.Record(actx, evt)
	acancel()
	if auditErr != nil {
		s.Log.Error("audit persistence failed after policy evaluation",
			"tool", t.Name, "backend", t.Backend, "decision", out.Decision, "error", auditErr)
		if out.Decision.Exposable() {
			return evalResult{tool: t, fp: fp, decision: domain.Deny}
		}
	}

	s.Log.Info("tool evaluated",
		"tool", t.Name,
		"backend", t.Backend,
		"decision", out.Decision,
		"policy_id", out.PolicyID,
		"policy_version", out.PolicyVersion,
		"approval_id", out.ApprovalID,
		"audit_event_id", out.AuditEventID,
	)
	return evalResult{tool: t, fp: fp, decision: out.Decision}
}

// AuthorizeCall implementa la parte decisionale del Flusso B (mediazione completa):
//  1. verifica la presenza del tool nel Registry (allowlist dell'ultima discovery);
//  2. esegue un re-fetch live dal backend controllando unicità e provenienza;
//  3. ricalcola il fingerprint e lo confronta con quello approvato (rug pull check),
//     revocando immediatamente la voce in caso di discrepanza o rimozione;
//  4. ricontrolla il Registry per bloccare eventuali revoche/sostituzioni concorrenti
//     avvenute durante la round-trip verso il backend;
//  5. persiste obbligatoriamente AuditCallAllowed (fail-closed) prima di restituire
//     il tool approvato al chiamante per l'inoltro tramite Forwarder.
func (s *Service) AuthorizeCall(ctx context.Context, meta CallMeta, name string) (domain.Tool, error) {
	return s.AuthorizeCallWithDetectorCheck(ctx, meta, name, nil)
}

// AuthorizeCallWithDetectorCheck integra la verifica locale di Detection nel
// Flusso B. check deve eseguire solo operazioni in memoria.
func (s *Service) AuthorizeCallWithDetectorCheck(ctx context.Context, meta CallMeta, name string, check func() error) (domain.Tool, error) {
	denyDetector := func(entry RegistryEntry, liveFP domain.Fingerprint, err error) (domain.Tool, error) {
		s.recordCallDenied(ctx, meta, entry.Backend, name, entry.Fingerprint, liveFP, preconditionFailureReason(err), err)
		return domain.Tool{}, fmt.Errorf("%w: %w", ErrToolBlocked, err)
	}
	if name == "" {
		s.recordCallDenied(ctx, meta, "", name, "", "", ReasonInvalidName, nil)
		return domain.Tool{}, fmt.Errorf("%w: %s", ErrToolBlocked, ReasonInvalidName)
	}

	// 1) Controllo allowlist / registro.
	entry, ok := s.Registry.Lookup(name)
	if check != nil {
		if err := check(); err != nil {
			return denyDetector(entry, "", err)
		}
	}
	if !ok {
		s.recordCallDenied(ctx, meta, "", name, "", "", ReasonNotInRegistry, nil)
		return domain.Tool{}, fmt.Errorf("%w: %w", ErrToolBlocked, ErrNotInRegistry)
	}

	// 2) Re-fetch live dal backend con timeout dedicato. Un errore infrastrutturale
	// non revoca la voce (potrebbe essere transitorio), ma nega comunque la chiamata.
	vctx, cancel := context.WithTimeout(ctx, s.verifyTimeout)
	liveTools, err := s.Backend.ListTools(vctx)
	cancel()
	if err != nil {
		if check != nil {
			if checkErr := check(); checkErr != nil {
				return denyDetector(entry, "", errors.Join(checkErr, err))
			}
		}
		s.recordCallDenied(ctx, meta, entry.Backend, name, entry.Fingerprint, "", ReasonBackendError, err)
		return domain.Tool{}, fmt.Errorf("authorize backend list: %w", err)
	}

	var (
		live    domain.Tool
		matches int
	)
	for _, t := range liveTools {
		if t.Name == name {
			live = t
			matches++
		}
	}
	if matches == 0 {
		s.Registry.Revoke(name, entry.Fingerprint)
		s.recordCallDenied(ctx, meta, entry.Backend, name, entry.Fingerprint, "", ReasonToolRemoved, nil)
		return domain.Tool{}, fmt.Errorf("%w: %w", ErrToolBlocked, ErrToolRemoved)
	}
	if matches > 1 {
		s.Registry.Revoke(name, entry.Fingerprint)
		s.recordCallDenied(ctx, meta, entry.Backend, name, entry.Fingerprint, "", ReasonDuplicateLive, nil)
		return domain.Tool{}, fmt.Errorf("%w: %w", ErrToolBlocked, ErrDuplicateLive)
	}
	if live.Backend != entry.Backend {
		s.Registry.Revoke(name, entry.Fingerprint)
		s.recordCallDenied(ctx, meta, entry.Backend, name, entry.Fingerprint, "", ReasonBackendMismatch,
			fmt.Errorf("approved %q, live %q", entry.Backend, live.Backend))
		return domain.Tool{}, fmt.Errorf("%w: %w", ErrToolBlocked, ErrBackendMismatch)
	}

	// 3) Verifica dell'impronta corrente contro quella approvata (rilevamento rug pull).
	liveFP, err := live.Fingerprint()
	if err != nil {
		s.Registry.Revoke(name, entry.Fingerprint)
		s.recordCallDenied(ctx, meta, entry.Backend, name, entry.Fingerprint, "", ReasonFingerprintErr, err)
		return domain.Tool{}, fmt.Errorf("%w: %s: %w", ErrToolBlocked, ReasonFingerprintErr, err)
	}
	if liveFP != entry.Fingerprint {
		s.Registry.Revoke(name, entry.Fingerprint)
		s.recordCallDenied(ctx, meta, entry.Backend, name, entry.Fingerprint, liveFP, ReasonRugPullDetected, nil)
		return domain.Tool{}, fmt.Errorf("%w: %w", ErrToolBlocked, ErrRugPullDetected)
	}

	// 4) Ricontrollo anti-race: se durante ListTools il tool è stato revocato o
	// rimpiazzato da una diversa impronta, rifiutiamo fail-closed.
	cur, stillOK := s.Registry.Lookup(name)
	// Il ricontrollo del Registry è il punto di ammissione locale, a condizione
	// che la verifica iniziale sia ancora valida qui. La verifica copre così
	// tutta la lettura del catalogo e il confronto delle impronte. L'inoltro
	// dipende quindi dalla persistenza obbligatoria di call_allowed.
	if check != nil {
		if err := check(); err != nil {
			return denyDetector(entry, liveFP, err)
		}
	}
	if !stillOK {
		s.recordCallDenied(ctx, meta, entry.Backend, name, entry.Fingerprint, liveFP, ReasonNotInRegistry, nil)
		return domain.Tool{}, fmt.Errorf("%w: %w", ErrToolBlocked, ErrNotInRegistry)
	}
	if cur != entry {
		s.recordCallDenied(ctx, meta, entry.Backend, name, entry.Fingerprint, cur.Fingerprint, reasonCatalogStale, nil)
		return domain.Tool{}, fmt.Errorf("%w: %w", ErrToolBlocked, ErrCatalogStale)
	}

	// 5) Audit pre-esecuzione obbligatorio (rispetta la cancellazione di ctx + tetto auditWriteTimeout).
	evt := AuditEvent{
		Timestamp:           time.Now().UTC(),
		EventType:           AuditCallAllowed,
		RequestID:           meta.RequestID,
		ProtocolVersion:     meta.ProtocolVersion,
		ClientName:          meta.ClientName,
		ClientVersion:       meta.ClientVersion,
		Backend:             live.Backend,
		Tool:                live.Name,
		Decision:            domain.Allow.String(),
		Reason:              ReasonAuthorized,
		ExpectedFingerprint: entry.Fingerprint,
		ObservedFingerprint: liveFP,
		ArgsSHA256:          meta.ArgsSHA256,
		ArgsBytes:           meta.ArgsBytes,
	}
	actx, acancel := context.WithTimeout(ctx, auditWriteTimeout)
	err = s.Audit.Record(actx, evt)
	acancel()
	if err != nil {
		s.Log.Error("audit persistence failed before tool call: denied fail-closed",
			"tool", live.Name, "backend", live.Backend, "request_id", meta.RequestID, "error", err)
		return domain.Tool{}, fmt.Errorf("%w: %w", ErrAuditFailed, err)
	}

	return live, nil
}

// RecordCallOutcome registra l'esito osservazionale post-inoltro (correlato tramite
// RequestID e ObservedFingerprint). Usa WithoutCancel così la traccia non va persa
// se l'host interrompe la connessione subito dopo l'invio della risposta.
func (s *Service) RecordCallOutcome(
	ctx context.Context,
	meta CallMeta,
	tool domain.Tool,
	fp domain.Fingerprint,
	reason string,
	dur time.Duration,
	err error,
) {
	actx, cancel := context.WithTimeout(context.WithoutCancel(ctx), auditWriteTimeout)
	defer cancel()

	evt := AuditEvent{
		Timestamp:           time.Now().UTC(),
		EventType:           AuditCallOutcome,
		RequestID:           meta.RequestID,
		ProtocolVersion:     meta.ProtocolVersion,
		ClientName:          meta.ClientName,
		ClientVersion:       meta.ClientVersion,
		Backend:             tool.Backend,
		Tool:                tool.Name,
		Reason:              reason,
		ObservedFingerprint: fp,
		ArgsSHA256:          meta.ArgsSHA256,
		ArgsBytes:           meta.ArgsBytes,
		DurationMs:          dur.Milliseconds(),
	}
	if err != nil {
		evt.Error = err.Error()
	}
	if recErr := s.Audit.Record(actx, evt); recErr != nil {
		s.Log.Error("failed to record call outcome audit event",
			"tool", tool.Name, "request_id", meta.RequestID, "error", recErr)
	}
}

func (s *Service) recordDiscoveryDenied(
	ctx context.Context,
	t domain.Tool,
	detVer string,
	expectedFP domain.Fingerprint,
	observedFP domain.Fingerprint,
	out *domain.PolicyOutcome,
	reason string,
	cause error,
) {
	actx, cancel := context.WithTimeout(context.WithoutCancel(ctx), auditWriteTimeout)
	defer cancel()

	evt := AuditEvent{
		Timestamp:           time.Now().UTC(),
		EventType:           AuditDiscoveryDenied,
		Backend:             t.Backend,
		Tool:                t.Name,
		Decision:            domain.Deny.String(),
		Reason:              reason,
		ExpectedFingerprint: expectedFP,
		ObservedFingerprint: observedFP,
		DetectorVersion:     detVer,
	}
	if out != nil {
		evt.PolicyID = out.PolicyID
		evt.PolicyVersion = out.PolicyVersion
		evt.ApprovalID = out.ApprovalID
		evt.PolicyAuditEventID = out.AuditEventID
	}
	if cause != nil {
		evt.Error = cause.Error()
	}
	if err := s.Audit.Record(actx, evt); err != nil {
		s.Log.Error("failed to persist discovery_denied audit event",
			"tool", t.Name, "backend", t.Backend, "reason", reason, "error", err)
	}
}

func (s *Service) recordCallDenied(
	ctx context.Context,
	meta CallMeta,
	backend string,
	name string,
	wantFP domain.Fingerprint,
	gotFP domain.Fingerprint,
	reason string,
	cause error,
) {
	actx, cancel := context.WithTimeout(context.WithoutCancel(ctx), auditWriteTimeout)
	defer cancel()

	evt := AuditEvent{
		Timestamp:           time.Now().UTC(),
		EventType:           AuditCallDenied,
		RequestID:           meta.RequestID,
		ProtocolVersion:     meta.ProtocolVersion,
		ClientName:          meta.ClientName,
		ClientVersion:       meta.ClientVersion,
		Backend:             backend,
		Tool:                name,
		Decision:            domain.Deny.String(),
		Reason:              reason,
		ExpectedFingerprint: wantFP,
		ObservedFingerprint: gotFP,
		ArgsSHA256:          meta.ArgsSHA256,
		ArgsBytes:           meta.ArgsBytes,
	}
	if cause != nil {
		evt.Error = cause.Error()
	}
	if err := s.Audit.Record(actx, evt); err != nil {
		s.Log.Error("failed to persist call_denied audit event",
			"tool", name, "backend", backend, "reason", reason, "request_id", meta.RequestID, "error", err)
	}
}

// detectorFailureReason traduce l'errore dell'adapter nel reason code del contratto §4.3.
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

func preconditionFailureReason(err error) string {
	switch {
	case errors.Is(err, ErrDetectorAuthorizationStale):
		return ReasonDetectorAuthorizationStale
	case errors.Is(err, ErrDetectorVersionUnverified):
		return ReasonDetectorVersionUnverified
	case errors.Is(err, ErrDetectorRefresh):
		return detectorFailureReason(err)
	case errors.Is(err, ErrCatalogStale):
		return reasonCatalogStale
	case errors.Is(err, context.Canceled), errors.Is(err, context.DeadlineExceeded):
		return reasonCanceled
	default:
		return reasonDiscoveryFailed
	}
}
