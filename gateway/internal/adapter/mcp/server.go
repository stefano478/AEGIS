package mcpadapter

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"strings"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/stefano478/AEGIS/gateway/internal/domain"
)

const (
	defaultServerName          = "aegis-gateway"
	defaultServerVersion       = "0.1.0"
	defaultSessionTimeout      = 15 * time.Minute
	defaultMaxRequestBodyBytes = int64(1 << 20) // 1 MiB
	defaultReadHeaderTimeout   = 5 * time.Second
	defaultIdleTimeout         = 60 * time.Second
	defaultJSONWriteTimeout    = 60 * time.Second

	// Reason code dell'esito post-inoltro passati a CallOutcomeRecorder.
	// Rispecchiano le costanti Reason* di internal/mediation/ports.go senza
	// introdurre un import diretto da mcpadapter verso mediation (Clean Architecture).
	outcomeExecutedOK   = "executed_ok"
	outcomeToolIsError  = "tool_returned_error"
	outcomeForwardError = "forward_error"
	outcomeEmptyResult  = "empty_backend_result"
	outcomeNeedsInput   = "needs_input_unsupported"
)

var (
	// ErrToolBlocked è il sentinel error che il bridge/use case restituisce (o
	// avvolge con %w) quando un tool viene negato da allowlist, quarantena,
	// rug pull o policy OPA/Rego. Permette al server di distinguere un blocco di
	// sicurezza da un errore infrastrutturale senza esporre dettagli interni.
	ErrToolBlocked = errors.New("tool bloccato dalla policy di sicurezza")

	// ErrInvalidArguments identifica argomenti di tools/call che violano la
	// validazione JSON strict o non sono un oggetto JSON (es. array, stringa, null).
	ErrInvalidArguments = errors.New("argomenti tools/call non validi")
)

// RequestMeta raccoglie metadati di trasporto e impronta degli argomenti utili
// per audit e osservabilità.
//
// ATTENZIONE (confine di fiducia):
//   - ClientName e ClientVersion provengono dall'handshake autodichiarato
//     dall'host MCP e NON costituiscono in alcun modo un'identità autenticata.
//   - Gli argomenti grezzi NON viaggiano mai in RequestMeta: solo digest SHA-256
//     e dimensione in byte, così eventuali segreti o PII non finiscono nei log/audit.
type RequestMeta struct {
	RequestID       string
	ProtocolVersion string
	ClientName      string
	ClientVersion   string
	ArgsSHA256      string // formato "sha256:<hex>", vuoto se non ci sono argomenti
	ArgsBytes       int
}

// ToolService è la porta (Clean Architecture) verso i use case del gateway
// (implementata da mediationBridge in cmd/gateway/bridge.go). Usa SOLO tipi di
// dominio: i tipi dell'SDK MCP restano confinati in questo package.
//
// Il Flusso B è intenzionalmente diviso in due: il core DECIDE (AuthorizeCall),
// l'adapter ESEGUE (Forwarder). Così il risultato opaco di tools/call non
// attraversa mai il core e il core non dipende da mcp.CallToolResult.
type ToolService interface {
	// ListApprovedTools esegue il Flusso A: discovery dai backend, validazione,
	// fingerprinting, scansione detection, decisione OPA/Rego, audit e aggiornamento
	// del Registry. Deve essere fail-closed: nessun catalogo parziale in errore.
	ListApprovedTools(ctx context.Context, meta RequestMeta) ([]domain.Tool, error)

	// AuthorizeCall esegue la parte decisionale del Flusso B: controlla allowlist
	// nel Registry, re-fetch live, confronto fingerprint (rug pull => ErrToolBlocked)
	// e audit pre-esecuzione obbligatorio (fail-closed).
	// Restituisce il tool approvato (con Backend e Name) per il routing.
	AuthorizeCall(ctx context.Context, meta RequestMeta, name string) (domain.Tool, error)
}

// CallOutcomeRecorder è una porta opzionale implementata dal bridge per registrare
// l'esito osservazionale post-inoltro correlato tramite RequestID e Fingerprint.
// È separata da ToolService così i mock minimali dei test non sono costretti ad
// implementarla.
type CallOutcomeRecorder interface {
	RecordCallOutcome(ctx context.Context, meta RequestMeta, tool domain.Tool, reason string, dur time.Duration, err error)
}

// Forwarder esegue la chiamata già autorizzata verso il backend indicato.
// Implementato da Router (client.go). Gli argomenti restano byte JSON grezzi.
type Forwarder interface {
	CallTool(ctx context.Context, backendID, name string, rawArgs json.RawMessage) (*mcp.CallToolResult, error)
}

// ServerConfig definisce le opzioni del proxy MCP e dell'endpoint HTTP /mcp.
type ServerConfig struct {
	Name    string
	Version string

	// ListChanged controlla il flag listChanged nella capability "tools".
	// Lasciare false finché il gateway non emette effettivamente notifiche
	// notifications/tools/list_changed verso gli host connessi.
	ListChanged bool

	// SupportedProtocolVersions permette di restringere esplicitamente le versioni
	// di protocollo annunciate/accettate dal gateway (es. []string{"2026-07-28"}).
	SupportedProtocolVersions []string

	KeepAlive                 time.Duration
	KeepAliveFailureThreshold int

	// Configurazione StreamableHTTPOptions (Q6).
	// Stateless = false (default): supporta sessioni e stream GET SSE (richiede SessionTimeout > 0).
	// Stateless = true: nessuna sessione in memoria né header Mcp-Session-Id; GET e DELETE
	// restituiscono 405 Method Not Allowed (niente notifiche server->client standalone).
	Stateless      bool
	SessionTimeout time.Duration

	// JSONResponse = true risponde ai POST con application/json anziché text/event-stream,
	// semplificando debug e proxy intermedi (e rendendo irrilevante StreamKeepAlive).
	JSONResponse bool

	// MaxRequestBodyBytes limita i byte letti su ogni richiesta HTTP in ingresso
	// (Content-Length, chunked, HTTP/2) rispondendo 413 prima del parsing JSON.
	// Valori negativi vengono rifiutati in avvio (mai disabilitare con client non fidati).
	MaxRequestBodyBytes int64

	// DisableLocalhostProtection va lasciato false (default SDK): previene attacchi
	// di DNS rebinding rifiutando con 403 richieste su 127.0.0.1/[::1] con header Host
	// non locale. Attenzione se in deploy un reverse proxy locale inoltra Host pubblico.
	DisableLocalhostProtection bool

	// PropagateRequestCancellation (rilevante su protocollo >= 2026-07-28, confermato
	// dallo spike): annulla il context dell'handler quando l'host chiude il POST HTTP.
	PropagateRequestCancellation bool

	// StreamKeepAlive invia commenti SSE durante chiamate lente. Nota collaterale:
	// il primo commento committa gli header HTTP con stato 200; un eventuale errore di
	// protocollo successivo arriverà come evento SSE su HTTP 200.
	StreamKeepAlive time.Duration

	// EnableCrossOriginProtection avvolge l'handler MCP con http.NewCrossOriginProtection()
	// esterno (consigliato da v1.9.1 al posto del campo deprecato in StreamableHTTPOptions).
	EnableCrossOriginProtection bool

	// OnRequestSummary osserva metadati redatti di singoli messaggi JSON-RPC POST,
	// inclusi quelli rifiutati prima del receiving middleware. Nota SDK: sincrono,
	// niente recover() di panic e NON invocato sui batch JSON-RPC.
	OnRequestSummary func(context.Context, mcp.StreamableHTTPRequestSummary)

	// HealthCheck, se valorizzato, rende GET /health un readiness check reale
	// (es. ping OPA o verifica disponibilità componenti). Non passa dal middleware MCP.
	HealthCheck func(context.Context) error

	// JSONLimits si applica agli schemi dei tool (ToSDK) e alla validazione del nome.
	JSONLimits JSONLimits

	// ArgLimits si applica agli argomenti grezzi di tools/call (validateCallArguments).
	// Separato da JSONLimits per ammettere interi oltre ±(2^53-1) e payload/profondità
	// più ampi mantenendo il rifiuto di chiavi duplicate, UTF-8 invalido e surrogati spaiati.
	// Se MaxBytes <= 0 viene derivato da MaxRequestBodyBytes in normalizzazione; se
	// modifichi MaxRequestBodyBytes dopo DefaultServerConfig(), aggiorna anche
	// ArgLimits.MaxBytes (o azzeralo per derivarlo).
	ArgLimits JSONLimits

	Logger *slog.Logger
}

// DefaultServerConfig fornisce valori sicuri e coerenti con le risultanze di Q1-Q6.
func DefaultServerConfig() ServerConfig {
	return ServerConfig{
		Name:                         defaultServerName,
		Version:                      defaultServerVersion,
		Stateless:                    false,
		SessionTimeout:               defaultSessionTimeout,
		JSONResponse:                 false,
		MaxRequestBodyBytes:          defaultMaxRequestBodyBytes,
		DisableLocalhostProtection:   false,
		PropagateRequestCancellation: true,
		JSONLimits:                   DefaultJSONLimits(),
		ArgLimits:                    DefaultArgLimits(),
	}
}

// Server incapsula *mcp.Server (configurato con zero AddTool) e l'handler HTTP
// Streamable pronto da montare su /mcp.
type Server struct {
	svc         ToolService
	fwd         Forwarder
	cfg         ServerConfig
	logger      *slog.Logger
	mcpServer   *mcp.Server
	httpHandler http.Handler
}

// NewServer valida la configurazione, crea il proxy MCP vuoto con capability "tools"
// esplicita (Q5b), installa il receiving middleware (Q3/Q4) e prepara l'handler HTTP (Q6).
func NewServer(svc ToolService, fwd Forwarder, cfg ServerConfig) (*Server, error) {
	if svc == nil {
		return nil, errors.New("ToolService nil")
	}
	if fwd == nil {
		return nil, errors.New("Forwarder nil")
	}
	cfg, err := validateAndNormalizeServerConfig(cfg)
	if err != nil {
		return nil, err
	}

	logger := cfg.Logger
	if logger == nil {
		logger = slog.New(slog.DiscardHandler)
	}
	if cfg.DisableLocalhostProtection {
		logger.Warn("protezione DNS rebinding localhost disabilitata esplicitamente")
	}

	// Q5b: impostare Capabilities non-nil sovrascrive il default storico {"logging":{}}
	// dell'SDK, annunciando esclusivamente "tools" e riducendo la superficie esposta
	// (anche in linea con la deprecazione di roots/sampling/logging in 2026-07-28).
	opts := &mcp.ServerOptions{
		Logger:                    logger,
		KeepAlive:                 cfg.KeepAlive,
		KeepAliveFailureThreshold: cfg.KeepAliveFailureThreshold,
		SupportedProtocolVersions: cfg.SupportedProtocolVersions,
		Capabilities: &mcp.ServerCapabilities{
			Tools: &mcp.ToolCapabilities{
				ListChanged: cfg.ListChanged,
			},
		},
		SetCacheable: func(_ context.Context, _ mcp.Request, c *mcp.Cacheable) {
			if c == nil {
				return
			}
			c.TTLMs = 0
			c.CacheScope = "private"
		},
	}

	mcpSrv := mcp.NewServer(&mcp.Implementation{
		Name:    cfg.Name,
		Version: cfg.Version,
	}, opts)

	s := &Server{
		svc:       svc,
		fwd:       fwd,
		cfg:       cfg,
		logger:    logger,
		mcpServer: mcpSrv,
	}

	mcpSrv.AddReceivingMiddleware(s.receivingMiddleware)

	// Un'unica istanza di *mcp.Server serve tutte le sessioni in ingresso (coerente
	// con mcp.Server.Sessions() e verificato dallo spike Q6c).
	rawHandler := mcp.NewStreamableHTTPHandler(func(*http.Request) *mcp.Server {
		return s.mcpServer
	}, &mcp.StreamableHTTPOptions{
		Stateless:                    cfg.Stateless,
		JSONResponse:                 cfg.JSONResponse,
		Logger:                       logger,
		SessionTimeout:               cfg.SessionTimeout,
		DisableLocalhostProtection:   cfg.DisableLocalhostProtection,
		MaxRequestBodyBytes:          cfg.MaxRequestBodyBytes,
		PropagateRequestCancellation: cfg.PropagateRequestCancellation,
		OnRequestSummary:             cfg.OnRequestSummary,
		StreamKeepAlive:              cfg.StreamKeepAlive,
	})

	if cfg.EnableCrossOriginProtection {
		s.httpHandler = http.NewCrossOriginProtection().Handler(rawHandler)
	} else {
		s.httpHandler = rawHandler
	}

	return s, nil
}

// MCPServer espone l'istanza sottostante (es. per test in-memory con NewInMemoryTransports).
func (s *Server) MCPServer() *mcp.Server {
	return s.mcpServer
}

// MCPHandler espone l'handler HTTP da montare esclusivamente sul pattern esatto "/mcp".
func (s *Server) MCPHandler() http.Handler {
	return s.httpHandler
}

// NewMux costruisce un *http.ServeMux con GET /health separato dal middleware MCP
// e pattern esatto "/mcp" (così /mcp/extra restituisce 404, confermato da Q6b).
func (s *Server) NewMux() *http.ServeMux {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /health", s.handleHealth)
	mux.Handle("/mcp", s.httpHandler)
	return mux
}

// NewHTTPServer prepara un *http.Server pronto per net.Listen / Serve e Shutdown.
// Non imposta un WriteTimeout breve quando sono possibili stream SSE persistenti
// (stateful o risposte POST text/event-stream), altrimenti taglierebbe le connessioni.
func (s *Server) NewHTTPServer(addr string) *http.Server {
	var writeTimeout time.Duration
	if s.cfg.Stateless && s.cfg.JSONResponse {
		writeTimeout = defaultJSONWriteTimeout
	}
	return &http.Server{
		Addr:              addr,
		Handler:           s.NewMux(),
		ReadHeaderTimeout: defaultReadHeaderTimeout,
		IdleTimeout:       defaultIdleTimeout,
		WriteTimeout:      writeTimeout,
	}
}

func (s *Server) handleHealth(w http.ResponseWriter, r *http.Request) {
	if s.cfg.HealthCheck != nil {
		if err := s.cfg.HealthCheck(r.Context()); err != nil {
			s.logger.WarnContext(r.Context(), "health check fallito", "err", err)
			w.WriteHeader(http.StatusServiceUnavailable)
			_, _ = io.WriteString(w, "unavailable")
			return
		}
	}
	w.WriteHeader(http.StatusOK)
	_, _ = io.WriteString(w, "ok")
}

// receivingMiddleware intercetta i messaggi MCP in ingresso.
//
// CONTRATTO FONDAMENTALE DI mcp.MethodHandler (v1.9.1):
//   - per i metodi (tools/list, tools/call): ESATTAMENTE uno tra result ed err deve
//     essere nil (mai risultato parziale + errore, mai nil + nil);
//   - per le notifiche: entrambi devono essere nil (garantito delegando a next).
func (s *Server) receivingMiddleware(next mcp.MethodHandler) mcp.MethodHandler {
	return func(ctx context.Context, method string, req mcp.Request) (mcp.Result, error) {
		switch method {
		case "tools/list":
			return s.handleListTools(ctx, req)
		case "tools/call":
			return s.handleCallTool(ctx, req)
		default:
			// Necessario lasciar passare initialize, server/discover, ping e
			// notifications/initialized. Le capability non annunciate (prompts,
			// resources, logging) non hanno feature registrate sul server.
			return next(ctx, method, req)
		}
	}
}

// handleListTools implementa il Flusso A (Q3 + Q5b) senza mai chiamare next sul proxy vuoto.
func (s *Server) handleListTools(ctx context.Context, req mcp.Request) (mcp.Result, error) {
	meta := extractRequestMeta(req)

	approved, err := s.svc.ListApprovedTools(ctx, meta)
	if err != nil {
		s.logger.ErrorContext(ctx, "tools/list fail-closed",
			"protocol_version", meta.ProtocolVersion,
			"err", err,
		)
		// Non propaghiamo dettagli interni (URL backend, errori OPA o stack) all'host.
		return nil, errors.New("impossibile recuperare il catalogo tool")
	}

	// Slice non-nil: garantisce "tools":[] su JSON invece di "tools":null se 0 tool approvati.
	sdkTools := make([]*mcp.Tool, 0, len(approved))
	for _, t := range approved {
		mapped, err := ToSDK(t, s.cfg.JSONLimits)
		if err != nil {
			s.logger.ErrorContext(ctx, "mapping ToSDK fallito in tools/list",
				"backend", t.Backend,
				"tool", truncateForLog(t.Name),
				"err", err,
			)
			return nil, errors.New("errore interno nella preparazione del catalogo tool")
		}
		sdkTools = append(sdkTools, mapped)
	}

	// NextCursor resta vuoto: la paginazione verso i backend è già stata assorbita
	// lato client con session.Tools() (Q2).
	return &mcp.ListToolsResult{Tools: sdkTools}, nil
}

// handleCallTool implementa il Flusso B (Q4) in modo fail-closed:
//  1. valida richiesta, nome tool e argomenti grezzi (senza decodificarli in mappe);
//  2. calcola digest SHA-256 e dimensione degli esatti byte che verranno inoltrati;
//  3. delega al core (AuthorizeCall) la verifica sul Registry, il re-fetch live
//     anti rug-pull e la persistenza obbligatoria dell'audit pre-esecuzione;
//  4. inoltra al backend usando SOLO Backend e Name del tool approvato;
//  5. sanitizza _meta sul risultato e registra l'esito tramite CallOutcomeRecorder.
func (s *Server) handleCallTool(ctx context.Context, req mcp.Request) (mcp.Result, error) {
	callReq, ok := req.(*mcp.CallToolRequest)
	if !ok || callReq == nil || callReq.Params == nil {
		return nil, errors.New("richiesta tools/call non valida")
	}

	meta := extractRequestMeta(req)
	meta.RequestID = fmt.Sprint(callReq.GetID())

	name := callReq.Params.Name
	if strings.TrimSpace(name) == "" {
		return nil, errors.New("nome tool mancante in tools/call")
	}
	// Riusa validateToolText di mapper.go (stesso package mcpadapter): rifiuta
	// lunghezze > MaxNameBytes, spazi, caratteri di controllo e lookalike Unicode
	// prima ancora di interrogare il Registry o il backend.
	if err := validateToolText(name, "", "", s.cfg.JSONLimits); err != nil {
		s.logger.WarnContext(ctx, "tools/call rifiutata: nome tool non valido",
			"tool", truncateForLog(name),
			"request_id", meta.RequestID,
			"protocol_version", meta.ProtocolVersion,
			"err", err,
		)
		return nil, errors.New("nome tool non valido in tools/call")
	}

	// Validazione strict e hashing degli argomenti grezzi sul confine di ingresso,
	// usando ArgLimits (separato da JSONLimits per gli schemi).
	cleanArgs, argsHash, argsBytes, err := validateCallArguments(callReq.Params.Arguments, s.cfg.ArgLimits)
	if err != nil {
		s.logger.WarnContext(ctx, "tools/call rifiutata: argomenti non validi",
			"tool", truncateForLog(name),
			"request_id", meta.RequestID,
			"protocol_version", meta.ProtocolVersion,
			"err", err,
		)
		return nil, errors.New("argomenti tools/call non validi")
	}
	meta.ArgsSHA256 = argsHash
	meta.ArgsBytes = argsBytes

	// 1) Il core decide (Registry + re-fetch live + rug pull + audit pre-esecuzione).
	tool, err := s.svc.AuthorizeCall(ctx, meta, name)
	if err != nil {
		if errors.Is(err, ErrToolBlocked) {
			s.logger.WarnContext(ctx, "tools/call bloccata dal gateway",
				"tool", truncateForLog(name),
				"request_id", meta.RequestID,
				"protocol_version", meta.ProtocolVersion,
				"args_bytes", meta.ArgsBytes,
				"args_sha256", meta.ArgsSHA256,
				"err", err,
			)
			// Comportamento Q4 confermato (errore di protocollo JSON-RPC).
			// Alternativa LLM-friendly: restituire CallToolResult con IsError: true.
			return nil, fmt.Errorf("tool %q bloccato dal gateway", truncateForLog(name))
		}
		s.logger.ErrorContext(ctx, "autorizzazione tools/call fallita",
			"tool", truncateForLog(name),
			"request_id", meta.RequestID,
			"protocol_version", meta.ProtocolVersion,
			"args_bytes", meta.ArgsBytes,
			"args_sha256", meta.ArgsSHA256,
			"err", err,
		)
		return nil, errors.New("esecuzione del tool non riuscita")
	}

	// 2) L'adapter esegue usando Backend e Name del tool APPROVATO (mai quelli
	// grezzi della richiesta). Meta, InputResponses e RequestState presenti su
	// CallToolParamsRaw non vengono inoltrati nell'MVP.
	start := time.Now()
	res, err := s.fwd.CallTool(ctx, tool.Backend, tool.Name, cleanArgs)
	dur := time.Since(start)
	if err != nil {
		s.recordOutcome(ctx, meta, tool, outcomeForwardError, dur, err)
		s.logger.ErrorContext(ctx, "tools/call verso il backend fallita",
			"tool", truncateForLog(tool.Name),
			"backend", tool.Backend,
			"request_id", meta.RequestID,
			"duration_ms", dur.Milliseconds(),
			"err", err,
		)
		return nil, errors.New("esecuzione del tool non riuscita")
	}
	if res == nil {
		// Rispetta l'invariante di mcp.MethodHandler: mai (nil, nil) per un metodo.
		emptyErr := errors.New("risposta tool vuota dal backend")
		s.recordOutcome(ctx, meta, tool, outcomeEmptyResult, dur, emptyErr)
		s.logger.ErrorContext(ctx, "tools/call ha restituito risultato nil",
			"tool", truncateForLog(tool.Name),
			"backend", tool.Backend,
			"request_id", meta.RequestID,
			"duration_ms", dur.Milliseconds(),
		)
		return nil, emptyErr
	}

	// Chiusura fail-closed: l'MVP non media i retry multi-turn (InputResponses /
	// RequestState su CallToolParamsRaw restano scartati in ingresso).
	if res.NeedsInput() {
		needsInputErr := errors.New("richiesta input aggiuntivo dal backend non supportata")
		s.recordOutcome(ctx, meta, tool, outcomeNeedsInput, dur, needsInputErr)
		s.logger.WarnContext(ctx, "tools/call rifiutata: backend ha richiesto input aggiuntivo",
			"tool", truncateForLog(tool.Name),
			"backend", tool.Backend,
			"request_id", meta.RequestID,
		)
		return nil, errors.New("esecuzione del tool non riuscita")
	}

	cleaned := SanitizeCallToolResult(res)
	outcome := outcomeExecutedOK
	if cleaned.IsError {
		outcome = outcomeToolIsError
	}
	s.recordOutcome(ctx, meta, tool, outcome, dur, nil)

	return cleaned, nil
}

// recordOutcome notifica l'esito post-inoltro al CallOutcomeRecorder, se implementato.
func (s *Server) recordOutcome(
	ctx context.Context,
	meta RequestMeta,
	tool domain.Tool,
	reason string,
	dur time.Duration,
	err error,
) {
	rec, ok := s.svc.(CallOutcomeRecorder)
	if !ok {
		return
	}
	rec.RecordCallOutcome(ctx, meta, tool, reason, dur, err)
}

// validateCallArguments verifica gli argomenti grezzi di tools/call e restituisce:
//   - cleanArgs: gli esatti byte trimmed da inoltrare (nil se assenti);
//   - argsSHA256: "sha256:<hex>" calcolato su cleanArgs (vuoto se assenti);
//   - argsBytes: len(cleanArgs).
//
// Garantisce che i byte hashati nell'audit coincidano bit-per-bit con quelli
// consegnati al backend, ed esclude array/stringhe/numeri/null (in MCP arguments
// è un oggetto JSON opzionale).
func validateCallArguments(raw json.RawMessage, limits JSONLimits) (json.RawMessage, string, int, error) {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 {
		return nil, "", 0, nil
	}
	if err := ValidateStrictJSON(trimmed, limits); err != nil {
		return nil, "", 0, fmt.Errorf("%w: %w", ErrInvalidArguments, err)
	}
	if firstNonSpaceByte(trimmed) != '{' {
		return nil, "", 0, fmt.Errorf("%w: atteso oggetto JSON", ErrInvalidArguments)
	}
	sum := sha256.Sum256(trimmed)
	return trimmed, "sha256:" + hex.EncodeToString(sum[:]), len(trimmed), nil
}

// SanitizeCallToolResult rimuove _meta dalla risposta di tools/call.
//
// PERCHÉ È NECESSARIO (evidenza diretta dallo spike Q4 e Q6c):
// l'SDK propaga automaticamente `_meta.io.modelcontextprotocol/serverInfo` del
// backend reale fino all'host LLM, esponendo topologia/versioni interne e creando
// un canale metadati cieco per eventuali annotazioni iniettate dal backend.
func SanitizeCallToolResult(res *mcp.CallToolResult) *mcp.CallToolResult {
	if res == nil {
		return nil
	}
	// Copia superficiale per preservare i campi non esportati dell'SDK
	// (es. resultType serializzato dal MarshalJSON personalizzato).
	cleaned := *res
	cleaned.Meta = nil
	cleaned.InputRequests = nil
	cleaned.RequestState = ""
	return &cleaned
}

func validateAndNormalizeServerConfig(cfg ServerConfig) (ServerConfig, error) {
	if cfg.MaxRequestBodyBytes < 0 {
		return cfg, ErrNegativeLimit
	}
	if cfg.SessionTimeout < 0 {
		return cfg, ErrNegativeLimit
	}

	if cfg.Name == "" {
		cfg.Name = defaultServerName
	}
	if cfg.Version == "" {
		cfg.Version = defaultServerVersion
	}
	if cfg.MaxRequestBodyBytes == 0 {
		cfg.MaxRequestBodyBytes = defaultMaxRequestBodyBytes
	}
	// In modalità stateful, SessionTimeout == 0 lascerebbe vive all'infinito le
	// sessioni inattive (rischio DoS/leak di memoria). Imponiamo sempre un timeout positivo.
	if !cfg.Stateless && cfg.SessionTimeout == 0 {
		cfg.SessionTimeout = defaultSessionTimeout
	}
	if cfg.Stateless {
		cfg.SessionTimeout = 0
	}
	cfg.JSONLimits = cfg.JSONLimits.withDefaults()
	cfg.ArgLimits = cfg.ArgLimits.withArgDefaults(cfg.MaxRequestBodyBytes)
	return cfg, nil
}

func extractRequestMeta(req mcp.Request) RequestMeta {
	type serverRequestMeta interface {
		ProtocolVersion() string
		ClientInfo() *mcp.Implementation
	}
	var meta RequestMeta
	if sr, ok := req.(serverRequestMeta); ok && sr != nil {
		meta.ProtocolVersion = sr.ProtocolVersion()
		if info := sr.ClientInfo(); info != nil {
			// I valori autodichiarati dal client vengono normalizzati per evitare
			// stringhe enormi o caratteri di controllo nei log/audit.
			meta.ClientName = truncateForLog(info.Name)
			meta.ClientVersion = truncateForLog(info.Version)
		}
	}
	return meta
}
