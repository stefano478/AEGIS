package mcpadapter

import (
	"context"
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
)

// ErrToolBlocked è il sentinel error che lo strato applicativo (use case / policy)
// deve restituire o avvolgere con %w quando un tool viene negato da allowlist,
// quarantena o policy OPA/Rego. Permette al server di distinguere un blocco di
// sicurezza da un errore infrastrutturale interno senza esporre dettagli interni.
var ErrToolBlocked = errors.New("tool bloccato dalla policy di sicurezza")

// RequestMeta raccoglie metadati di trasporto utili per audit e osservabilità.
// ATTENZIONE: ClientName e ClientVersion provengono dall'handshake autodichiarato
// dall'host MCP e NON costituiscono in alcun modo un'identità autenticata.
type RequestMeta struct {
	RequestID       string
	ProtocolVersion string
	ClientName      string
	ClientVersion   string
}

// ToolService è la porta (Clean Architecture) verso i use case del gateway
// (implementata da mediation.Service o da un suo wrapper). Usa SOLO tipi di dominio:
// i tipi dell'SDK MCP restano confinati in questo package.
//
// Il Flusso B è diviso in due: il core DECIDE (AuthorizeCall), l'adapter ESEGUE
// (Forwarder). Così il risultato opaco di tools/call non attraversa mai il core e il
// core non dipende da mcp.CallToolResult.
type ToolService interface {
	// ListApprovedTools esegue il Flusso A: discovery dai backend, validazione,
	// fingerprinting, scansione detection, decisione OPA/Rego e audit.
	// Deve essere fail-closed: in caso di errore non restituisce cataloghi parziali.
	ListApprovedTools(ctx context.Context, meta RequestMeta) ([]domain.Tool, error)

	// AuthorizeCall esegue la parte decisionale del Flusso B: il tool richiesto deve
	// essere nel Registry con il fingerprint approvato e quello corrente deve
	// coincidere (rug pull => ErrToolBlocked). Audit della richiesta incluso.
	// Restituisce il tool approvato (con Backend) da usare per l'instradamento.
	// Errori di sicurezza: avvolgere ErrToolBlocked. Fail-closed su ogni altro errore.
	AuthorizeCall(ctx context.Context, meta RequestMeta, name string) (domain.Tool, error)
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

	JSONLimits JSONLimits
	Logger     *slog.Logger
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
		// TODO(go doc github.com/modelcontextprotocol/go-sdk/mcp.Cacheable):
		// agganciare qui SetCacheable per impedire caching lato host su tools/list,
		// così da rendere effettive immediatamente revoche e quarantene dei tool.
		// SetCacheable: func(ctx context.Context, req mcp.Request, c *mcp.Cacheable) { ... },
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
				"tool", t.Name,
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

// handleCallTool implementa il Flusso B (Q4): verifica e blocca prima dell'inoltro,
// preserva Arguments grezzi (json.RawMessage) e sanitizza il risultato in uscita.
func (s *Server) handleCallTool(ctx context.Context, req mcp.Request) (mcp.Result, error) {
	callReq, ok := req.(*mcp.CallToolRequest)
	if !ok || callReq == nil || callReq.Params == nil {
		return nil, errors.New("richiesta tools/call non valida")
	}

	name := callReq.Params.Name
	if strings.TrimSpace(name) == "" {
		return nil, errors.New("nome tool mancante in tools/call")
	}

	meta := extractRequestMeta(req)
	meta.RequestID = fmt.Sprint(callReq.GetID())

	// 1) Il core decide (registry + fingerprint corrente + audit).
	tool, err := s.svc.AuthorizeCall(ctx, meta, name)
	if err != nil {
		if errors.Is(err, ErrToolBlocked) {
			s.logger.WarnContext(ctx, "tools/call bloccata dal gateway",
				"tool", truncateForLog(name),
				"request_id", meta.RequestID,
				"protocol_version", meta.ProtocolVersion,
				"err", err,
			)
			// Comportamento Q4 confermato (errore di protocollo JSON-RPC).
			// Alternativa LLM-friendly: CallToolResult con IsError: true.
			return nil, fmt.Errorf("tool %q bloccato dal gateway", truncateForLog(name))
		}
		s.logger.ErrorContext(ctx, "autorizzazione tools/call fallita",
			"tool", truncateForLog(name),
			"request_id", meta.RequestID,
			"err", err,
		)
		return nil, errors.New("esecuzione del tool non riuscita")
	}

	// 2) L'adapter esegue. Si usa il nome e il backend del tool APPROVATO, non quelli
	// della richiesta. Meta, InputResponses e RequestState di CallToolParamsRaw non
	// vengono inoltrati nell'MVP.
	res, err := s.fwd.CallTool(ctx, tool.Backend, tool.Name, callReq.Params.Arguments)
	if err != nil {
		s.logger.ErrorContext(ctx, "tools/call verso il backend fallita",
			"tool", truncateForLog(tool.Name),
			"backend", tool.Backend,
			"request_id", meta.RequestID,
			"err", err,
		)
		return nil, errors.New("esecuzione del tool non riuscita")
	}
	if res == nil {
		// Rispetta l'invariante di mcp.MethodHandler: mai (nil, nil) per un metodo.
		return nil, errors.New("risposta tool vuota dal backend")
	}

	return SanitizeCallToolResult(res), nil
}

// SanitizeCallToolResult rimuove _meta dalla risposta di tools/call.
//
// PERCHÉ È NECESSARIO (evidenza diretta dallo spike Q4 e Q6c):
// l'SDK propaga automaticamente `_meta.io.modelcontextprotocol/serverInfo` del
// backend reale fino all'host LLM, esponendo topologia/versioni interne e creando
// un canale metadati cieco per eventuali annotazioni iniettate dal backend.
//
// TODO(go doc github.com/modelcontextprotocol/go-sdk/mcp.CallToolResult):
// conferma i nomi esatti dei campi (in particolare Meta, StructuredContent, IsError,
// ResultType e campi NeedsInput introdotti in 2026-07-28) qualora si voglia
// ricostruire esplicitamente campo per campo o filtrare selettivamente solo alcune chiavi.
func SanitizeCallToolResult(res *mcp.CallToolResult) *mcp.CallToolResult {
	if res == nil {
		return nil
	}
	cleaned := *res
	cleaned.Meta = nil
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
			meta.ClientName = info.Name
			meta.ClientVersion = info.Version
		}
	}
	return meta
}
