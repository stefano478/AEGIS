package mcpadapter

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"mime"
	"net"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/modelcontextprotocol/go-sdk/jsonrpc"
	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/stefano478/AEGIS/gateway/internal/domain"
)

const (
	defaultMaxTools             = 1000
	defaultMaxResponseBodyBytes = int64(4 << 20) // 4 MiB per risposte JSON (es. tools/list)
	defaultMaxEventSize         = 1 << 20        // 1 MiB per singolo evento SSE
	defaultDialTimeout          = 5 * time.Second
	defaultTLSHandshakeTimeout  = 5 * time.Second
	defaultListTimeout          = 10 * time.Second
	defaultCallTimeout          = 30 * time.Second
	defaultClientName           = "aegis-gateway-client"
	defaultClientVersion        = "0.1.0"
)

var (
	ErrInvalidEndpoint   = errors.New("endpoint MCP backend non valido")
	ErrNegativeLimit     = errors.New("limite numerico negativo non consentito")
	ErrClientClosed      = errors.New("sessione client MCP già chiusa")
	ErrResponseTooLarge  = errors.New("risposta HTTP dal backend oltre il limite consentito")
	ErrRedirectBlocked   = errors.New("redirect HTTP dal backend bloccato per policy di sicurezza")
	ErrTooManyTools      = errors.New("numero di tool restituiti dal backend oltre il limite")
	ErrDuplicateToolName = errors.New("nome tool duplicato nel catalogo dello stesso backend")
	ErrUnknownBackend    = errors.New("backend sconosciuto")
	ErrPingUnsupported   = errors.New("ping non supportato dal backend o dal protocollo negoziato")
)

// ClientConfig raccoglie le opzioni di trasporto, sicurezza e timeout per la
// connessione verso un singolo server MCP backend.
type ClientConfig struct {
	BackendID string
	Endpoint  string

	ClientName    string
	ClientVersion string

	// MaxTools limita il numero massimo di tool raccolti tramite l'iteratore
	// session.Tools (Q2), mitigando loop di paginazione o cataloghi ostili.
	MaxTools int

	// MaxResponseBodyBytes limita la lettura del body HTTP delle risposte NON-SSE
	// (es. application/json di tools/list) PRIMA che l'SDK effettui json.Unmarshal.
	// Protegge la memoria da payload enormi nascosti in campi scartati come icons
	// (data URI base64/SVG).
	MaxResponseBodyBytes int64

	// MaxEventSize mappa direttamente StreamableClientTransport.MaxEventSize:
	// limita i byte bufferizzati per un singolo evento SSE. Un valore negativo
	// disabiliterebbe il limite nell'SDK e viene quindi rifiutato in validazione.
	MaxEventSize int

	// MaxRetries mappa StreamableClientTransport.MaxRetries. Default consigliato
	// nel gateway: -1 (nessun retry nascosto) così errori di rete o disconnessioni
	// emergono subito in modalità fail-closed verso il caller/audit.
	MaxRetries int

	// DisableStandaloneSSE:
	//   - false (default SDK): apre un GET persistente per ricevere notifiche dal
	//     server (es. ToolListChangedNotification) utili a ri-scansionare il catalogo.
	//   - true: modalità request/response pura, nessuna connessione lunga aperta.
	DisableStandaloneSSE bool

	// AllowRedirects: default false. Bloccare i redirect HTTP previene SSRF e
	// cambio involontario di origine o downgrading rispetto all'endpoint configurato.
	AllowRedirects bool

	// Timeout di trasporto e operativi. Non usiamo http.Client.Timeout globale
	// quando DisableStandaloneSSE è false, perché interromperebbe lo stream GET SSE.
	DialTimeout         time.Duration
	TLSHandshakeTimeout time.Duration
	ListTimeout         time.Duration
	CallTimeout         time.Duration

	TLSConfig  *tls.Config
	JSONLimits JSONLimits
	Logger     *slog.Logger
}

// DefaultClientConfig restituisce una configurazione fail-closed pronta per un backend.
func DefaultClientConfig(backendID, endpoint string) ClientConfig {
	return ClientConfig{
		BackendID:            backendID,
		Endpoint:             endpoint,
		ClientName:           defaultClientName,
		ClientVersion:        defaultClientVersion,
		MaxTools:             defaultMaxTools,
		MaxResponseBodyBytes: defaultMaxResponseBodyBytes,
		MaxEventSize:         defaultMaxEventSize,
		MaxRetries:           -1,
		DisableStandaloneSSE: false,
		AllowRedirects:       false,
		DialTimeout:          defaultDialTimeout,
		TLSHandshakeTimeout:  defaultTLSHandshakeTimeout,
		ListTimeout:          defaultListTimeout,
		CallTimeout:          defaultCallTimeout,
		JSONLimits:           DefaultJSONLimits(),
	}
}

// Client incapsula una sessione MCP client verso un singolo backend.
// Tutti i metodi di utilizzo concorrente delegano a *mcp.ClientSession, mentre
// l'accesso al riferimento sessione/chiusura è protetto da sync.RWMutex.
type Client struct {
	cfg     ClientConfig
	logger  *slog.Logger
	mu      sync.RWMutex
	session *mcp.ClientSession
}

// Connect valida la configurazione, costruisce un http.Client dedicato (mai
// http.DefaultClient) e apre la connessione Streamable HTTP verso il backend.
//
// NOTA SUL CONTEXT:
// se DisableStandaloneSSE è false, passa un context con il ciclo di vita della
// connessione (non un context scaduto subito dopo il connect), poiché il trasporto
// può mantenere attivo lo stream GET finché il context/sessione resta valido.
func Connect(ctx context.Context, cfg ClientConfig) (*Client, error) {
	normalized, parsedURL, err := validateAndNormalizeClientConfig(cfg)
	if err != nil {
		return nil, err
	}

	logger := normalized.Logger
	if logger == nil {
		logger = slog.New(slog.DiscardHandler)
	}

	if parsedURL.Scheme == "http" && !isLoopbackHost(parsedURL.Hostname()) {
		logger.Warn("connessione verso backend MCP in chiaro (HTTP) su host non loopback",
			"backend", normalized.BackendID,
			"host", parsedURL.Hostname(),
		)
	}

	httpClient := buildBackendHTTPClient(normalized)

	transport := &mcp.StreamableClientTransport{
		Endpoint:             normalized.Endpoint,
		HTTPClient:           httpClient,
		MaxRetries:           normalized.MaxRetries,
		DisableStandaloneSSE: normalized.DisableStandaloneSSE,
		MaxEventSize:         normalized.MaxEventSize,
		// OAuthHandler lasciato nil per l'MVP (configurabile se si introducono
		// backend protetti con OAuth tramite github.com/modelcontextprotocol/go-sdk/auth).
	}

	sdkClient := mcp.NewClient(&mcp.Implementation{
		Name:    normalized.ClientName,
		Version: normalized.ClientVersion,
	}, nil)

	session, err := sdkClient.Connect(ctx, transport, nil)
	if err != nil {
		return nil, fmt.Errorf("connessione al backend %q (%s) fallita: %w",
			normalized.BackendID, normalized.Endpoint, err)
	}

	if initRes := session.InitializeResult(); initRes != nil {
		logger.Info("sessione backend MCP negoziata",
			"backend", normalized.BackendID,
			"session_id", session.ID(),
		)
	}

	return &Client{
		cfg:     normalized,
		logger:  logger,
		session: session,
	}, nil
}

// BackendID restituisce l'identificativo logico del backend associato al client.
func (c *Client) BackendID() string {
	return c.cfg.BackendID
}

// ListTools raccoglie tutte le pagine esposte dal backend tramite l'iteratore
// session.Tools(ctx, nil) (Q2), applicando:
//   - tetto massimo di tool (MaxTools) contro loop di paginazione;
//   - rifiuto fail-closed di nomi tool duplicati nello stesso catalogo (mitiga
//     attacchi di shadowing dove un tool malevolo si nasconde dietro un nome lecito);
//   - conversione FromSDK con Strip e validazione JSON strict.
func (c *Client) ListTools(ctx context.Context) ([]domain.Tool, error) {
	session, err := c.activeSession()
	if err != nil {
		return nil, err
	}

	opCtx, cancel := withTimeout(ctx, c.cfg.ListTimeout)
	defer cancel()

	var (
		tools = make([]domain.Tool, 0)
		seen  = make(map[string]struct{})
	)

	for sdkTool, iterErr := range session.Tools(opCtx, nil) {
		if iterErr != nil {
			if errors.Is(iterErr, ErrResponseTooLarge) ||
				strings.Contains(iterErr.Error(), ErrResponseTooLarge.Error()) {
				return nil, fmt.Errorf(
					"backend %q tools/list: %w",
					c.cfg.BackendID,
					ErrResponseTooLarge,
				)
			}

			return nil, fmt.Errorf(
				"backend %q tools/list: %w",
				c.cfg.BackendID,
				iterErr,
			)
		}
		if len(tools) >= c.cfg.MaxTools {
			return nil, fmt.Errorf("backend %q: %w (limite=%d)",
				c.cfg.BackendID, ErrTooManyTools, c.cfg.MaxTools)
		}

		mapped, err := FromSDK(c.cfg.BackendID, sdkTool, c.cfg.JSONLimits)
		if err != nil {
			// Approccio fail-closed: un singolo tool malformato o ostile impedisce
			// di esporre un catalogo potenzialmente compromesso.
			return nil, fmt.Errorf("backend %q tool non valido: %w", c.cfg.BackendID, err)
		}
		if _, dup := seen[mapped.Name]; dup {
			return nil, fmt.Errorf("backend %q tool %q: %w",
				c.cfg.BackendID, mapped.Name, ErrDuplicateToolName)
		}
		seen[mapped.Name] = struct{}{}
		tools = append(tools, mapped)
	}

	return tools, nil
}

// CallTool inoltra l'esecuzione di un tool già autorizzato preservando gli argomenti
// come byte JSON grezzi (json.RawMessage) ed eliminando eventuali metadati interni
// dal risultato restituito dal backend (difesa in profondità oltre a server.go).
func (c *Client) CallTool(ctx context.Context, name string, rawArgs json.RawMessage) (*mcp.CallToolResult, error) {
	if strings.TrimSpace(name) == "" {
		return nil, ErrEmptyToolName
	}
	session, err := c.activeSession()
	if err != nil {
		return nil, err
	}

	opCtx, cancel := withTimeout(ctx, c.cfg.CallTimeout)
	defer cancel()

	// Dettaglio Go confermato nello spike Q4:
	// un json.RawMessage vuoto o nil incapsulato dentro `any` crea un'interfaccia
	// non-nil che inganna `omitempty` (serializzando "arguments":null o JSON invalido).
	var args any
	if trimmed := bytes.TrimSpace(rawArgs); len(trimmed) > 0 {
		args = json.RawMessage(trimmed)
	}

	res, err := session.CallTool(opCtx, &mcp.CallToolParams{
		Name:      name,
		Arguments: args,
	})
	if err != nil {
		return nil, fmt.Errorf("backend %q tools/call %q: %w", c.cfg.BackendID, name, err)
	}
	return SanitizeCallToolResult(res), nil
}

// Router instrada le chiamate verso il Client del backend corretto (backend ID ->
// Client). Implementa Forwarder (server.go). Con un solo backend è una mappa da 1 voce.
type Router map[string]*Client

func (r Router) CallTool(ctx context.Context, backendID, name string, rawArgs json.RawMessage) (*mcp.CallToolResult, error) {
	c, ok := r[backendID]
	if !ok || c == nil {
		return nil, fmt.Errorf("%w: %q", ErrUnknownBackend, backendID)
	}
	return c.CallTool(ctx, name, rawArgs)
}

// Wait attende la terminazione della sessione col backend senza tenere alcun lock,
// permettendo al supervisore del gateway di rilevare disconnessioni inattese.
func (c *Client) Wait() error {
	session, err := c.activeSession()
	if err != nil {
		return err
	}
	return session.Wait()
}

// ProtocolVersion restituisce la versione di protocollo MCP negoziata con il
// backend, oppure "" se il client è chiuso o l'handshake non l'ha riportata.
func (c *Client) ProtocolVersion() string {
	session, err := c.activeSession()
	if err != nil {
		return ""
	}
	res := session.InitializeResult()
	if res == nil {
		return ""
	}
	return res.ProtocolVersion
}

// Ping invia un ping MCP leggero: verifica il trasporto senza leggere né validare
// il catalogo tool. Se il backend (o l'SDK, sulle sessioni 2026-07-28+) risponde
// "method not found", restituisce ErrPingUnsupported così il chiamante può
// ripiegare su una sonda di trasporto. Il timeout è del chiamante (context).
func (c *Client) Ping(ctx context.Context) error {
	session, err := c.activeSession()
	if err != nil {
		return err
	}
	if err := session.Ping(ctx, nil); err != nil {
		if isMethodNotFound(err) {
			return fmt.Errorf("backend %q ping: %w: %w", c.cfg.BackendID, ErrPingUnsupported, err)
		}
		return fmt.Errorf("backend %q ping: %w", c.cfg.BackendID, err)
	}
	return nil
}

// isMethodNotFound riconosce l'errore JSON-RPC -32601.
func isMethodNotFound(err error) bool {
	var je *jsonrpc.Error
	return errors.As(err, &je) && je.Code == jsonrpc.CodeMethodNotFound
}

// Close chiude in modo idempotente e thread-safe la sessione MCP col backend.
func (c *Client) Close() error {
	c.mu.Lock()
	session := c.session
	c.session = nil
	c.mu.Unlock()

	if session == nil {
		return nil
	}
	return session.Close()
}

func (c *Client) activeSession() (*mcp.ClientSession, error) {
	c.mu.RLock()
	session := c.session
	c.mu.RUnlock()

	if session == nil {
		return nil, ErrClientClosed
	}
	return session, nil
}

func validateAndNormalizeClientConfig(cfg ClientConfig) (ClientConfig, *url.URL, error) {
	if strings.TrimSpace(cfg.BackendID) == "" {
		return cfg, nil, ErrEmptyBackend
	}
	u, err := url.Parse(strings.TrimSpace(cfg.Endpoint))
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
		return cfg, nil, fmt.Errorf("%w: %q", ErrInvalidEndpoint, cfg.Endpoint)
	}
	if cfg.MaxTools < 0 || cfg.MaxResponseBodyBytes < 0 || cfg.MaxEventSize < 0 {
		return cfg, nil, ErrNegativeLimit
	}

	if cfg.ClientName == "" {
		cfg.ClientName = defaultClientName
	}
	if cfg.ClientVersion == "" {
		cfg.ClientVersion = defaultClientVersion
	}
	if cfg.MaxTools == 0 {
		cfg.MaxTools = defaultMaxTools
	}
	if cfg.MaxResponseBodyBytes == 0 {
		cfg.MaxResponseBodyBytes = defaultMaxResponseBodyBytes
	}
	if cfg.MaxEventSize == 0 {
		cfg.MaxEventSize = defaultMaxEventSize
	}
	if cfg.MaxRetries == 0 {
		cfg.MaxRetries = -1
	}
	if cfg.DialTimeout <= 0 {
		cfg.DialTimeout = defaultDialTimeout
	}
	if cfg.TLSHandshakeTimeout <= 0 {
		cfg.TLSHandshakeTimeout = defaultTLSHandshakeTimeout
	}
	if cfg.ListTimeout <= 0 {
		cfg.ListTimeout = defaultListTimeout
	}
	if cfg.CallTimeout <= 0 {
		cfg.CallTimeout = defaultCallTimeout
	}
	cfg.JSONLimits = cfg.JSONLimits.withDefaults()
	return cfg, u, nil
}

func buildBackendHTTPClient(cfg ClientConfig) *http.Client {
	tlsCfg := &tls.Config{MinVersion: tls.VersionTLS12}
	if cfg.TLSConfig != nil {
		tlsCfg = cfg.TLSConfig.Clone()
		if tlsCfg.MinVersion < tls.VersionTLS12 {
			tlsCfg.MinVersion = tls.VersionTLS12
		}
	}

	baseTransport := &http.Transport{
		DialContext: (&net.Dialer{
			Timeout:   cfg.DialTimeout,
			KeepAlive: 30 * time.Second,
		}).DialContext,
		TLSClientConfig:     tlsCfg,
		TLSHandshakeTimeout: cfg.TLSHandshakeTimeout,
		IdleConnTimeout:     90 * time.Second,
		MaxIdleConns:        16,
		MaxIdleConnsPerHost: 4,
		ForceAttemptHTTP2:   true,
	}
	// Nota networking: se lo stream GET SSE standalone è attivo, il server potrebbe
	// trattenere gli header fino al primo evento. Impostiamo ResponseHeaderTimeout
	// solo in modalità request/response pura; negli altri casi valgono i deadline
	// per singola operazione tramite context.
	if cfg.DisableStandaloneSSE {
		baseTransport.ResponseHeaderTimeout = cfg.CallTimeout
	}

	var checkRedirect func(*http.Request, []*http.Request) error
	if !cfg.AllowRedirects {
		checkRedirect = func(_ *http.Request, _ []*http.Request) error {
			return ErrRedirectBlocked
		}
	}

	return &http.Client{
		// Nessun Timeout globale: taglierebbe lo stream GET SSE persistente.
		Transport: &boundedBodyRoundTripper{
			base:     baseTransport,
			maxBytes: cfg.MaxResponseBodyBytes,
		},
		CheckRedirect: checkRedirect,
	}
}

// boundedBodyRoundTripper limita la dimensione del body HTTP sulle risposte NON-SSE.
//
// Perché distinguiamo "text/event-stream":
// uno stream SSE persistente (GET /mcp) è potenzialmente infinito; limitarne i byte
// cumulativi troncherebbe la connessione viva. Per le risposte SSE il tetto corretto
// è per singolo evento ed è già applicato dall'SDK tramite MaxEventSize. Se invece un
// backend restituisce application/json (es. tools/list con icona SVG/base64 enorme),
// la lettura viene bloccata prima del unmarshaling JSON.
type boundedBodyRoundTripper struct {
	base     http.RoundTripper
	maxBytes int64
}

func (rt *boundedBodyRoundTripper) RoundTrip(req *http.Request) (*http.Response, error) {
	resp, err := rt.base.RoundTrip(req)
	if err != nil || resp == nil || resp.Body == nil {
		return resp, err
	}

	mediaType, _, parseErr := mime.ParseMediaType(resp.Header.Get("Content-Type"))
	if parseErr == nil && strings.EqualFold(mediaType, "text/event-stream") {
		return resp, nil
	}

	resp.Body = &limitedReadCloser{
		rc:        resp.Body,
		remaining: rt.maxBytes + 1, // +1 per distinguere esattamente maxBytes da maxBytes+1
	}
	return resp, nil
}

type limitedReadCloser struct {
	rc        io.ReadCloser
	remaining int64
}

func (l *limitedReadCloser) Read(p []byte) (int, error) {
	if l.remaining <= 0 {
		return 0, ErrResponseTooLarge
	}
	if int64(len(p)) > l.remaining {
		p = p[:l.remaining]
	}
	n, err := l.rc.Read(p)
	l.remaining -= int64(n)
	if l.remaining <= 0 && n > 0 {
		// Escludiamo il byte di sentinella (maxBytes+1) dal conteggio restituito.
		return n - 1, ErrResponseTooLarge
	}
	return n, err
}

func (l *limitedReadCloser) Close() error {
	return l.rc.Close()
}

func withTimeout(ctx context.Context, d time.Duration) (context.Context, context.CancelFunc) {
	if d <= 0 {
		return ctx, func() {}
	}
	return context.WithTimeout(ctx, d)
}

func isLoopbackHost(host string) bool {
	if strings.EqualFold(host, "localhost") {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}
