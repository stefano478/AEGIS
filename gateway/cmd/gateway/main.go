package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/signal"
	"slices"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"golang.org/x/sync/singleflight"

	auditadapter "github.com/stefano478/AEGIS/gateway/internal/adapter/audit"
	cacheadapter "github.com/stefano478/AEGIS/gateway/internal/adapter/cache"
	detectoradapter "github.com/stefano478/AEGIS/gateway/internal/adapter/detector"
	mcpadapter "github.com/stefano478/AEGIS/gateway/internal/adapter/mcp"
	policyadapter "github.com/stefano478/AEGIS/gateway/internal/adapter/policy"
	"github.com/stefano478/AEGIS/gateway/internal/domain"
	"github.com/stefano478/AEGIS/gateway/internal/mediation"
)

const (
	// Allineati ai default di internal/adapter/detector/client.go.
	backendInitialBackoff = 200 * time.Millisecond
	backendMaxBackoff     = 2 * time.Second

	discoveryFlightKey       = "discover"
	maxDiscoveryEpochRetries = 2

	// Da questa versione lo schema MCP rimuove il metodo ping.
	// mcpPingRemovedVersion = "2026-07-28"

	msgBackendNotReachable = "backend %q not reachable after %d attempts (%w): %w"
)

type backendConfig struct {
	ID  string
	URL string
}

type config struct {
	ListenAddr string
	LogLevel   slog.Level

	// Configurato via AEGIS_BACKENDS=id=url,id=url (es. mcp-honest=...,mcp-poisoned=...).
	// Il BackendID diventa il server_id del descrittore (wire.DescriptorFromTool).
	Backends              []backendConfig
	BackendStartupTimeout time.Duration
	MaxTools              int
	DisableStandaloneSSE  bool
	ListTimeout           time.Duration
	CallTimeout           time.Duration

	// Parametri della sonda attiva di trasporto per backend (Ping su protocolli
	// < 2026-07-28, fallback TCP dial su >= 2026-07-28 o -32601): non legge né
	// valida il catalogo tool.
	BackendProbeInterval time.Duration
	BackendProbeTimeout  time.Duration
	BackendProbeFailures int

	DetectorURL            string
	DetectorStartupTimeout time.Duration
	PolicyURL              string
	ExpectedPolicyID       string
	ExpectedPolicyVersion  string

	AuditPath string
	AuditSync bool

	CacheMaxEntries int
	CacheTTL        time.Duration
	DiscoveryTTL    time.Duration

	DetectTimeout  time.Duration
	PolicyTimeout  time.Duration
	VerifyTimeout  time.Duration
	MaxConcurrency int

	Stateless                  bool
	JSONResponse               bool
	SessionTimeout             time.Duration
	MaxRequestBodyBytes        int64
	DisableLocalhostProtection bool
	CrossOriginProtection      bool
	ShutdownTimeout            time.Duration
}

type discoveryResult struct {
	tools []domain.Tool
	epoch uint64
}

// refreshingBridge applica una finestra di validità (TTL + epoca di revoca)
// davanti a detector.Refresh e DiscoverTools, coalescendo le richieste concorrenti
// con singleflight. L'embedding di *mediationBridge promuove AuthorizeCall e
// RecordCallOutcome.
type refreshingBridge struct {
	*mediationBridge
	detector       *detectoradapter.Client
	refreshTimeout time.Duration
	registry       *mediation.Registry
	ttl            time.Duration
	log            *slog.Logger

	now func() time.Time // nil => time.Now (iniettabile nei test)

	sf singleflight.Group

	mu        sync.Mutex
	cached    []domain.Tool
	cachedAt  time.Time
	cachedEp  uint64
	hasCached bool
}

// WARN: Tentativo di risoluzione dell'errore sul test di connectBackendWithRetry
type connectResult[C any] struct {
	client C
	err    error
}

var (
	_ mcpadapter.ToolService         = (*refreshingBridge)(nil)
	_ mcpadapter.CallOutcomeRecorder = (*refreshingBridge)(nil)
	_ mediation.Backend              = (*mcpadapter.MultiBackend)(nil)
)

// connectBounded esegue connect() in una goroutine e rispetta sctx anche se
// connect() ignora la cancellazione del proprio context. Alla scadenza annulla
// il context del backend, restituisce subito sctx.Err() e lascia a una goroutine
// il compito di chiudere un eventuale client che arrivi in ritardo.
func connectBounded[C interface{ Close() error }](
	sctx context.Context,
	cancelBackend context.CancelFunc,
	connect func() (C, error),
) (C, error) {
	ch := make(chan connectResult[C], 1)
	go func() {
		c, err := connect()
		ch <- connectResult[C]{client: c, err: err}
	}()

	select {
	case r := <-ch:
		return r.client, r.err
	case <-sctx.Done():
		cancelBackend()
		go func() {
			if r := <-ch; r.err == nil {
				_ = r.client.Close()
			}
		}()
		var zero C
		return zero, sctx.Err()
	}
}

func (b *refreshingBridge) currentTime() time.Time {
	if b.now != nil {
		return b.now()
	}
	return time.Now()
}

func (b *refreshingBridge) loadCached(epoch uint64, now time.Time) ([]domain.Tool, bool) {
	if b.ttl <= 0 {
		return nil, false
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	if !b.hasCached || b.cachedEp != epoch || !now.Before(b.cachedAt.Add(b.ttl)) {
		return nil, false
	}
	return cloneTools(b.cached), true
}

func (b *refreshingBridge) ListApprovedTools(ctx context.Context, meta mcpadapter.RequestMeta) ([]domain.Tool, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}

	for attempt := 0; attempt <= maxDiscoveryEpochRetries; attempt++ {
		reqEpoch := b.registry.Epoch()
		if tools, ok := b.loadCached(reqEpoch, b.currentTime()); ok {
			return tools, nil
		}

		// DoChan + WithoutCancel: se il primo chiamante annulla il proprio context
		// non fa fallire gli altri in attesa, mentre chi annulla esce subito.
		ch := b.sf.DoChan(discoveryFlightKey, func() (any, error) {
			return b.refreshAndDiscover(context.WithoutCancel(ctx), meta)
		})

		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case res := <-ch:
			if res.Err != nil {
				return nil, res.Err
			}
			dr := res.Val.(discoveryResult)
			// Se una revoca è avvenuta dopo l'avvio di questo volo, non serviamo
			// una lista potenzialmente precedente al rug pull.
			if dr.epoch < reqEpoch {
				if attempt == maxDiscoveryEpochRetries {
					return nil, fmt.Errorf("discovery: %w", mediation.ErrCatalogStale)
				}
				continue
			}
			return cloneTools(dr.tools), nil
		}
	}
	return nil, fmt.Errorf("discovery: %w", mediation.ErrCatalogStale)
}

func (b *refreshingBridge) refreshAndDiscover(ctx context.Context, meta mcpadapter.RequestMeta) (discoveryResult, error) {
	rctx, cancel := context.WithTimeout(ctx, b.refreshTimeout)
	err := b.detector.Refresh(rctx)
	cancel()
	if err != nil {
		if ctx.Err() != nil {
			return discoveryResult{}, ctx.Err()
		}
		// Log e proseguimento: eventuali miss verso il detector falliranno in UNKNOWN.
		// Per fail-closed anche con cache calda quando /v1/version è irraggiungibile:
		// return discoveryResult{}, fmt.Errorf("refresh detector version: %w", err)
		if b.log != nil {
			b.log.WarnContext(ctx, "detector version refresh failed before discovery", "err", err)
		}
	}

	runEpoch := b.registry.Epoch()
	tools, err := b.mediationBridge.ListApprovedTools(ctx, meta)
	if err != nil {
		return discoveryResult{}, err
	}

	stored := cloneTools(tools)
	res := discoveryResult{tools: stored, epoch: runEpoch}
	if b.ttl > 0 {
		now := b.currentTime()
		b.mu.Lock()
		if b.registry.Epoch() == runEpoch && (!b.hasCached || runEpoch >= b.cachedEp) {
			b.cached = stored
			b.cachedAt = now
			b.cachedEp = runEpoch
			b.hasCached = true
		}
		b.mu.Unlock()
	}
	return res, nil
}

func cloneTools(in []domain.Tool) []domain.Tool {
	out := make([]domain.Tool, len(in))
	for i, t := range in {
		if raw, ok := t.InputSchema.(json.RawMessage); ok {
			t.InputSchema = slices.Clone(raw)
		} else if raw, ok := t.InputSchema.([]byte); ok {
			t.InputSchema = slices.Clone(raw)
		}
		if raw, ok := t.OutputSchema.(json.RawMessage); ok {
			t.OutputSchema = slices.Clone(raw)
		} else if raw, ok := t.OutputSchema.([]byte); ok {
			t.OutputSchema = slices.Clone(raw)
		}
		out[i] = t
	}
	return out
}

func main() {
	if err := run(); err != nil {
		slog.New(slog.NewJSONHandler(os.Stderr, nil)).Error("gateway stopped with error", "err", err)
		os.Exit(1)
	}
}

func run() error { return runWithListener(nil) }

// runWithListener: se ln != nil viene usato al posto di net.Listen(cfg.ListenAddr).
// Una volta partito Serve, httpSrv ne diventa proprietario (Shutdown lo chiude);
// se la funzione esce prima di Serve, la chiusura di ln resta a carico del chiamante.
func runWithListener(ln net.Listener) error {
	cfg, err := loadConfig()
	if err != nil {
		return fmt.Errorf("config: %w", err)
	}

	logger := slog.New(slog.NewJSONHandler(os.Stderr, &slog.HandlerOptions{
		Level: cfg.LogLevel,
	}))
	slog.SetDefault(logger)

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	// 1) Audit sink aperto per primo => chiuso per ultimo (LIFO), così gli ultimi
	// eventi call_denied/call_outcome durante lo shutdown non vanno persi.
	auditSink, err := auditadapter.OpenJSONL(cfg.AuditPath, cfg.AuditSync)
	if err != nil {
		return fmt.Errorf("open audit sink: %w", err)
	}
	defer func() {
		if closeErr := auditSink.Close(); closeErr != nil {
			logger.Warn("audit sink close failed", "err", closeErr)
		}
	}()

	// 2) Policy adapter (validazione locale immediata; nessuna chiamata all'avvio).
	policyClient, err := policyadapter.New(policyadapter.Config{
		BaseURL:               cfg.PolicyURL,
		ExpectedPolicyID:      cfg.ExpectedPolicyID,
		ExpectedPolicyVersion: cfg.ExpectedPolicyVersion,
		MaxIdleConnsPerHost:   cfg.MaxConcurrency,
	})
	if err != nil {
		return fmt.Errorf("init policy adapter: %w", err)
	}

	// 3) Detector adapter: contatta /v1/version con retry fino a DetectorStartupTimeout.
	detectorClient, err := detectoradapter.New(ctx, detectoradapter.Config{
		BaseURL:             cfg.DetectorURL,
		StartupTimeout:      cfg.DetectorStartupTimeout,
		MaxIdleConnsPerHost: cfg.MaxConcurrency,
	}, logger)
	if err != nil {
		return fmt.Errorf("init detector adapter: %w", err)
	}

	// 4) Client MCP backend con context dedicato: restano vivi durante il graceful
	// shutdown HTTP, mentre startup timeout o segnali durante Connect abortiscono
	// subito solo il tentativo del backend corrente.
	backendCtx, backendCancel := context.WithCancel(context.Background())
	defer backendCancel()

	// Context separato per le sonde periodiche: si ferma appena inizia lo shutdown
	// senza chiudere i client usati dalle richieste tools/call ancora in volo.
	probeCtx, probeCancel := context.WithCancel(context.Background())

	health := newBackendHealth(len(cfg.Backends), logger)
	var probed []probedBackend

	clients := make([]*mcpadapter.Client, 0, len(cfg.Backends))
	backendCancels := make([]context.CancelFunc, 0, len(cfg.Backends))
	router := make(mcpadapter.Router, len(cfg.Backends))

	var waitWG sync.WaitGroup
	defer func() {
		health.stop()
		// Ferma prima le sonde attive per evitare errori spuri alla chiusura dei client.
		probeCancel()
		for _, c := range clients {
			if closeErr := c.Close(); closeErr != nil {
				logger.Warn("backend client close failed", "backend", c.BackendID(), "err", closeErr)
			}
		}
		for _, c := range backendCancels {
			c()
		}
		backendCancel()
		waitWG.Wait()
	}()

	for _, b := range cfg.Backends {
		backendCfg := mcpadapter.DefaultClientConfig(b.ID, b.URL)
		backendCfg.MaxTools = cfg.MaxTools
		backendCfg.DisableStandaloneSSE = cfg.DisableStandaloneSSE
		backendCfg.ListTimeout = cfg.ListTimeout
		backendCfg.CallTimeout = cfg.CallTimeout
		backendCfg.Logger = logger

		bCtx, bCancel := context.WithCancel(backendCtx)
		client, connErr := connectBackendWithRetry(
			ctx,
			bCtx,
			bCancel,
			backendCfg,
			cfg.BackendStartupTimeout,
			logger,
		)
		if connErr != nil {
			bCancel()
			return fmt.Errorf("connect backend MCP %q: %w", b.ID, connErr)
		}
		backendCancels = append(backendCancels, bCancel)
		clients = append(clients, client)
		router[client.BackendID()] = client

		backendID, c := client.BackendID(), client
		waitWG.Go(func() {
			health.reportDown(backendID, "session_closed", c.Wait())
		})
		probed = append(probed, probedBackend{
			ID:       backendID,
			URL:      b.URL,
			Client:   c,
			Protocol: c.ProtocolVersion(),
		})
	}

	// Le sonde partono solo dopo che TUTTI i backend sono connessi.
	startBackendProbes(probeCtx, &waitWG, probeConfig{
		Interval: cfg.BackendProbeInterval,
		Timeout:  cfg.BackendProbeTimeout,
		Failures: cfg.BackendProbeFailures,
	}, probed, health, logger)

	if cfg.DisableStandaloneSSE && cfg.BackendProbeInterval <= 0 {
		logger.Warn("backend disconnect detection is disabled: both standalone SSE and active health probe are off")
	}

	multiBackend, err := mcpadapter.NewMultiBackend(clients...)
	if err != nil {
		return fmt.Errorf("init multi backend: %w", err)
	}

	// 5) Cache LRU in-memory (soddisfa direttamente mediation.Cache) e core di mediazione.
	verdictCache := cacheadapter.New(cfg.CacheMaxEntries, cfg.CacheTTL)
	registry := mediation.NewRegistry()

	svc, err := mediation.New(mediation.Deps{
		Backend:  multiBackend,
		Detector: detectorClient,
		Policy:   policyClient,
		Cache:    verdictCache,
		Audit:    auditSink,
		Registry: registry,
		Log:      logger,
	}, cfg.DetectTimeout, cfg.PolicyTimeout, cfg.VerifyTimeout, cfg.MaxConcurrency)
	if err != nil {
		return fmt.Errorf("init mediation service: %w", err)
	}

	// 6) Server MCP proxy + endpoint HTTP (/health e /mcp).
	bridge := &refreshingBridge{
		mediationBridge: &mediationBridge{svc: svc},
		detector:        detectorClient,
		refreshTimeout:  cfg.DetectTimeout,
		registry:        registry,
		ttl:             cfg.DiscoveryTTL,
		log:             logger,
	}

	srvCfg := mcpadapter.DefaultServerConfig()
	srvCfg.Stateless = cfg.Stateless
	srvCfg.JSONResponse = cfg.JSONResponse
	srvCfg.SessionTimeout = cfg.SessionTimeout
	srvCfg.MaxRequestBodyBytes = cfg.MaxRequestBodyBytes
	srvCfg.DisableLocalhostProtection = cfg.DisableLocalhostProtection
	srvCfg.EnableCrossOriginProtection = cfg.CrossOriginProtection
	srvCfg.PropagateRequestCancellation = true
	srvCfg.Logger = logger
	srvCfg.HealthCheck = health.Check

	mcpSrv, err := mcpadapter.NewServer(bridge, router, srvCfg)
	if err != nil {
		return fmt.Errorf("init MCP server: %w", err)
	}
	httpSrv := mcpSrv.NewHTTPServer(cfg.ListenAddr)

	if ln == nil {
		ln, err = net.Listen("tcp", cfg.ListenAddr)
		if err != nil {
			return fmt.Errorf("listen on %s: %w", cfg.ListenAddr, err)
		}
	}

	errCh := make(chan error, 1)
	go func() {
		if serveErr := httpSrv.Serve(ln); serveErr != nil && !errors.Is(serveErr, http.ErrServerClosed) {
			errCh <- serveErr
		}
	}()

	backendList := make([]string, len(cfg.Backends))
	for i, b := range cfg.Backends {
		backendList[i] = b.ID + "=" + b.URL
	}
	logger.Info("AEGIS gateway started",
		"listen", ln.Addr().String(),
		"backends", backendList,
		"disable_standalone_sse", cfg.DisableStandaloneSSE,
		"backend_probe_interval", cfg.BackendProbeInterval.String(),
		"backend_probe_timeout", cfg.BackendProbeTimeout.String(),
		"backend_probe_failures", cfg.BackendProbeFailures,
		"detector_url", cfg.DetectorURL,
		"detector_version", detectorClient.Version(),
		"policy_url", cfg.PolicyURL,
		"audit_path", cfg.AuditPath,
		"cache_max_entries", cfg.CacheMaxEntries,
		"cache_ttl", cfg.CacheTTL.String(),
		"discovery_ttl", cfg.DiscoveryTTL.String(),
		"stateless", cfg.Stateless,
		"json_response", cfg.JSONResponse,
	)

	var exitErr error
	select {
	case serveErr := <-errCh:
		return fmt.Errorf("http server: %w", serveErr)
	case downErr := <-health.Down():
		exitErr = downErr
		probeCancel()
		logger.Warn("backend MCP disconnected; exiting for restart", "err", downErr)
	case <-ctx.Done():
		health.stop()
		probeCancel()
		logger.Info("shutdown signal received", "reason", ctx.Err())
	}

	shutdownCtx, shutdownCancel := context.WithTimeout(context.Background(), cfg.ShutdownTimeout)
	defer shutdownCancel()
	if err := httpSrv.Shutdown(shutdownCtx); err != nil {
		logger.Warn("graceful shutdown timed out; forcing close", "err", err)
		if closeErr := httpSrv.Close(); closeErr != nil {
			if exitErr != nil {
				return fmt.Errorf("%w (http shutdown: %v; force close: %v)", exitErr, err, closeErr)
			}
			return fmt.Errorf("http shutdown: %w (force close: %v)", err, closeErr)
		}
	}

	if exitErr != nil {
		return exitErr
	}
	logger.Info("AEGIS gateway stopped cleanly")
	return nil
}

// type probeHooks struct {
// 	onFailure     func(consecutive int, err error)
// 	onRecover     func(previousFailures int)
// 	onUnsupported func(err error)
// 	onDown        func(err error)
// }

// runBackendProbe esegue probeFn in modo sequenziale aspettando interval tra la
// fine di un tentativo e l'inizio del successivo (timer resettato dopo la sonda
// per evitare burst verso backend lenti). Se ctx viene cancellato durante una
// sonda esce subito senza contare un fallimento; se probeFn wrappa
// mcpadapter.ErrPingUnsupported invoca onUnsupported e termina senza uscire.
// func runBackendProbe(
// 	ctx context.Context,
// 	interval time.Duration,
// 	timeout time.Duration,
// 	failureThreshold int,
// 	probeFn func(context.Context) error,
// 	hooks probeHooks,
// ) {
// 	if interval <= 0 || timeout <= 0 || failureThreshold <= 0 || probeFn == nil {
// 		return
// 	}
//
// 	timer := time.NewTimer(interval)
// 	defer timer.Stop()
//
// 	consecutive := 0
// 	for {
// 		select {
// 		case <-ctx.Done():
// 			return
// 		case <-timer.C:
// 		}
//
// 		pctx, cancel := context.WithTimeout(ctx, timeout)
// 		err := probeFn(pctx)
// 		cancel()
// 		if ctx.Err() != nil {
// 			return
// 		}
//
// 		if err == nil {
// 			if consecutive > 0 && hooks.onRecover != nil {
// 				hooks.onRecover(consecutive)
// 			}
// 			consecutive = 0
// 		} else if errors.Is(err, mcpadapter.ErrPingUnsupported) {
// 			if hooks.onUnsupported != nil {
// 				hooks.onUnsupported(err)
// 			}
// 			return
// 		} else {
// 			consecutive++
// 			if consecutive >= failureThreshold {
// 				if hooks.onDown != nil {
// 					hooks.onDown(err)
// 				}
// 				return
// 			}
// 			if hooks.onFailure != nil {
// 				hooks.onFailure(consecutive, err)
// 			}
// 		}
// 		timer.Reset(interval)
// 	}
// }

// func isProtocolWithoutPing(version string) bool {
// 	if _, err := time.Parse("2006-01-02", version); err != nil {
// 		return false
// 	}
// 	return version >= mcpPingRemovedVersion
// }

// func tcpTargetForURL(rawURL string) (string, error) {
// 	u, err := url.Parse(rawURL)
// 	if err != nil || u.Host == "" {
// 		return "", fmt.Errorf("invalid backend URL %q", rawURL)
// 	}
// 	if u.Port() != "" {
// 		return u.Host, nil
// 	}
// 	switch u.Scheme {
// 	case "http":
// 		return net.JoinHostPort(u.Hostname(), "80"), nil
// 	case "https":
// 		return net.JoinHostPort(u.Hostname(), "443"), nil
// 	default:
// 		return "", fmt.Errorf("unsupported backend scheme %q", u.Scheme)
// 	}
// }

// func dialBackendTCP(ctx context.Context, addr string) error {
// 	var d net.Dialer
// 	conn, err := d.DialContext(ctx, "tcp", addr)
// 	if err != nil {
// 		return err
// 	}
// 	return conn.Close()
// }

// healthCheckFor restituisce la funzione di readiness per GET /health, elencando
// in ordine lessicografico gli eventuali backend MCP disconnessi.
// func healthCheckFor(downMu *sync.Mutex, downBackends map[string]struct{}) func(context.Context) error {
// 	return func(context.Context) error {
// 		downMu.Lock()
// 		if len(downBackends) == 0 {
// 			downMu.Unlock()
// 			return nil
// 		}
// 		ids := make([]string, 0, len(downBackends))
// 		for id := range downBackends {
// 			ids = append(ids, id)
// 		}
// 		downMu.Unlock()
// 		slices.Sort(ids)
// 		return fmt.Errorf("backend MCP disconnected: %s", strings.Join(ids, ", "))
// 	}
// }

// connectBackendWithRetry apre la sessione MCP con retry e backoff esponenziale
// entro startupTimeout. Passa backendCtx (e non sctx) a mcpadapter.Connect così
// lo stream SSE standalone resta vivo dopo lo startup; sctx cancella backendCtx
// solo finché il singolo tentativo di Connect è in corso.
func connectBackendWithRetry(
	signalCtx context.Context,
	backendCtx context.Context,
	cancelBackend context.CancelFunc,
	cfg mcpadapter.ClientConfig,
	startupTimeout time.Duration,
	logger *slog.Logger,
) (*mcpadapter.Client, error) {
	sctx, cancel := context.WithTimeout(signalCtx, startupTimeout)
	defer cancel()

	backoff := backendInitialBackoff
	for attempt := 1; ; attempt++ {
		if err := sctx.Err(); err != nil {
			return nil, fmt.Errorf("backend %q startup aborted before attempt %d: %w", cfg.BackendID, attempt, err)
		}

		client, err := connectBounded(sctx, cancelBackend, func() (*mcpadapter.Client, error) {
			return mcpadapter.Connect(backendCtx, cfg)
		})

		if err == nil {
			// Connect riuscita ma budget già scaduto o annullato: chiude e fallisce.
			if ctxErr := sctx.Err(); ctxErr != nil {
				_ = client.Close()
				return nil, fmt.Errorf("backend %q connected after startup deadline/cancel: %w", cfg.BackendID, ctxErr)
			}
			if attempt > 1 {
				logger.Info("backend MCP reachable after retry",
					"backend", cfg.BackendID,
					"attempts", attempt,
				)
			}
			return client, nil
		}

		// Errori di configurazione locale: inutile attendere fino a startupTimeout.
		if errors.Is(err, mcpadapter.ErrEmptyBackend) ||
			errors.Is(err, mcpadapter.ErrInvalidEndpoint) ||
			errors.Is(err, mcpadapter.ErrNegativeLimit) {
			return nil, err
		}

		if ctxErr := sctx.Err(); ctxErr != nil {
			return nil, fmt.Errorf(msgBackendNotReachable, cfg.BackendID, attempt, ctxErr, err)
		}

		logger.Warn("backend MCP not reachable yet",
			"backend", cfg.BackendID,
			"attempt", attempt,
			"retry_in", backoff.String(),
			"err", err,
		)

		timer := time.NewTimer(backoff)
		select {
		case <-timer.C:
		case <-sctx.Done():
			timer.Stop()
			return nil, fmt.Errorf(msgBackendNotReachable, cfg.BackendID, attempt, sctx.Err(), err)
		}
		backoff = min(backoff*2, backendMaxBackoff)
	}
}

func loadConfig() (config, error) {
	var err error
	cfg := config{
		ListenAddr: envString("AEGIS_LISTEN_ADDR", "127.0.0.1:8080"),

		DetectorURL:           envString("AEGIS_DETECTOR_URL", "http://127.0.0.1:8000"),
		PolicyURL:             envString("AEGIS_POLICY_URL", "http://127.0.0.1:8001"),
		ExpectedPolicyID:      strings.TrimSpace(os.Getenv("AEGIS_EXPECTED_POLICY_ID")),
		ExpectedPolicyVersion: strings.TrimSpace(os.Getenv("AEGIS_EXPECTED_POLICY_VERSION")),

		AuditPath: envString("AEGIS_AUDIT_PATH", "./data/audit.jsonl"),
	}

	if cfg.Backends, err = loadBackends(); err != nil {
		return config{}, err
	}
	if cfg.LogLevel, err = envLogLevel("AEGIS_LOG_LEVEL", slog.LevelInfo); err != nil {
		return config{}, err
	}
	if cfg.BackendStartupTimeout, err = envDuration("AEGIS_BACKEND_STARTUP_TIMEOUT", 30*time.Second); err != nil {
		return config{}, err
	}
	if cfg.MaxTools, err = envInt("AEGIS_MAX_TOOLS", 1000); err != nil {
		return config{}, err
	}
	if cfg.DisableStandaloneSSE, err = envBool("AEGIS_DISABLE_STANDALONE_SSE", false); err != nil {
		return config{}, err
	}
	if cfg.ListTimeout, err = envDuration("AEGIS_LIST_TIMEOUT", 10*time.Second); err != nil {
		return config{}, err
	}
	if cfg.CallTimeout, err = envDuration("AEGIS_CALL_TIMEOUT", 30*time.Second); err != nil {
		return config{}, err
	}
	if cfg.BackendProbeInterval, err = envDuration("AEGIS_BACKEND_PROBE_INTERVAL", 5*time.Second); err != nil {
		return config{}, err
	}
	if cfg.BackendProbeTimeout, err = envDuration("AEGIS_BACKEND_PROBE_TIMEOUT", 2*time.Second); err != nil {
		return config{}, err
	}
	if cfg.BackendProbeFailures, err = envInt("AEGIS_BACKEND_PROBE_FAILURES", 3); err != nil {
		return config{}, err
	}
	if cfg.DetectorStartupTimeout, err = envDuration("AEGIS_DETECTOR_STARTUP_TIMEOUT", 30*time.Second); err != nil {
		return config{}, err
	}
	if cfg.AuditSync, err = envBool("AEGIS_AUDIT_SYNC", true); err != nil {
		return config{}, err
	}
	if cfg.CacheMaxEntries, err = envInt("AEGIS_CACHE_MAX_ENTRIES", 1024); err != nil {
		return config{}, err
	}
	if cfg.CacheTTL, err = envDuration("AEGIS_CACHE_TTL", 10*time.Minute); err != nil {
		return config{}, err
	}
	if cfg.DiscoveryTTL, err = envDuration("AEGIS_DISCOVERY_TTL", 5*time.Second); err != nil {
		return config{}, err
	}
	if cfg.DetectTimeout, err = envDuration("AEGIS_DETECT_TIMEOUT", 2*time.Second); err != nil {
		return config{}, err
	}
	if cfg.PolicyTimeout, err = envDuration("AEGIS_POLICY_TIMEOUT", 3*time.Second); err != nil {
		return config{}, err
	}
	if cfg.VerifyTimeout, err = envDuration("AEGIS_VERIFY_TIMEOUT", 5*time.Second); err != nil {
		return config{}, err
	}
	if cfg.MaxConcurrency, err = envInt("AEGIS_MAX_CONCURRENCY", 4); err != nil {
		return config{}, err
	}
	if cfg.Stateless, err = envBool("AEGIS_STATELESS", false); err != nil {
		return config{}, err
	}
	if cfg.JSONResponse, err = envBool("AEGIS_JSON_RESPONSE", false); err != nil {
		return config{}, err
	}
	if cfg.SessionTimeout, err = envDuration("AEGIS_SESSION_TIMEOUT", 15*time.Minute); err != nil {
		return config{}, err
	}
	if cfg.MaxRequestBodyBytes, err = envInt64("AEGIS_MAX_REQUEST_BODY_BYTES", 1<<20); err != nil {
		return config{}, err
	}
	if cfg.DisableLocalhostProtection, err = envBool("AEGIS_DISABLE_LOCALHOST_PROTECTION", false); err != nil {
		return config{}, err
	}
	if cfg.CrossOriginProtection, err = envBool("AEGIS_CROSS_ORIGIN_PROTECTION", false); err != nil {
		return config{}, err
	}
	if cfg.ShutdownTimeout, err = envDuration("AEGIS_SHUTDOWN_TIMEOUT", 10*time.Second); err != nil {
		return config{}, err
	}

	if cfg.DetectTimeout <= 0 || cfg.PolicyTimeout <= 0 || cfg.VerifyTimeout <= 0 ||
		cfg.ListTimeout <= 0 || cfg.CallTimeout <= 0 || cfg.ShutdownTimeout <= 0 ||
		cfg.DetectorStartupTimeout <= 0 || cfg.BackendStartupTimeout <= 0 ||
		cfg.BackendProbeTimeout <= 0 {
		return config{}, errors.New("all timeouts must be positive")
	}
	if cfg.MaxConcurrency <= 0 || cfg.MaxTools <= 0 || cfg.MaxRequestBodyBytes <= 0 ||
		cfg.CacheMaxEntries <= 0 || cfg.BackendProbeFailures <= 0 {
		return config{}, errors.New("AEGIS_MAX_CONCURRENCY, AEGIS_MAX_TOOLS, AEGIS_MAX_REQUEST_BODY_BYTES, AEGIS_CACHE_MAX_ENTRIES and AEGIS_BACKEND_PROBE_FAILURES must be positive")
	}
	if cfg.CacheTTL < 0 || cfg.DiscoveryTTL < 0 || cfg.BackendProbeInterval < 0 {
		return config{}, errors.New("AEGIS_CACHE_TTL, AEGIS_DISCOVERY_TTL and AEGIS_BACKEND_PROBE_INTERVAL cannot be negative")
	}
	if !cfg.Stateless && cfg.SessionTimeout <= 0 {
		return config{}, errors.New("AEGIS_SESSION_TIMEOUT must be positive in stateful mode")
	}

	return cfg, nil
}

func loadBackends() ([]backendConfig, error) {
	if raw := strings.TrimSpace(os.Getenv("AEGIS_BACKENDS")); raw != "" {
		return parseBackends(raw)
	}
	// Fallback per ambienti esistenti con singolo backend.
	id := envString("AEGIS_BACKEND_ID", "backend")
	endpoint := strings.TrimSpace(os.Getenv("AEGIS_BACKEND_URL"))
	if endpoint == "" {
		return nil, errors.New("AEGIS_BACKENDS or AEGIS_BACKEND_URL is required")
	}
	if err := validateBackendURL(endpoint); err != nil {
		return nil, fmt.Errorf("AEGIS_BACKEND_URL=%q: %w", endpoint, err)
	}
	return []backendConfig{{ID: id, URL: endpoint}}, nil
}

func parseBackends(raw string) ([]backendConfig, error) {
	parts := strings.Split(raw, ",")
	out := make([]backendConfig, 0, len(parts))
	seen := make(map[string]struct{}, len(parts))
	for i, part := range parts {
		entry := strings.TrimSpace(part)
		if entry == "" {
			return nil, fmt.Errorf("AEGIS_BACKENDS: empty entry at position %d", i+1)
		}
		id, endpoint, ok := strings.Cut(entry, "=")
		id = strings.TrimSpace(id)
		endpoint = strings.TrimSpace(endpoint)
		if !ok || id == "" || endpoint == "" {
			return nil, fmt.Errorf("AEGIS_BACKENDS: invalid entry %q (expected id=url, e.g. mcp-honest=http://127.0.0.1:9001/mcp)", entry)
		}
		if strings.ContainsAny(id, " \t\r\n") {
			return nil, fmt.Errorf("AEGIS_BACKENDS: backend id %q cannot contain whitespace", id)
		}
		if _, dup := seen[id]; dup {
			return nil, fmt.Errorf("AEGIS_BACKENDS: duplicate backend id %q", id)
		}
		if err := validateBackendURL(endpoint); err != nil {
			return nil, fmt.Errorf("AEGIS_BACKENDS: backend %q URL %q: %w", id, endpoint, err)
		}
		seen[id] = struct{}{}
		out = append(out, backendConfig{ID: id, URL: endpoint})
	}
	return out, nil
}

func validateBackendURL(raw string) error {
	u, err := url.Parse(raw)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
		return errors.New("expected http or https URL with host")
	}
	return nil
}

func envString(key, fallback string) string {
	v, ok := os.LookupEnv(key)
	if !ok || strings.TrimSpace(v) == "" {
		return fallback
	}
	return strings.TrimSpace(v)
}

func envBool(key string, fallback bool) (bool, error) {
	v, ok := os.LookupEnv(key)
	if !ok || strings.TrimSpace(v) == "" {
		return fallback, nil
	}
	parsed, err := strconv.ParseBool(strings.TrimSpace(v))
	if err != nil {
		return false, fmt.Errorf("%s=%q: %w", key, v, err)
	}
	return parsed, nil
}

func envInt(key string, fallback int) (int, error) {
	v, ok := os.LookupEnv(key)
	if !ok || strings.TrimSpace(v) == "" {
		return fallback, nil
	}
	parsed, err := strconv.Atoi(strings.TrimSpace(v))
	if err != nil {
		return 0, fmt.Errorf("%s=%q: %w", key, v, err)
	}
	return parsed, nil
}

func envInt64(key string, fallback int64) (int64, error) {
	v, ok := os.LookupEnv(key)
	if !ok || strings.TrimSpace(v) == "" {
		return fallback, nil
	}
	parsed, err := strconv.ParseInt(strings.TrimSpace(v), 10, 64)
	if err != nil {
		return 0, fmt.Errorf("%s=%q: %w", key, v, err)
	}
	return parsed, nil
}

func envDuration(key string, fallback time.Duration) (time.Duration, error) {
	v, ok := os.LookupEnv(key)
	if !ok || strings.TrimSpace(v) == "" {
		return fallback, nil
	}
	parsed, err := time.ParseDuration(strings.TrimSpace(v))
	if err != nil {
		return 0, fmt.Errorf("%s=%q: %w", key, v, err)
	}
	return parsed, nil
}

func envLogLevel(key string, fallback slog.Level) (slog.Level, error) {
	v, ok := os.LookupEnv(key)
	if !ok || strings.TrimSpace(v) == "" {
		return fallback, nil
	}
	switch strings.ToLower(strings.TrimSpace(v)) {
	case "debug":
		return slog.LevelDebug, nil
	case "info":
		return slog.LevelInfo, nil
	case "warn":
		return slog.LevelWarn, nil
	case "error":
		return slog.LevelError, nil
	default:
		return 0, fmt.Errorf("%s=%q: expected debug|info|warn|error", key, v)
	}
}

// package main
//
// import (
// 	"context"
// 	"encoding/json"
// 	"errors"
// 	"fmt"
// 	"log/slog"
// 	"net"
// 	"net/http"
// 	"net/url"
// 	"os"
// 	"os/signal"
// 	"slices"
// 	"strconv"
// 	"strings"
// 	"sync"
// 	"sync/atomic"
// 	"syscall"
// 	"time"
//
// 	"golang.org/x/sync/singleflight"
//
// 	auditadapter "github.com/stefano478/AEGIS/gateway/internal/adapter/audit"
// 	cacheadapter "github.com/stefano478/AEGIS/gateway/internal/adapter/cache"
// 	detectoradapter "github.com/stefano478/AEGIS/gateway/internal/adapter/detector"
// 	mcpadapter "github.com/stefano478/AEGIS/gateway/internal/adapter/mcp"
// 	policyadapter "github.com/stefano478/AEGIS/gateway/internal/adapter/policy"
// 	"github.com/stefano478/AEGIS/gateway/internal/domain"
// 	"github.com/stefano478/AEGIS/gateway/internal/mediation"
// )
//
// const (
// 	// Allineati ai default di internal/adapter/detector/client.go.
// 	backendInitialBackoff = 200 * time.Millisecond
// 	backendMaxBackoff     = 2 * time.Second
//
// 	discoveryFlightKey       = "discover"
// 	maxDiscoveryEpochRetries = 2
//
// 	msgBackendNotReachable = "backend %q not reachable after %d attempts (%w): %w"
// )
//
// type backendConfig struct {
// 	ID  string
// 	URL string
// }
//
// type config struct {
// 	ListenAddr string
// 	LogLevel   slog.Level
//
// 	// Configurato via AEGIS_BACKENDS=id=url,id=url (es. mcp-honest=...,mcp-poisoned=...).
// 	// Il BackendID diventa il server_id del descrittore (wire.DescriptorFromTool).
// 	Backends              []backendConfig
// 	BackendStartupTimeout time.Duration
// 	MaxTools              int
// 	DisableStandaloneSSE  bool
// 	ListTimeout           time.Duration
// 	CallTimeout           time.Duration
//
// 	DetectorURL            string
// 	DetectorStartupTimeout time.Duration
// 	PolicyURL              string
// 	ExpectedPolicyID       string
// 	ExpectedPolicyVersion  string
//
// 	AuditPath string
// 	AuditSync bool
//
// 	CacheMaxEntries int
// 	CacheTTL        time.Duration
// 	DiscoveryTTL    time.Duration
//
// 	DetectTimeout  time.Duration
// 	PolicyTimeout  time.Duration
// 	VerifyTimeout  time.Duration
// 	MaxConcurrency int
//
// 	Stateless                  bool
// 	JSONResponse               bool
// 	SessionTimeout             time.Duration
// 	MaxRequestBodyBytes        int64
// 	DisableLocalhostProtection bool
// 	CrossOriginProtection      bool
// 	ShutdownTimeout            time.Duration
// }
//
// type discoveryResult struct {
// 	tools []domain.Tool
// 	epoch uint64
// }
//
// // refreshingBridge applica una finestra di validità (TTL + epoca di revoca)
// // davanti a detector.Refresh e DiscoverTools, coalescendo le richieste concorrenti
// // con singleflight. L'embedding di *mediationBridge promuove AuthorizeCall e
// // RecordCallOutcome.
// type refreshingBridge struct {
// 	*mediationBridge
// 	detector       *detectoradapter.Client
// 	refreshTimeout time.Duration
// 	registry       *mediation.Registry
// 	ttl            time.Duration
// 	log            *slog.Logger
//
// 	now func() time.Time // nil => time.Now (iniettabile nei test)
//
// 	sf singleflight.Group
//
// 	mu        sync.Mutex
// 	cached    []domain.Tool
// 	cachedAt  time.Time
// 	cachedEp  uint64
// 	hasCached bool
// }
//
// var (
// 	_ mcpadapter.ToolService         = (*refreshingBridge)(nil)
// 	_ mcpadapter.CallOutcomeRecorder = (*refreshingBridge)(nil)
// 	_ mediation.Backend              = (*mcpadapter.MultiBackend)(nil)
// )
//
// func (b *refreshingBridge) currentTime() time.Time {
// 	if b.now != nil {
// 		return b.now()
// 	}
// 	return time.Now()
// }
//
// func (b *refreshingBridge) loadCached(epoch uint64, now time.Time) ([]domain.Tool, bool) {
// 	if b.ttl <= 0 {
// 		return nil, false
// 	}
// 	b.mu.Lock()
// 	defer b.mu.Unlock()
// 	if !b.hasCached || b.cachedEp != epoch || !now.Before(b.cachedAt.Add(b.ttl)) {
// 		return nil, false
// 	}
// 	return cloneTools(b.cached), true
// }
//
// func (b *refreshingBridge) ListApprovedTools(ctx context.Context, meta mcpadapter.RequestMeta) ([]domain.Tool, error) {
// 	if err := ctx.Err(); err != nil {
// 		return nil, err
// 	}
//
// 	for attempt := 0; attempt <= maxDiscoveryEpochRetries; attempt++ {
// 		reqEpoch := b.registry.Epoch()
// 		if tools, ok := b.loadCached(reqEpoch, b.currentTime()); ok {
// 			return tools, nil
// 		}
//
// 		// DoChan + WithoutCancel: se il primo chiamante annulla il proprio context
// 		// non fa fallire gli altri in attesa, mentre chi annulla esce subito.
// 		ch := b.sf.DoChan(discoveryFlightKey, func() (any, error) {
// 			return b.refreshAndDiscover(context.WithoutCancel(ctx), meta)
// 		})
//
// 		select {
// 		case <-ctx.Done():
// 			return nil, ctx.Err()
// 		case res := <-ch:
// 			if res.Err != nil {
// 				return nil, res.Err
// 			}
// 			dr := res.Val.(discoveryResult)
// 			// Se una revoca è avvenuta dopo l'avvio di questo volo, non serviamo
// 			// una lista potenzialmente precedente al rug pull.
// 			if dr.epoch < reqEpoch {
// 				if attempt == maxDiscoveryEpochRetries {
// 					return nil, fmt.Errorf("discovery: %w", mediation.ErrCatalogStale)
// 				}
// 				continue
// 			}
// 			return cloneTools(dr.tools), nil
// 		}
// 	}
// 	return nil, fmt.Errorf("discovery: %w", mediation.ErrCatalogStale)
// }
//
// func (b *refreshingBridge) refreshAndDiscover(ctx context.Context, meta mcpadapter.RequestMeta) (discoveryResult, error) {
// 	rctx, cancel := context.WithTimeout(ctx, b.refreshTimeout)
// 	err := b.detector.Refresh(rctx)
// 	cancel()
// 	if err != nil {
// 		if ctx.Err() != nil {
// 			return discoveryResult{}, ctx.Err()
// 		}
// 		// Log e proseguimento: eventuali miss verso il detector falliranno in UNKNOWN.
// 		// Per fail-closed anche con cache calda quando /v1/version è irraggiungibile:
// 		// return discoveryResult{}, fmt.Errorf("refresh detector version: %w", err)
// 		if b.log != nil {
// 			b.log.WarnContext(ctx, "detector version refresh failed before discovery", "err", err)
// 		}
// 	}
//
// 	runEpoch := b.registry.Epoch()
// 	tools, err := b.mediationBridge.ListApprovedTools(ctx, meta)
// 	if err != nil {
// 		return discoveryResult{}, err
// 	}
//
// 	stored := cloneTools(tools)
// 	res := discoveryResult{tools: stored, epoch: runEpoch}
// 	if b.ttl > 0 {
// 		now := b.currentTime()
// 		b.mu.Lock()
// 		if b.registry.Epoch() == runEpoch && (!b.hasCached || runEpoch >= b.cachedEp) {
// 			b.cached = stored
// 			b.cachedAt = now
// 			b.cachedEp = runEpoch
// 			b.hasCached = true
// 		}
// 		b.mu.Unlock()
// 	}
// 	return res, nil
// }
//
// func cloneTools(in []domain.Tool) []domain.Tool {
// 	out := make([]domain.Tool, len(in))
// 	for i, t := range in {
// 		if raw, ok := t.InputSchema.(json.RawMessage); ok {
// 			t.InputSchema = slices.Clone(raw)
// 		} else if raw, ok := t.InputSchema.([]byte); ok {
// 			t.InputSchema = slices.Clone(raw)
// 		}
// 		if raw, ok := t.OutputSchema.(json.RawMessage); ok {
// 			t.OutputSchema = slices.Clone(raw)
// 		} else if raw, ok := t.OutputSchema.([]byte); ok {
// 			t.OutputSchema = slices.Clone(raw)
// 		}
// 		out[i] = t
// 	}
// 	return out
// }
//
// func main() {
// 	if err := run(); err != nil {
// 		slog.New(slog.NewJSONHandler(os.Stderr, nil)).Error("gateway stopped with error", "err", err)
// 		os.Exit(1)
// 	}
// }
//
// func run() error { return runWithListener(nil) }
//
// // runWithListener: se ln != nil viene usato al posto di net.Listen(cfg.ListenAddr).
// // Una volta partito Serve, httpSrv ne diventa proprietario (Shutdown lo chiude);
// // se la funzione esce prima di Serve, la chiusura di ln resta a carico del chiamante.
// func runWithListener(ln net.Listener) error {
// 	cfg, err := loadConfig()
// 	if err != nil {
// 		return fmt.Errorf("config: %w", err)
// 	}
//
// 	logger := slog.New(slog.NewJSONHandler(os.Stderr, &slog.HandlerOptions{
// 		Level: cfg.LogLevel,
// 	}))
// 	slog.SetDefault(logger)
//
// 	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
// 	defer stop()
//
// 	// 1) Audit sink aperto per primo => chiuso per ultimo (LIFO), così gli ultimi
// 	// eventi call_denied/call_outcome durante lo shutdown non vanno persi.
// 	auditSink, err := auditadapter.OpenJSONL(cfg.AuditPath, cfg.AuditSync)
// 	if err != nil {
// 		return fmt.Errorf("open audit sink: %w", err)
// 	}
// 	defer func() {
// 		if closeErr := auditSink.Close(); closeErr != nil {
// 			logger.Warn("audit sink close failed", "err", closeErr)
// 		}
// 	}()
//
// 	// 2) Policy adapter (validazione locale immediata; nessuna chiamata all'avvio).
// 	policyClient, err := policyadapter.New(policyadapter.Config{
// 		BaseURL:               cfg.PolicyURL,
// 		ExpectedPolicyID:      cfg.ExpectedPolicyID,
// 		ExpectedPolicyVersion: cfg.ExpectedPolicyVersion,
// 		MaxIdleConnsPerHost:   cfg.MaxConcurrency,
// 	})
// 	if err != nil {
// 		return fmt.Errorf("init policy adapter: %w", err)
// 	}
//
// 	// 3) Detector adapter: contatta /v1/version con retry fino a DetectorStartupTimeout.
// 	detectorClient, err := detectoradapter.New(ctx, detectoradapter.Config{
// 		BaseURL:             cfg.DetectorURL,
// 		StartupTimeout:      cfg.DetectorStartupTimeout,
// 		MaxIdleConnsPerHost: cfg.MaxConcurrency,
// 	}, logger)
// 	if err != nil {
// 		return fmt.Errorf("init detector adapter: %w", err)
// 	}
//
// 	// 4) Client MCP backend con context dedicato: restano vivi durante il graceful
// 	// shutdown HTTP, mentre startup timeout o segnali durante Connect abortiscono
// 	// subito solo il tentativo del backend corrente.
// 	backendCtx, backendCancel := context.WithCancel(context.Background())
// 	defer backendCancel()
//
// 	clients := make([]*mcpadapter.Client, 0, len(cfg.Backends))
// 	backendCancels := make([]context.CancelFunc, 0, len(cfg.Backends))
// 	router := make(mcpadapter.Router, len(cfg.Backends))
// 	backendDownCh := make(chan error, len(cfg.Backends))
//
// 	var (
// 		shuttingDown atomic.Bool
// 		downMu       sync.Mutex
// 		downBackends = make(map[string]struct{})
// 		waitWG       sync.WaitGroup
// 	)
// 	defer func() {
// 		shuttingDown.Store(true)
// 		for _, c := range clients {
// 			if closeErr := c.Close(); closeErr != nil {
// 				logger.Warn("backend client close failed", "backend", c.BackendID(), "err", closeErr)
// 			}
// 		}
// 		for _, c := range backendCancels {
// 			c()
// 		}
// 		backendCancel()
// 		waitWG.Wait()
// 	}()
//
// 	for _, b := range cfg.Backends {
// 		backendCfg := mcpadapter.DefaultClientConfig(b.ID, b.URL)
// 		backendCfg.MaxTools = cfg.MaxTools
// 		backendCfg.DisableStandaloneSSE = cfg.DisableStandaloneSSE
// 		backendCfg.ListTimeout = cfg.ListTimeout
// 		backendCfg.CallTimeout = cfg.CallTimeout
// 		backendCfg.Logger = logger
//
// 		bCtx, bCancel := context.WithCancel(backendCtx)
// 		client, connErr := connectBackendWithRetry(
// 			ctx,
// 			bCtx,
// 			bCancel,
// 			backendCfg,
// 			cfg.BackendStartupTimeout,
// 			logger,
// 		)
// 		if connErr != nil {
// 			bCancel()
// 			return fmt.Errorf("connect backend MCP %q: %w", b.ID, connErr)
// 		}
// 		backendCancels = append(backendCancels, bCancel)
// 		clients = append(clients, client)
// 		router[client.BackendID()] = client
//
// 		waitWG.Go(func() {
// 			waitErr := client.Wait()
// 			if shuttingDown.Load() {
// 				return
// 			}
// 			downMu.Lock()
// 			downBackends[client.BackendID()] = struct{}{}
// 			downMu.Unlock()
// 			logger.Error("backend MCP session terminated unexpectedly",
// 				"backend", client.BackendID(),
// 				"err", waitErr,
// 			)
// 			var downErr error
// 			if waitErr != nil {
// 				downErr = fmt.Errorf("backend MCP %q disconnected: %w", client.BackendID(), waitErr)
// 			} else {
// 				downErr = fmt.Errorf("backend MCP %q disconnected unexpectedly", client.BackendID())
// 			}
// 			select {
// 			case backendDownCh <- downErr:
// 			default:
// 			}
// 		})
// 	}
//
// 	multiBackend, err := mcpadapter.NewMultiBackend(clients...)
// 	if err != nil {
// 		return fmt.Errorf("init multi backend: %w", err)
// 	}
//
// 	// 5) Cache LRU in-memory (soddisfa direttamente mediation.Cache) e core di mediazione.
// 	verdictCache := cacheadapter.New(cfg.CacheMaxEntries, cfg.CacheTTL)
// 	registry := mediation.NewRegistry()
//
// 	svc, err := mediation.New(mediation.Deps{
// 		Backend:  multiBackend,
// 		Detector: detectorClient,
// 		Policy:   policyClient,
// 		Cache:    verdictCache,
// 		Audit:    auditSink,
// 		Registry: registry,
// 		Log:      logger,
// 	}, cfg.DetectTimeout, cfg.PolicyTimeout, cfg.VerifyTimeout, cfg.MaxConcurrency)
// 	if err != nil {
// 		return fmt.Errorf("init mediation service: %w", err)
// 	}
//
// 	// 6) Server MCP proxy + endpoint HTTP (/health e /mcp).
// 	bridge := &refreshingBridge{
// 		mediationBridge: &mediationBridge{svc: svc},
// 		detector:        detectorClient,
// 		refreshTimeout:  cfg.DetectTimeout,
// 		registry:        registry,
// 		ttl:             cfg.DiscoveryTTL,
// 		log:             logger,
// 	}
//
// 	srvCfg := mcpadapter.DefaultServerConfig()
// 	srvCfg.Stateless = cfg.Stateless
// 	srvCfg.JSONResponse = cfg.JSONResponse
// 	srvCfg.SessionTimeout = cfg.SessionTimeout
// 	srvCfg.MaxRequestBodyBytes = cfg.MaxRequestBodyBytes
// 	srvCfg.DisableLocalhostProtection = cfg.DisableLocalhostProtection
// 	srvCfg.EnableCrossOriginProtection = cfg.CrossOriginProtection
// 	srvCfg.PropagateRequestCancellation = true
// 	srvCfg.Logger = logger
// 	srvCfg.HealthCheck = healthCheckFor(&downMu, downBackends)
//
// 	mcpSrv, err := mcpadapter.NewServer(bridge, router, srvCfg)
// 	if err != nil {
// 		return fmt.Errorf("init MCP server: %w", err)
// 	}
// 	httpSrv := mcpSrv.NewHTTPServer(cfg.ListenAddr)
//
// 	if ln == nil {
// 		ln, err = net.Listen("tcp", cfg.ListenAddr)
// 		if err != nil {
// 			return fmt.Errorf("listen on %s: %w", cfg.ListenAddr, err)
// 		}
// 	}
//
// 	errCh := make(chan error, 1)
// 	go func() {
// 		if serveErr := httpSrv.Serve(ln); serveErr != nil && !errors.Is(serveErr, http.ErrServerClosed) {
// 			errCh <- serveErr
// 		}
// 	}()
//
// 	backendList := make([]string, len(cfg.Backends))
// 	for i, b := range cfg.Backends {
// 		backendList[i] = b.ID + "=" + b.URL
// 	}
// 	logger.Info("AEGIS gateway started",
// 		"listen", ln.Addr().String(),
// 		"backends", backendList,
// 		"detector_url", cfg.DetectorURL,
// 		"detector_version", detectorClient.Version(),
// 		"policy_url", cfg.PolicyURL,
// 		"audit_path", cfg.AuditPath,
// 		"cache_max_entries", cfg.CacheMaxEntries,
// 		"cache_ttl", cfg.CacheTTL.String(),
// 		"discovery_ttl", cfg.DiscoveryTTL.String(),
// 		"stateless", cfg.Stateless,
// 		"json_response", cfg.JSONResponse,
// 	)
//
// 	var exitErr error
// 	select {
// 	case serveErr := <-errCh:
// 		return fmt.Errorf("http server: %w", serveErr)
// 	case downErr := <-backendDownCh:
// 		exitErr = downErr
// 		logger.Warn("backend MCP disconnected; exiting for restart", "err", downErr)
// 	case <-ctx.Done():
// 		shuttingDown.Store(true)
// 		logger.Info("shutdown signal received", "reason", ctx.Err())
// 	}
//
// 	shutdownCtx, shutdownCancel := context.WithTimeout(context.Background(), cfg.ShutdownTimeout)
// 	defer shutdownCancel()
// 	if err := httpSrv.Shutdown(shutdownCtx); err != nil {
// 		logger.Warn("graceful shutdown timed out; forcing close", "err", err)
// 		if closeErr := httpSrv.Close(); closeErr != nil {
// 			if exitErr != nil {
// 				return fmt.Errorf("%w (http shutdown: %v; force close: %v)", exitErr, err, closeErr)
// 			}
// 			return fmt.Errorf("http shutdown: %w (force close: %v)", err, closeErr)
// 		}
// 	}
//
// 	if exitErr != nil {
// 		return exitErr
// 	}
// 	logger.Info("AEGIS gateway stopped cleanly")
// 	return nil
// }
//
// // healthCheckFor restituisce la funzione di readiness per GET /health, elencando
// // in ordine lessicografico gli eventuali backend MCP disconnessi.
// func healthCheckFor(downMu *sync.Mutex, downBackends map[string]struct{}) func(context.Context) error {
// 	return func(context.Context) error {
// 		downMu.Lock()
// 		if len(downBackends) == 0 {
// 			downMu.Unlock()
// 			return nil
// 		}
// 		ids := make([]string, 0, len(downBackends))
// 		for id := range downBackends {
// 			ids = append(ids, id)
// 		}
// 		downMu.Unlock()
// 		slices.Sort(ids)
// 		return fmt.Errorf("backend MCP disconnected: %s", strings.Join(ids, ", "))
// 	}
// }
//
// // connectBackendWithRetry apre la sessione MCP con retry e backoff esponenziale
// // entro startupTimeout. Passa backendCtx (e non sctx) a mcpadapter.Connect così
// // lo stream SSE standalone resta vivo dopo lo startup; sctx cancella backendCtx
// // solo finché il singolo tentativo di Connect è in corso.
// func connectBackendWithRetry(
// 	signalCtx context.Context,
// 	backendCtx context.Context,
// 	cancelBackend context.CancelFunc,
// 	cfg mcpadapter.ClientConfig,
// 	startupTimeout time.Duration,
// 	logger *slog.Logger,
// ) (*mcpadapter.Client, error) {
// 	sctx, cancel := context.WithTimeout(signalCtx, startupTimeout)
// 	defer cancel()
//
// 	backoff := backendInitialBackoff
// 	for attempt := 1; ; attempt++ {
// 		if err := sctx.Err(); err != nil {
// 			return nil, fmt.Errorf("backend %q startup aborted before attempt %d: %w", cfg.BackendID, attempt, err)
// 		}
//
// 		stopCancel := context.AfterFunc(sctx, cancelBackend)
// 		client, err := mcpadapter.Connect(backendCtx, cfg)
// 		stopped := stopCancel()
//
// 		if err == nil {
// 			// Se sctx è scaduto proprio mentre Connect terminava, backendCtx
// 			// potrebbe essere già stato cancellato: chiude subito e fallisce.
// 			if !stopped || sctx.Err() != nil {
// 				_ = client.Close()
// 				if ctxErr := sctx.Err(); ctxErr != nil {
// 					return nil, fmt.Errorf("backend %q connected after startup deadline/cancel: %w", cfg.BackendID, ctxErr)
// 				}
// 				return nil, fmt.Errorf("backend %q startup canceled", cfg.BackendID)
// 			}
// 			if attempt > 1 {
// 				logger.Info("backend MCP reachable after retry",
// 					"backend", cfg.BackendID,
// 					"attempts", attempt,
// 				)
// 			}
// 			return client, nil
// 		}
//
// 		// Errori di configurazione locale: inutile attendere fino a startupTimeout.
// 		if errors.Is(err, mcpadapter.ErrEmptyBackend) ||
// 			errors.Is(err, mcpadapter.ErrInvalidEndpoint) ||
// 			errors.Is(err, mcpadapter.ErrNegativeLimit) {
// 			return nil, err
// 		}
//
// 		if ctxErr := sctx.Err(); ctxErr != nil {
// 			return nil, fmt.Errorf(msgBackendNotReachable, cfg.BackendID, attempt, ctxErr, err)
// 		}
//
// 		logger.Warn("backend MCP not reachable yet",
// 			"backend", cfg.BackendID,
// 			"attempt", attempt,
// 			"retry_in", backoff.String(),
// 			"err", err,
// 		)
//
// 		timer := time.NewTimer(backoff)
// 		select {
// 		case <-timer.C:
// 		case <-sctx.Done():
// 			timer.Stop()
// 			return nil, fmt.Errorf(msgBackendNotReachable, cfg.BackendID, attempt, sctx.Err(), err)
// 		}
// 		backoff = min(backoff*2, backendMaxBackoff)
// 	}
// }
//
// func loadConfig() (config, error) {
// 	var err error
// 	cfg := config{
// 		ListenAddr: envString("AEGIS_LISTEN_ADDR", "127.0.0.1:8080"),
//
// 		DetectorURL:           envString("AEGIS_DETECTOR_URL", "http://127.0.0.1:8000"),
// 		PolicyURL:             envString("AEGIS_POLICY_URL", "http://127.0.0.1:8001"),
// 		ExpectedPolicyID:      strings.TrimSpace(os.Getenv("AEGIS_EXPECTED_POLICY_ID")),
// 		ExpectedPolicyVersion: strings.TrimSpace(os.Getenv("AEGIS_EXPECTED_POLICY_VERSION")),
//
// 		AuditPath: envString("AEGIS_AUDIT_PATH", "./data/audit.jsonl"),
// 	}
//
// 	if cfg.Backends, err = loadBackends(); err != nil {
// 		return config{}, err
// 	}
// 	if cfg.LogLevel, err = envLogLevel("AEGIS_LOG_LEVEL", slog.LevelInfo); err != nil {
// 		return config{}, err
// 	}
// 	if cfg.BackendStartupTimeout, err = envDuration("AEGIS_BACKEND_STARTUP_TIMEOUT", 30*time.Second); err != nil {
// 		return config{}, err
// 	}
// 	if cfg.MaxTools, err = envInt("AEGIS_MAX_TOOLS", 1000); err != nil {
// 		return config{}, err
// 	}
// 	if cfg.DisableStandaloneSSE, err = envBool("AEGIS_DISABLE_STANDALONE_SSE", false); err != nil {
// 		return config{}, err
// 	}
// 	if cfg.ListTimeout, err = envDuration("AEGIS_LIST_TIMEOUT", 10*time.Second); err != nil {
// 		return config{}, err
// 	}
// 	if cfg.CallTimeout, err = envDuration("AEGIS_CALL_TIMEOUT", 30*time.Second); err != nil {
// 		return config{}, err
// 	}
// 	if cfg.DetectorStartupTimeout, err = envDuration("AEGIS_DETECTOR_STARTUP_TIMEOUT", 30*time.Second); err != nil {
// 		return config{}, err
// 	}
// 	if cfg.AuditSync, err = envBool("AEGIS_AUDIT_SYNC", true); err != nil {
// 		return config{}, err
// 	}
// 	if cfg.CacheMaxEntries, err = envInt("AEGIS_CACHE_MAX_ENTRIES", 1024); err != nil {
// 		return config{}, err
// 	}
// 	if cfg.CacheTTL, err = envDuration("AEGIS_CACHE_TTL", 10*time.Minute); err != nil {
// 		return config{}, err
// 	}
// 	if cfg.DiscoveryTTL, err = envDuration("AEGIS_DISCOVERY_TTL", 5*time.Second); err != nil {
// 		return config{}, err
// 	}
// 	if cfg.DetectTimeout, err = envDuration("AEGIS_DETECT_TIMEOUT", 2*time.Second); err != nil {
// 		return config{}, err
// 	}
// 	if cfg.PolicyTimeout, err = envDuration("AEGIS_POLICY_TIMEOUT", 3*time.Second); err != nil {
// 		return config{}, err
// 	}
// 	if cfg.VerifyTimeout, err = envDuration("AEGIS_VERIFY_TIMEOUT", 5*time.Second); err != nil {
// 		return config{}, err
// 	}
// 	if cfg.MaxConcurrency, err = envInt("AEGIS_MAX_CONCURRENCY", 4); err != nil {
// 		return config{}, err
// 	}
// 	if cfg.Stateless, err = envBool("AEGIS_STATELESS", false); err != nil {
// 		return config{}, err
// 	}
// 	if cfg.JSONResponse, err = envBool("AEGIS_JSON_RESPONSE", false); err != nil {
// 		return config{}, err
// 	}
// 	if cfg.SessionTimeout, err = envDuration("AEGIS_SESSION_TIMEOUT", 15*time.Minute); err != nil {
// 		return config{}, err
// 	}
// 	if cfg.MaxRequestBodyBytes, err = envInt64("AEGIS_MAX_REQUEST_BODY_BYTES", 1<<20); err != nil {
// 		return config{}, err
// 	}
// 	if cfg.DisableLocalhostProtection, err = envBool("AEGIS_DISABLE_LOCALHOST_PROTECTION", false); err != nil {
// 		return config{}, err
// 	}
// 	if cfg.CrossOriginProtection, err = envBool("AEGIS_CROSS_ORIGIN_PROTECTION", false); err != nil {
// 		return config{}, err
// 	}
// 	if cfg.ShutdownTimeout, err = envDuration("AEGIS_SHUTDOWN_TIMEOUT", 10*time.Second); err != nil {
// 		return config{}, err
// 	}
//
// 	if cfg.DetectTimeout <= 0 || cfg.PolicyTimeout <= 0 || cfg.VerifyTimeout <= 0 ||
// 		cfg.ListTimeout <= 0 || cfg.CallTimeout <= 0 || cfg.ShutdownTimeout <= 0 ||
// 		cfg.DetectorStartupTimeout <= 0 || cfg.BackendStartupTimeout <= 0 {
// 		return config{}, errors.New("all timeouts must be positive")
// 	}
// 	if cfg.MaxConcurrency <= 0 || cfg.MaxTools <= 0 || cfg.MaxRequestBodyBytes <= 0 || cfg.CacheMaxEntries <= 0 {
// 		return config{}, errors.New("AEGIS_MAX_CONCURRENCY, AEGIS_MAX_TOOLS, AEGIS_MAX_REQUEST_BODY_BYTES and AEGIS_CACHE_MAX_ENTRIES must be positive")
// 	}
// 	if cfg.CacheTTL < 0 || cfg.DiscoveryTTL < 0 {
// 		return config{}, errors.New("AEGIS_CACHE_TTL and AEGIS_DISCOVERY_TTL cannot be negative")
// 	}
// 	if !cfg.Stateless && cfg.SessionTimeout <= 0 {
// 		return config{}, errors.New("AEGIS_SESSION_TIMEOUT must be positive in stateful mode")
// 	}
//
// 	return cfg, nil
// }
//
// func loadBackends() ([]backendConfig, error) {
// 	if raw := strings.TrimSpace(os.Getenv("AEGIS_BACKENDS")); raw != "" {
// 		return parseBackends(raw)
// 	}
// 	// Fallback per ambienti esistenti con singolo backend.
// 	id := envString("AEGIS_BACKEND_ID", "backend")
// 	endpoint := strings.TrimSpace(os.Getenv("AEGIS_BACKEND_URL"))
// 	if endpoint == "" {
// 		return nil, errors.New("AEGIS_BACKENDS or AEGIS_BACKEND_URL is required")
// 	}
// 	if err := validateBackendURL(endpoint); err != nil {
// 		return nil, fmt.Errorf("AEGIS_BACKEND_URL=%q: %w", endpoint, err)
// 	}
// 	return []backendConfig{{ID: id, URL: endpoint}}, nil
// }
//
// func parseBackends(raw string) ([]backendConfig, error) {
// 	parts := strings.Split(raw, ",")
// 	out := make([]backendConfig, 0, len(parts))
// 	seen := make(map[string]struct{}, len(parts))
// 	for i, part := range parts {
// 		entry := strings.TrimSpace(part)
// 		if entry == "" {
// 			return nil, fmt.Errorf("AEGIS_BACKENDS: empty entry at position %d", i+1)
// 		}
// 		id, endpoint, ok := strings.Cut(entry, "=")
// 		id = strings.TrimSpace(id)
// 		endpoint = strings.TrimSpace(endpoint)
// 		if !ok || id == "" || endpoint == "" {
// 			return nil, fmt.Errorf("AEGIS_BACKENDS: invalid entry %q (expected id=url, e.g. mcp-honest=http://127.0.0.1:9001/mcp)", entry)
// 		}
// 		if strings.ContainsAny(id, " \t\r\n") {
// 			return nil, fmt.Errorf("AEGIS_BACKENDS: backend id %q cannot contain whitespace", id)
// 		}
// 		if _, dup := seen[id]; dup {
// 			return nil, fmt.Errorf("AEGIS_BACKENDS: duplicate backend id %q", id)
// 		}
// 		if err := validateBackendURL(endpoint); err != nil {
// 			return nil, fmt.Errorf("AEGIS_BACKENDS: backend %q URL %q: %w", id, endpoint, err)
// 		}
// 		seen[id] = struct{}{}
// 		out = append(out, backendConfig{ID: id, URL: endpoint})
// 	}
// 	return out, nil
// }
//
// func validateBackendURL(raw string) error {
// 	u, err := url.Parse(raw)
// 	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
// 		return errors.New("expected http or https URL with host")
// 	}
// 	return nil
// }
//
// func envString(key, fallback string) string {
// 	v, ok := os.LookupEnv(key)
// 	if !ok || strings.TrimSpace(v) == "" {
// 		return fallback
// 	}
// 	return strings.TrimSpace(v)
// }
//
// func envBool(key string, fallback bool) (bool, error) {
// 	v, ok := os.LookupEnv(key)
// 	if !ok || strings.TrimSpace(v) == "" {
// 		return fallback, nil
// 	}
// 	parsed, err := strconv.ParseBool(strings.TrimSpace(v))
// 	if err != nil {
// 		return false, fmt.Errorf("%s=%q: %w", key, v, err)
// 	}
// 	return parsed, nil
// }
//
// func envInt(key string, fallback int) (int, error) {
// 	v, ok := os.LookupEnv(key)
// 	if !ok || strings.TrimSpace(v) == "" {
// 		return fallback, nil
// 	}
// 	parsed, err := strconv.Atoi(strings.TrimSpace(v))
// 	if err != nil {
// 		return 0, fmt.Errorf("%s=%q: %w", key, v, err)
// 	}
// 	return parsed, nil
// }
//
// func envInt64(key string, fallback int64) (int64, error) {
// 	v, ok := os.LookupEnv(key)
// 	if !ok || strings.TrimSpace(v) == "" {
// 		return fallback, nil
// 	}
// 	parsed, err := strconv.ParseInt(strings.TrimSpace(v), 10, 64)
// 	if err != nil {
// 		return 0, fmt.Errorf("%s=%q: %w", key, v, err)
// 	}
// 	return parsed, nil
// }
//
// func envDuration(key string, fallback time.Duration) (time.Duration, error) {
// 	v, ok := os.LookupEnv(key)
// 	if !ok || strings.TrimSpace(v) == "" {
// 		return fallback, nil
// 	}
// 	parsed, err := time.ParseDuration(strings.TrimSpace(v))
// 	if err != nil {
// 		return 0, fmt.Errorf("%s=%q: %w", key, v, err)
// 	}
// 	return parsed, nil
// }
//
// func envLogLevel(key string, fallback slog.Level) (slog.Level, error) {
// 	v, ok := os.LookupEnv(key)
// 	if !ok || strings.TrimSpace(v) == "" {
// 		return fallback, nil
// 	}
// 	switch strings.ToLower(strings.TrimSpace(v)) {
// 	case "debug":
// 		return slog.LevelDebug, nil
// 	case "info":
// 		return slog.LevelInfo, nil
// 	case "warn":
// 		return slog.LevelWarn, nil
// 	case "error":
// 		return slog.LevelError, nil
// 	default:
// 		return 0, fmt.Errorf("%s=%q: expected debug|info|warn|error", key, v)
// 	}
// }
