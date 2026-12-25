package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	mcpadapter "github.com/stefano478/AEGIS/gateway/internal/adapter/mcp"
)

type fakeBackendOpts struct {
	stateless  bool
	failBefore int // se > 0, i tentativi logici < failBefore rispondono 503
	alwaysFail bool
	hang       bool
	onAttempt  func(attempt int)
}

type fakeMCPBackend struct {
	id        string
	srv       *httptest.Server
	hangDone  chan struct{}
	closeOnce sync.Once

	mu          sync.Mutex
	attemptCnt  int
	sawDiscover bool
}

func newFakeMCPBackend(t *testing.T, id string, opts fakeBackendOpts) *fakeMCPBackend {
	t.Helper()

	mcpSrv := mcp.NewServer(&mcp.Implementation{
		Name:    id,
		Version: "0.1.0",
	}, &mcp.ServerOptions{
		Capabilities: &mcp.ServerCapabilities{
			Tools: &mcp.ToolCapabilities{ListChanged: false},
		},
	})

	streamOpts := &mcp.StreamableHTTPOptions{
		Stateless:    opts.stateless,
		JSONResponse: true,
	}
	if !opts.stateless {
		streamOpts.SessionTimeout = time.Minute
	}
	handler := mcp.NewStreamableHTTPHandler(func(*http.Request) *mcp.Server {
		return mcpSrv
	}, streamOpts)

	b := &fakeMCPBackend{id: id, hangDone: make(chan struct{})}
	b.srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if opts.hang {
			select {
			case <-r.Context().Done():
			case <-b.hangDone:
			}
			return
		}
		if r.Method == http.MethodPost {
			origBody := r.Body
			body, err := io.ReadAll(origBody)
			_ = origBody.Close()
			if err != nil {
				http.Error(w, "read body failed", http.StatusInternalServerError)
				return
			}
			r.Body = io.NopCloser(bytes.NewReader(body))

			var rpc struct {
				Method string `json:"method"`
			}
			if json.Unmarshal(body, &rpc) == nil {
				var attempt int
				counts := false
				b.mu.Lock()
				switch rpc.Method {
				case "server/discover":
					// Un tentativo logico = server/discover + eventuale initialize di fallback.
					b.attemptCnt++
					attempt = b.attemptCnt
					b.sawDiscover = true
					counts = true
				case "initialize":
					if !b.sawDiscover {
						b.attemptCnt++
					}
					b.sawDiscover = false
					attempt = b.attemptCnt
					counts = true
				}
				b.mu.Unlock()

				if counts && opts.onAttempt != nil {
					opts.onAttempt(attempt)
				}
				if counts && (opts.alwaysFail || (opts.failBefore > 0 && attempt < opts.failBefore)) {
					http.Error(w, "backend warming up", http.StatusServiceUnavailable)
					return
				}
			}
		}
		handler.ServeHTTP(w, r)
	}))

	t.Cleanup(b.close)
	return b
}

func (b *fakeMCPBackend) attempts() int {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.attemptCnt
}

func (b *fakeMCPBackend) close() {
	b.closeOnce.Do(func() {
		close(b.hangDone)
		b.srv.CloseClientConnections()
		b.srv.Close()
	})
}

func assertBackendNotReachableErr(t *testing.T, err error, backendID string, wantAttempts int, wantCtxErr error) {
	t.Helper()
	if err == nil {
		t.Fatal("expected error, got nil")
	}
	if !errors.Is(err, wantCtxErr) {
		t.Fatalf("err = %v, want errors.Is(_, %v)", err, wantCtxErr)
	}
	if wantAttempts > 0 {
		tpl := strings.TrimSuffix(strings.Replace(msgBackendNotReachable, "%w", "%s", 1), "%w")
		wantPrefix := fmt.Sprintf(tpl, backendID, wantAttempts, wantCtxErr)
		if !strings.HasPrefix(err.Error(), wantPrefix) {
			t.Fatalf("err = %q, want prefix %q", err.Error(), wantPrefix)
		}
		return
	}
	beforeCount, afterCount, ok := strings.Cut(msgBackendNotReachable, "%d")
	if !ok {
		t.Fatalf("msgBackendNotReachable = %q missing %%d", msgBackendNotReachable)
	}
	wantPrefix := fmt.Sprintf(beforeCount, backendID)
	afterTpl := strings.TrimSuffix(strings.Replace(afterCount, "%w", "%s", 1), "%w")
	wantMid := fmt.Sprintf(afterTpl, wantCtxErr)
	if !strings.HasPrefix(err.Error(), wantPrefix) || !strings.Contains(err.Error(), wantMid) {
		t.Fatalf("err = %q, want prefix %q and substring %q", err.Error(), wantPrefix, wantMid)
	}
}

func TestParseBackends(t *testing.T) {
	cases := []struct {
		name            string
		raw             string
		want            []backendConfig
		wantErrContains string
	}{
		{
			name: "single valid entry",
			raw:  "mcp-honest=http://127.0.0.1:9001/mcp",
			want: []backendConfig{{ID: "mcp-honest", URL: "http://127.0.0.1:9001/mcp"}},
		},
		{
			name: "multiple entries with whitespace and query param",
			raw:  " mcp-honest = http://127.0.0.1:9001/mcp?token=abc , mcp-poisoned = https://127.0.0.1:9443/mcp ",
			want: []backendConfig{
				{ID: "mcp-honest", URL: "http://127.0.0.1:9001/mcp?token=abc"},
				{ID: "mcp-poisoned", URL: "https://127.0.0.1:9443/mcp"},
			},
		},
		{
			name:            "trailing empty entry",
			raw:             "mcp-honest=http://127.0.0.1:9001/mcp,",
			wantErrContains: "empty entry at position 2",
		},
		{
			name:            "middle empty entry",
			raw:             "mcp-a=http://127.0.0.1:9001/mcp, ,mcp-b=http://127.0.0.1:9002/mcp",
			wantErrContains: "empty entry at position 2",
		},
		{
			name:            "missing equals",
			raw:             "mcp-honest",
			wantErrContains: "invalid entry",
		},
		{
			name:            "empty id",
			raw:             "=http://127.0.0.1:9001/mcp",
			wantErrContains: "invalid entry",
		},
		{
			name:            "empty url",
			raw:             "mcp-honest=",
			wantErrContains: "invalid entry",
		},
		{
			name:            "whitespace in id",
			raw:             "mcp honest=http://127.0.0.1:9001/mcp",
			wantErrContains: "cannot contain whitespace",
		},
		{
			name:            "tab in id",
			raw:             "mcp\thonest=http://127.0.0.1:9001/mcp",
			wantErrContains: "cannot contain whitespace",
		},
		{
			name:            "duplicate id",
			raw:             "mcp-a=http://127.0.0.1:9001/mcp,mcp-a=http://127.0.0.1:9002/mcp",
			wantErrContains: "duplicate backend id",
		},
		{
			name:            "unsupported scheme",
			raw:             "mcp-a=ftp://127.0.0.1:9001/mcp",
			wantErrContains: "expected http or https URL with host",
		},
		{
			name:            "missing host",
			raw:             "mcp-a=http://",
			wantErrContains: "expected http or https URL with host",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got, err := parseBackends(tc.raw)
			if tc.wantErrContains != "" {
				if err == nil {
					t.Fatalf("parseBackends(%q) err = nil, want substring %q", tc.raw, tc.wantErrContains)
				}
				if !strings.Contains(err.Error(), tc.wantErrContains) {
					t.Fatalf("parseBackends(%q) err = %q, want substring %q", tc.raw, err.Error(), tc.wantErrContains)
				}
				return
			}
			if err != nil {
				t.Fatalf("parseBackends(%q) unexpected err = %v", tc.raw, err)
			}
			if !slices.Equal(got, tc.want) {
				t.Fatalf("parseBackends(%q) = %+v, want %+v", tc.raw, got, tc.want)
			}
		})
	}
}

func TestLoadBackends(t *testing.T) {
	cases := []struct {
		name            string
		backends        string
		backendID       string
		backendURL      string
		want            []backendConfig
		wantErrContains string
	}{
		{
			name:       "AEGIS_BACKENDS takes precedence",
			backends:   "mcp-a=http://127.0.0.1:9001/mcp, mcp-b=https://example.com/mcp",
			backendID:  "ignored",
			backendURL: "http://127.0.0.1:9999/mcp",
			want: []backendConfig{
				{ID: "mcp-a", URL: "http://127.0.0.1:9001/mcp"},
				{ID: "mcp-b", URL: "https://example.com/mcp"},
			},
		},
		{
			name:            "AEGIS_BACKENDS invalid returns error",
			backends:        "broken-entry",
			backendURL:      "http://127.0.0.1:9999/mcp",
			wantErrContains: "invalid entry",
		},
		{
			name:            "missing both AEGIS_BACKENDS and AEGIS_BACKEND_URL",
			wantErrContains: "AEGIS_BACKENDS or AEGIS_BACKEND_URL is required",
		},
		{
			name:       "fallback single backend with default id",
			backendURL: "http://127.0.0.1:9001/mcp",
			want: []backendConfig{
				{ID: "backend", URL: "http://127.0.0.1:9001/mcp"},
			},
		},
		{
			name:       "fallback single backend with custom id",
			backendID:  "mcp-single",
			backendURL: "https://127.0.0.1:9443/mcp",
			want: []backendConfig{
				{ID: "mcp-single", URL: "https://127.0.0.1:9443/mcp"},
			},
		},
		{
			name:            "fallback single backend with invalid URL",
			backendURL:      "ftp://127.0.0.1:9001/mcp",
			wantErrContains: "expected http or https URL with host",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Setenv("AEGIS_BACKENDS", tc.backends)
			t.Setenv("AEGIS_BACKEND_ID", tc.backendID)
			t.Setenv("AEGIS_BACKEND_URL", tc.backendURL)

			got, err := loadBackends()
			if tc.wantErrContains != "" {
				if err == nil {
					t.Fatalf("loadBackends() err = nil, want substring %q", tc.wantErrContains)
				}
				if !strings.Contains(err.Error(), tc.wantErrContains) {
					t.Fatalf("loadBackends() err = %q, want substring %q", err.Error(), tc.wantErrContains)
				}
				return
			}
			if err != nil {
				t.Fatalf("loadBackends() unexpected err = %v", err)
			}
			if !slices.Equal(got, tc.want) {
				t.Fatalf("loadBackends() = %+v, want %+v", got, tc.want)
			}
		})
	}
}

func TestHealthCheckFor(t *testing.T) {
	var mu sync.Mutex
	down := make(map[string]struct{})
	check := healthCheckFor(&mu, down)

	if err := check(context.Background()); err != nil {
		t.Fatalf("empty downBackends: err = %v, want nil", err)
	}

	mu.Lock()
	down["mcp-poisoned"] = struct{}{}
	mu.Unlock()

	err := check(context.Background())
	want := "backend MCP disconnected: mcp-poisoned"
	if err == nil || err.Error() != want {
		t.Fatalf("single down backend: err = %v, want %q", err, want)
	}

	mu.Lock()
	down["mcp-alpha"] = struct{}{}
	down["mcp-honest"] = struct{}{}
	mu.Unlock()

	err = check(context.Background())
	want = "backend MCP disconnected: mcp-alpha, mcp-honest, mcp-poisoned"
	if err == nil || err.Error() != want {
		t.Fatalf("multiple down backends: err = %v, want %q", err, want)
	}
}

func TestConnectBackendWithRetry(t *testing.T) {
	quietLogger := slog.New(slog.DiscardHandler)

	t.Run("retries until backend becomes ready", func(t *testing.T) {
		backend := newFakeMCPBackend(t, "mcp-retry", fakeBackendOpts{
			stateless:  false,
			failBefore: 3,
		})

		bCtx, bCancel := context.WithCancel(context.Background())
		t.Cleanup(bCancel)

		cfg := mcpadapter.DefaultClientConfig("mcp-retry", backend.srv.URL)
		cfg.DisableStandaloneSSE = false

		client, err := connectBackendWithRetry(context.Background(), bCtx, bCancel, cfg, 5*time.Second, quietLogger)
		if err != nil {
			t.Fatalf("connectBackendWithRetry() unexpected err = %v", err)
		}
		// Registrato dopo backend.close e bCancel (LIFO): chiude prima il client.
		t.Cleanup(func() { _ = client.Close() })

		if bCtx.Err() != nil {
			t.Fatalf("backendCtx canceled after successful connect: %v", bCtx.Err())
		}
		if got := backend.attempts(); got != 3 {
			t.Fatalf("logical connect attempts = %d, want 3", got)
		}
		if _, err := client.ListTools(context.Background()); err != nil {
			t.Fatalf("ListTools() unexpected err = %v", err)
		}
		if got := backend.attempts(); got != 3 {
			t.Fatalf("logical connect attempts changed after ListTools: got %d, want 3", got)
		}
	})

	t.Run("exhausts startup budget", func(t *testing.T) {
		backend := newFakeMCPBackend(t, "mcp-budget", fakeBackendOpts{
			stateless:  true,
			alwaysFail: true,
		})

		bCtx, bCancel := context.WithCancel(context.Background())
		defer bCancel()

		cfg := mcpadapter.DefaultClientConfig("mcp-budget", backend.srv.URL)
		cfg.DisableStandaloneSSE = true

		start := time.Now()
		client, err := connectBackendWithRetry(context.Background(), bCtx, bCancel, cfg, 450*time.Millisecond, quietLogger)
		if client != nil {
			_ = client.Close()
		}
		elapsed := time.Since(start)

		// Non verifichiamo bCtx.Err() qui: se la scadenza di 450ms cade durante un
		// Connect anziché nel backoff, context.AfterFunc cancella legittimamente bCtx.
		assertBackendNotReachableErr(t, err, cfg.BackendID, 0, context.DeadlineExceeded)
		if got := backend.attempts(); got < 1 {
			t.Fatalf("logical connect attempts = %d, want >= 1", got)
		}
		if elapsed > 2*time.Second {
			t.Fatalf("startup took %v, expected near 450ms budget", elapsed)
		}
	})

	t.Run("signal cancellation aborts retry promptly", func(t *testing.T) {
		signalCtx, cancel := context.WithCancel(context.Background())
		defer cancel()

		var cancelOnce sync.Once
		backend := newFakeMCPBackend(t, "mcp-cancel", fakeBackendOpts{
			stateless:  true,
			alwaysFail: true,
			onAttempt: func(int) {
				cancelOnce.Do(cancel)
			},
		})

		bCtx, bCancel := context.WithCancel(context.Background())
		defer bCancel()

		cfg := mcpadapter.DefaultClientConfig("mcp-cancel", backend.srv.URL)
		cfg.DisableStandaloneSSE = true

		start := time.Now()
		client, err := connectBackendWithRetry(signalCtx, bCtx, bCancel, cfg, 5*time.Second, quietLogger)
		if client != nil {
			_ = client.Close()
		}
		elapsed := time.Since(start)

		assertBackendNotReachableErr(t, err, cfg.BackendID, 1, context.Canceled)
		if elapsed > 2*time.Second {
			t.Fatalf("cancel took %v, expected prompt abort", elapsed)
		}
	})

	t.Run("deadline during hanging connect cancels backendCtx", func(t *testing.T) {
		backend := newFakeMCPBackend(t, "mcp-hang", fakeBackendOpts{
			stateless: true,
			hang:      true,
		})

		bCtx, bCancel := context.WithCancel(context.Background())
		defer bCancel()

		cfg := mcpadapter.DefaultClientConfig("mcp-hang", backend.srv.URL)
		cfg.DisableStandaloneSSE = true

		start := time.Now()
		client, err := connectBackendWithRetry(context.Background(), bCtx, bCancel, cfg, 80*time.Millisecond, quietLogger)
		if client != nil {
			_ = client.Close()
		}
		elapsed := time.Since(start)

		assertBackendNotReachableErr(t, err, cfg.BackendID, 1, context.DeadlineExceeded)
		if bCtx.Err() == nil {
			t.Fatal("expected backendCtx to be canceled when deadline fired during Connect")
		}
		if elapsed > 2*time.Second {
			t.Fatalf("hanging connect took %v, expected abort near 80ms", elapsed)
		}
	})

	t.Run("local config error fails fast without retry", func(t *testing.T) {
		cases := []struct {
			name    string
			cfg     mcpadapter.ClientConfig
			wantErr error
		}{
			{
				name:    "empty backend id",
				cfg:     mcpadapter.DefaultClientConfig("", "http://127.0.0.1:9001/mcp"),
				wantErr: mcpadapter.ErrEmptyBackend,
			},
			{
				name:    "invalid endpoint",
				cfg:     mcpadapter.DefaultClientConfig("mcp-bad", "ftp://127.0.0.1:9001/mcp"),
				wantErr: mcpadapter.ErrInvalidEndpoint,
			},
		}
		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				bCtx, bCancel := context.WithCancel(context.Background())
				defer bCancel()

				start := time.Now()
				_, err := connectBackendWithRetry(context.Background(), bCtx, bCancel, tc.cfg, 5*time.Second, quietLogger)
				if !errors.Is(err, tc.wantErr) {
					t.Fatalf("err = %v, want %v", err, tc.wantErr)
				}
				if time.Since(start) > time.Second {
					t.Fatalf("expected immediate config failure, took %v", time.Since(start))
				}
			})
		}
	})
}

func startGatewayForTest(t *testing.T, backends ...*fakeMCPBackend) (<-chan struct{}, <-chan error) {
	t.Helper()

	// Ordine LIFO effettivo dei cleanup registrati da qui in avanti:
	// 1) chiusura backend + attesa runDone (registrato per ultimo)
	// 2) ln.Close() (copre uscite anticipate prima di Serve)
	// 3) ripristino Setenv e rimozione TempDir
	// 4) chiusura detSrv e polSrv
	// 5) ripristino slog.Default() (registrato per primo => eseguito per ultimo)
	prevLogger := slog.Default()
	t.Cleanup(func() { slog.SetDefault(prevLogger) })

	detSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/v1/version" {
			w.Header().Set("Content-Type", "application/json")
			_, _ = io.WriteString(w, `{"detector_version":"det-test"}`)
			return
		}
		http.NotFound(w, r)
	}))
	t.Cleanup(detSrv.Close)

	polSrv := httptest.NewServer(http.NotFoundHandler())
	t.Cleanup(polSrv.Close)

	entries := make([]string, len(backends))
	for i, b := range backends {
		entries[i] = b.id + "=" + b.srv.URL
	}
	auditPath := filepath.Join(t.TempDir(), "audit.jsonl")

	t.Setenv("AEGIS_BACKENDS", strings.Join(entries, ","))
	t.Setenv("AEGIS_BACKEND_STARTUP_TIMEOUT", "2s")
	t.Setenv("AEGIS_DISABLE_STANDALONE_SSE", "false")
	t.Setenv("AEGIS_DETECTOR_URL", detSrv.URL)
	t.Setenv("AEGIS_DETECTOR_STARTUP_TIMEOUT", "2s")
	t.Setenv("AEGIS_POLICY_URL", polSrv.URL)
	t.Setenv("AEGIS_AUDIT_PATH", auditPath)
	t.Setenv("AEGIS_SHUTDOWN_TIMEOUT", "2s")
	t.Setenv("AEGIS_STATELESS", "false")
	t.Setenv("AEGIS_LOG_LEVEL", "error")

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("net.Listen: %v", err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	t.Setenv("AEGIS_LISTEN_ADDR", ln.Addr().String())

	started := false
	runDone := make(chan struct{})
	runErrCh := make(chan error, 1)
	t.Cleanup(func() {
		for _, b := range backends {
			b.close()
		}
		if started {
			select {
			case <-runDone:
			case <-time.After(5 * time.Second):
				t.Errorf("gateway did not exit within 5s during cleanup")
			}
		}
	})

	started = true
	go func() {
		defer close(runDone)
		runErrCh <- runWithListener(ln)
	}()

	waitForGatewayHealth(t, ln.Addr().String(), runDone, runErrCh)
	return runDone, runErrCh
}

func waitForGatewayHealth(t *testing.T, addr string, runDone <-chan struct{}, runErrCh <-chan error) {
	t.Helper()

	httpClient := &http.Client{Timeout: 500 * time.Millisecond}
	defer httpClient.CloseIdleConnections()

	healthURL := "http://" + addr + "/health"
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		select {
		case <-runDone:
			t.Fatalf("gateway exited before becoming healthy: %v", <-runErrCh)
		default:
		}
		resp, err := httpClient.Get(healthURL)
		if err == nil {
			_, _ = io.Copy(io.Discard, resp.Body)
			_ = resp.Body.Close()
			if resp.StatusCode == http.StatusOK {
				return
			}
		}
		time.Sleep(20 * time.Millisecond)
	}
	t.Fatalf("gateway did not become healthy at %s within 5s", healthURL)
}

func TestRun_BackendDisconnectExitsWithError(t *testing.T) {
	t.Run("single backend disconnects", func(t *testing.T) {
		only := newFakeMCPBackend(t, "mcp-only", fakeBackendOpts{stateless: false})
		runDone, runErrCh := startGatewayForTest(t, only)

		only.close()

		select {
		case <-runDone:
			runErr := <-runErrCh
			want := fmt.Sprintf("backend MCP %q disconnected", only.id)
			if runErr == nil || !strings.Contains(runErr.Error(), want) {
				t.Fatalf("runWithListener() err = %v, want substring %q", runErr, want)
			}
		case <-time.After(5 * time.Second):
			t.Fatal("gateway did not exit within 5s after backend disconnect")
		}
	})

	t.Run("one of two backends disconnects", func(t *testing.T) {
		honest := newFakeMCPBackend(t, "mcp-honest", fakeBackendOpts{stateless: false})
		poisoned := newFakeMCPBackend(t, "mcp-poisoned", fakeBackendOpts{stateless: false})
		runDone, runErrCh := startGatewayForTest(t, honest, poisoned)

		poisoned.close()

		select {
		case <-runDone:
			runErr := <-runErrCh
			want := fmt.Sprintf("backend MCP %q disconnected", poisoned.id)
			if runErr == nil || !strings.Contains(runErr.Error(), want) {
				t.Fatalf("runWithListener() err = %v, want substring %q", runErr, want)
			}
			if strings.Contains(runErr.Error(), honest.id) {
				t.Fatalf("runWithListener() err = %q unexpectedly named live backend %q", runErr.Error(), honest.id)
			}
		case <-time.After(5 * time.Second):
			t.Fatal("gateway did not exit within 5s after poisoned backend disconnect")
		}
	})
}
