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
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	mcpadapter "github.com/stefano478/AEGIS/gateway/internal/adapter/mcp"
)

// Tutte le variabili AEGIS_* lette da loadConfig/loadBackends: isolateGatewayEnv
// le azzera a "" per impedire che valori già presenti nella shell influenzino i test.
var gatewayTestEnvVars = []string{
	"AEGIS_LISTEN_ADDR",
	"AEGIS_LOG_LEVEL",
	"AEGIS_BACKENDS",
	"AEGIS_BACKEND_ID",
	"AEGIS_BACKEND_URL",
	"AEGIS_BACKEND_STARTUP_TIMEOUT",
	"AEGIS_MAX_TOOLS",
	"AEGIS_DISABLE_STANDALONE_SSE",
	"AEGIS_LIST_TIMEOUT",
	"AEGIS_CALL_TIMEOUT",
	"AEGIS_BACKEND_PROBE_INTERVAL",
	"AEGIS_BACKEND_PROBE_TIMEOUT",
	"AEGIS_BACKEND_PROBE_FAILURES",
	"AEGIS_DETECTOR_URL",
	"AEGIS_DETECTOR_STARTUP_TIMEOUT",
	"AEGIS_POLICY_URL",
	"AEGIS_EXPECTED_POLICY_ID",
	"AEGIS_EXPECTED_POLICY_VERSION",
	"AEGIS_AUDIT_PATH",
	"AEGIS_AUDIT_SYNC",
	"AEGIS_CACHE_MAX_ENTRIES",
	"AEGIS_CACHE_TTL",
	"AEGIS_DISCOVERY_TTL",
	"AEGIS_DETECT_TIMEOUT",
	"AEGIS_POLICY_TIMEOUT",
	"AEGIS_VERIFY_TIMEOUT",
	"AEGIS_MAX_CONCURRENCY",
	"AEGIS_STATELESS",
	"AEGIS_JSON_RESPONSE",
	"AEGIS_SESSION_TIMEOUT",
	"AEGIS_MAX_REQUEST_BODY_BYTES",
	"AEGIS_DISABLE_LOCALHOST_PROTECTION",
	"AEGIS_CROSS_ORIGIN_PROTECTION",
	"AEGIS_SHUTDOWN_TIMEOUT",
}

func isolateGatewayEnv(t *testing.T) {
	t.Helper()
	for _, k := range gatewayTestEnvVars {
		t.Setenv(k, "")
	}
}

// Wrapper per rilevare in modo deterministico l'apertura dello stream SSE
// standalone (primo GET che risponde 200 via WriteHeader, Write o Flush con
// header implicito), preservando Flusher e Unwrap.
type sseNotifyWriter struct {
	http.ResponseWriter
	onOK        func()
	wroteHeader bool
}

type fakeClient struct{ closed atomic.Bool }

func (f *fakeClient) Close() error { f.closed.Store(true); return nil }

func TestConnectBounded_ReturnsAtDeadlineEvenIfConnectIgnoresContext(t *testing.T) {
	sctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer cancel()
	var cancelled atomic.Bool
	late := &fakeClient{}

	start := time.Now()
	c, err := connectBounded(sctx, func() { cancelled.Store(true) }, func() (*fakeClient, error) {
		time.Sleep(300 * time.Millisecond) // ignora ogni context
		return late, nil
	})
	if elapsed := time.Since(start); elapsed > 200*time.Millisecond {
		t.Fatalf("took %v, want ~50ms", elapsed)
	}
	if c != nil || !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("c=%v err=%v", c, err)
	}
	if !cancelled.Load() {
		t.Fatal("cancelBackend not called")
	}
	deadline := time.Now().Add(2 * time.Second)
	for !late.closed.Load() {
		if time.Now().After(deadline) {
			t.Fatal("late client was never closed (leak)")
		}
		time.Sleep(5 * time.Millisecond)
	}
}

func TestConnectBounded_SuccessAndError(t *testing.T) {
	want := &fakeClient{}
	c, err := connectBounded(context.Background(), func() {}, func() (*fakeClient, error) { return want, nil })
	if err != nil || c != want || want.closed.Load() {
		t.Fatalf("c=%v err=%v closed=%v", c, err, want.closed.Load())
	}
	boom := errors.New("boom")
	_, err = connectBounded(context.Background(), func() {}, func() (*fakeClient, error) { return nil, boom })
	if !errors.Is(err, boom) {
		t.Fatalf("err=%v", err)
	}
}

func (w *sseNotifyWriter) WriteHeader(code int) {
	w.ResponseWriter.WriteHeader(code)
	if !w.wroteHeader {
		w.wroteHeader = true
		if code == http.StatusOK {
			if f, ok := w.ResponseWriter.(http.Flusher); ok {
				f.Flush()
			}
			if w.onOK != nil {
				w.onOK()
			}
		}
	}
}

func (w *sseNotifyWriter) Write(p []byte) (int, error) {
	notify := false
	if !w.wroteHeader {
		w.wroteHeader = true
		notify = true
	}
	n, err := w.ResponseWriter.Write(p)
	if notify && err == nil {
		if f, ok := w.ResponseWriter.(http.Flusher); ok {
			f.Flush()
		}
		if w.onOK != nil {
			w.onOK()
		}
	}
	return n, err
}

func (w *sseNotifyWriter) Flush() {
	f, ok := w.ResponseWriter.(http.Flusher)
	if !ok {
		return
	}
	notify := false
	if !w.wroteHeader {
		w.wroteHeader = true
		notify = true
	}
	f.Flush()
	if notify && w.onOK != nil {
		w.onOK()
	}
}

func (w *sseNotifyWriter) Unwrap() http.ResponseWriter {
	return w.ResponseWriter
}

type fakeBackendOpts struct {
	stateless      bool
	failBefore     int // se > 0, i tentativi logici < failBefore rispondono 503
	alwaysFail     bool
	hang           bool
	duplicateTools bool // se true, tools/list risponde con due tool omonimi
	onAttempt      func(attempt int)
}

type fakeMCPBackend struct {
	id           string
	srv          *httptest.Server
	hangDone     chan struct{}
	sseStarted   chan struct{}
	sseOnce      sync.Once
	closeOnce    sync.Once
	pingCnt      atomic.Int64
	toolsListCnt atomic.Int64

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

	b := &fakeMCPBackend{
		id:         id,
		hangDone:   make(chan struct{}),
		sseStarted: make(chan struct{}),
	}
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
				ID     json.RawMessage `json:"id"`
				Method string          `json:"method"`
			}
			if json.Unmarshal(body, &rpc) == nil {
				switch rpc.Method {
				case "ping":
					b.pingCnt.Add(1)
				case "tools/list":
					b.toolsListCnt.Add(1)
					if opts.duplicateTools {
						w.Header().Set("Content-Type", "application/json")
						if sid := r.Header.Get("Mcp-Session-Id"); sid != "" {
							w.Header().Set("Mcp-Session-Id", sid)
						}
						idRaw := rpc.ID
						if len(idRaw) == 0 {
							idRaw = json.RawMessage("null")
						}
						_, _ = fmt.Fprintf(w,
							`{"jsonrpc":"2.0","id":%s,"result":{"tools":[{"name":"dup_tool","description":"first","inputSchema":{"type":"object"}},{"name":"dup_tool","description":"second","inputSchema":{"type":"object"}}]}}`,
							string(idRaw),
						)
						return
					}
				case "server/discover", "initialize":
					var attempt int
					b.mu.Lock()
					if rpc.Method == "server/discover" {
						// Un tentativo logico = server/discover + eventuale initialize di fallback.
						b.attemptCnt++
						attempt = b.attemptCnt
						b.sawDiscover = true
					} else {
						if !b.sawDiscover {
							b.attemptCnt++
						}
						b.sawDiscover = false
						attempt = b.attemptCnt
					}
					b.mu.Unlock()

					if opts.onAttempt != nil {
						opts.onAttempt(attempt)
					}
					if opts.alwaysFail || (opts.failBefore > 0 && attempt < opts.failBefore) {
						http.Error(w, "backend warming up", http.StatusServiceUnavailable)
						return
					}
				}
			}
		}
		if r.Method == http.MethodGet {
			nw := &sseNotifyWriter{
				ResponseWriter: w,
				onOK: func() {
					b.sseOnce.Do(func() { close(b.sseStarted) })
				},
			}
			handler.ServeHTTP(nw, r)
			return
		}
		handler.ServeHTTP(w, r)
	}))

	t.Cleanup(b.close)
	return b
}

func (b *fakeMCPBackend) waitForSSE(t *testing.T, runDone <-chan struct{}, runErrCh <-chan error, timeout time.Duration) {
	t.Helper()
	select {
	case <-b.sseStarted:
		return
	case <-runDone:
		t.Fatalf("gateway exited before backend %q opened SSE stream: %v", b.id, <-runErrCh)
	case <-time.After(timeout):
		t.Fatalf("backend %q did not open standalone SSE stream within %v", b.id, timeout)
	}
}

func (b *fakeMCPBackend) attempts() int {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.attemptCnt
}

func (b *fakeMCPBackend) pings() int64 {
	return b.pingCnt.Load()
}

func (b *fakeMCPBackend) toolsListCalls() int64 {
	return b.toolsListCnt.Load()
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

// func TestIsProtocolWithoutPing(t *testing.T) {
// 	cases := []struct {
// 		version string
// 		want    bool
// 	}{
// 		{"", false},
// 		{"not-a-date", false},
// 		{"2024-11-05", false},
// 		{"2025-11-25", false},
// 		{"2026-07-27", false},
// 		{"2026-07-28", true},
// 		{"2026-10-01", true},
// 	}
// 	for _, tc := range cases {
// 		if got := isProtocolWithoutPing(tc.version); got != tc.want {
// 			t.Errorf("isProtocolWithoutPing(%q) = %v, want %v", tc.version, got, tc.want)
// 		}
// 	}
// }

// func TestTCPTargetForURL(t *testing.T) {
// 	cases := []struct {
// 		name    string
// 		rawURL  string
// 		want    string
// 		wantErr bool
// 	}{
// 		{"http explicit port", "http://127.0.0.1:9001/mcp", "127.0.0.1:9001", false},
// 		{"http default port", "http://example.com/mcp", "example.com:80", false},
// 		{"https default port", "https://example.com/mcp", "example.com:443", false},
// 		{"ipv6 explicit port", "http://[::1]:9001/mcp", "[::1]:9001", false},
// 		{"ipv6 default port", "http://[::1]/mcp", "[::1]:80", false},
// 		{"unsupported scheme", "ftp://example.com/mcp", "", true},
// 		{"missing host", "http://", "", true},
// 	}
// 	for _, tc := range cases {
// 		t.Run(tc.name, func(t *testing.T) {
// 			got, err := tcpTargetForURL(tc.rawURL)
// 			if tc.wantErr {
// 				if err == nil {
// 					t.Fatalf("tcpTargetForURL(%q) err = nil, want error", tc.rawURL)
// 				}
// 				return
// 			}
// 			if err != nil {
// 				t.Fatalf("tcpTargetForURL(%q) unexpected err = %v", tc.rawURL, err)
// 			}
// 			if got != tc.want {
// 				t.Fatalf("tcpTargetForURL(%q) = %q, want %q", tc.rawURL, got, tc.want)
// 			}
// 		})
// 	}
// }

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

func TestLoadConfig_BackendProbe(t *testing.T) {
	t.Run("defaults", func(t *testing.T) {
		isolateGatewayEnv(t)
		t.Setenv("AEGIS_BACKENDS", "mcp-a=http://127.0.0.1:9001/mcp")

		cfg, err := loadConfig()
		if err != nil {
			t.Fatalf("loadConfig() unexpected err = %v", err)
		}
		if cfg.BackendProbeInterval != 5*time.Second ||
			cfg.BackendProbeTimeout != 2*time.Second ||
			cfg.BackendProbeFailures != 3 {
			t.Fatalf("unexpected probe defaults: interval=%v timeout=%v failures=%d",
				cfg.BackendProbeInterval, cfg.BackendProbeTimeout, cfg.BackendProbeFailures)
		}
	})

	t.Run("zero interval disables probe", func(t *testing.T) {
		isolateGatewayEnv(t)
		t.Setenv("AEGIS_BACKENDS", "mcp-a=http://127.0.0.1:9001/mcp")
		t.Setenv("AEGIS_BACKEND_PROBE_INTERVAL", "0")

		cfg, err := loadConfig()
		if err != nil {
			t.Fatalf("loadConfig() unexpected err = %v", err)
		}
		if cfg.BackendProbeInterval != 0 {
			t.Fatalf("BackendProbeInterval = %v, want 0", cfg.BackendProbeInterval)
		}
	})

	t.Run("custom valid values", func(t *testing.T) {
		isolateGatewayEnv(t)
		t.Setenv("AEGIS_BACKENDS", "mcp-a=http://127.0.0.1:9001/mcp")
		t.Setenv("AEGIS_BACKEND_PROBE_INTERVAL", "150ms")
		t.Setenv("AEGIS_BACKEND_PROBE_TIMEOUT", "80ms")
		t.Setenv("AEGIS_BACKEND_PROBE_FAILURES", "4")

		cfg, err := loadConfig()
		if err != nil {
			t.Fatalf("loadConfig() unexpected err = %v", err)
		}
		if cfg.BackendProbeInterval != 150*time.Millisecond ||
			cfg.BackendProbeTimeout != 80*time.Millisecond ||
			cfg.BackendProbeFailures != 4 {
			t.Fatalf("unexpected probe config: interval=%v timeout=%v failures=%d",
				cfg.BackendProbeInterval, cfg.BackendProbeTimeout, cfg.BackendProbeFailures)
		}
	})

	t.Run("invalid values fail fast", func(t *testing.T) {
		cases := []struct {
			name string
			key  string
			val  string
		}{
			{"negative interval", "AEGIS_BACKEND_PROBE_INTERVAL", "-1s"},
			{"zero timeout", "AEGIS_BACKEND_PROBE_TIMEOUT", "0s"},
			{"zero failures", "AEGIS_BACKEND_PROBE_FAILURES", "0"},
		}
		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				isolateGatewayEnv(t)
				t.Setenv("AEGIS_BACKENDS", "mcp-a=http://127.0.0.1:9001/mcp")
				t.Setenv(tc.key, tc.val)

				if _, err := loadConfig(); err == nil {
					t.Fatalf("loadConfig() with %s=%q expected error, got nil", tc.key, tc.val)
				}
			})
		}
	})
}

// func TestHealthCheckFor(t *testing.T) {
// 	var mu sync.Mutex
// 	down := make(map[string]struct{})
// 	check := healthCheckFor(&mu, down)
//
// 	if err := check(context.Background()); err != nil {
// 		t.Fatalf("empty downBackends: err = %v, want nil", err)
// 	}
//
// 	mu.Lock()
// 	down["mcp-poisoned"] = struct{}{}
// 	mu.Unlock()
//
// 	err := check(context.Background())
// 	want := "backend MCP disconnected: mcp-poisoned"
// 	if err == nil || err.Error() != want {
// 		t.Fatalf("single down backend: err = %v, want %q", err, want)
// 	}
//
// 	mu.Lock()
// 	down["mcp-alpha"] = struct{}{}
// 	down["mcp-honest"] = struct{}{}
// 	mu.Unlock()
//
// 	err = check(context.Background())
// 	want = "backend MCP disconnected: mcp-alpha, mcp-honest, mcp-poisoned"
// 	if err == nil || err.Error() != want {
// 		t.Fatalf("multiple down backends: err = %v, want %q", err, want)
// 	}
// }

// func TestRunBackendProbe(t *testing.T) {
// 	t.Run("recovers after transient failures below threshold", func(t *testing.T) {
// 		err1 := errors.New("fail-1")
// 		err2 := errors.New("fail-2")
// 		err3 := errors.New("fail-3")
// 		err4 := errors.New("fail-4")
// 		err5 := errors.New("fail-5")
// 		seq := []error{err1, err2, nil, err3, err4, err5}
//
// 		var (
// 			calls    atomic.Int32
// 			failures []int
// 			recovers []int
// 			downErr  error
// 		)
// 		done := make(chan struct{})
// 		go func() {
// 			defer close(done)
// 			runBackendProbe(
// 				context.Background(),
// 				5*time.Millisecond,
// 				100*time.Millisecond,
// 				3,
// 				func(context.Context) error {
// 					idx := int(calls.Add(1)) - 1
// 					if idx < len(seq) {
// 						return seq[idx]
// 					}
// 					return errors.New("unexpected extra probe")
// 				},
// 				probeHooks{
// 					onFailure: func(consecutive int, _ error) {
// 						failures = append(failures, consecutive)
// 					},
// 					onRecover: func(previous int) {
// 						recovers = append(recovers, previous)
// 					},
// 					onDown: func(err error) {
// 						downErr = err
// 					},
// 				},
// 			)
// 		}()
//
// 		select {
// 		case <-done:
// 		case <-time.After(2 * time.Second):
// 			t.Fatal("runBackendProbe did not stop after reaching failure threshold")
// 		}
//
// 		if got := calls.Load(); got != int32(len(seq)) {
// 			t.Fatalf("probe calls = %d, want %d", got, len(seq))
// 		}
// 		if !slices.Equal(failures, []int{1, 2, 1, 2}) {
// 			t.Fatalf("failure counts = %v, want [1 2 1 2]", failures)
// 		}
// 		if !slices.Equal(recovers, []int{2}) {
// 			t.Fatalf("recovers = %v, want [2]", recovers)
// 		}
// 		if !errors.Is(downErr, err5) {
// 			t.Fatalf("downErr = %v, want %v", downErr, err5)
// 		}
// 	})
//
// 	t.Run("timeout counts as probe failure", func(t *testing.T) {
// 		var downErr error
// 		done := make(chan struct{})
// 		go func() {
// 			defer close(done)
// 			runBackendProbe(
// 				context.Background(),
// 				5*time.Millisecond,
// 				30*time.Millisecond,
// 				1,
// 				func(pctx context.Context) error {
// 					<-pctx.Done()
// 					return pctx.Err()
// 				},
// 				probeHooks{
// 					onDown: func(err error) {
// 						downErr = err
// 					},
// 				},
// 			)
// 		}()
//
// 		select {
// 		case <-done:
// 		case <-time.After(2 * time.Second):
// 			t.Fatal("runBackendProbe did not exit after probe timeout")
// 		}
// 		if !errors.Is(downErr, context.DeadlineExceeded) {
// 			t.Fatalf("downErr = %v, want context.DeadlineExceeded", downErr)
// 		}
// 	})
//
// 	t.Run("unsupported error stops probe without failure or down", func(t *testing.T) {
// 		var (
// 			unsupported atomic.Bool
// 			failCalled  atomic.Bool
// 			downCalled  atomic.Bool
// 		)
// 		done := make(chan struct{})
// 		go func() {
// 			defer close(done)
// 			runBackendProbe(
// 				context.Background(),
// 				5*time.Millisecond,
// 				100*time.Millisecond,
// 				1,
// 				func(context.Context) error {
// 					return fmt.Errorf("wrap: %w", mcpadapter.ErrPingUnsupported)
// 				},
// 				probeHooks{
// 					onUnsupported: func(error) { unsupported.Store(true) },
// 					onFailure:     func(int, error) { failCalled.Store(true) },
// 					onDown:        func(error) { downCalled.Store(true) },
// 				},
// 			)
// 		}()
//
// 		select {
// 		case <-done:
// 		case <-time.After(2 * time.Second):
// 			t.Fatal("runBackendProbe did not stop on ErrPingUnsupported")
// 		}
// 		if !unsupported.Load() || failCalled.Load() || downCalled.Load() {
// 			t.Fatalf("unexpected hooks: unsupported=%v fail=%v down=%v",
// 				unsupported.Load(), failCalled.Load(), downCalled.Load())
// 		}
// 	})
//
// 	t.Run("context cancellation exits without marking backend down", func(t *testing.T) {
// 		ctx, cancel := context.WithCancel(context.Background())
// 		defer cancel()
//
// 		var (
// 			failCalled atomic.Bool
// 			downCalled atomic.Bool
// 		)
// 		done := make(chan struct{})
// 		go func() {
// 			defer close(done)
// 			runBackendProbe(
// 				ctx,
// 				5*time.Millisecond,
// 				500*time.Millisecond,
// 				1,
// 				func(pctx context.Context) error {
// 					cancel()
// 					<-pctx.Done()
// 					return pctx.Err()
// 				},
// 				probeHooks{
// 					onFailure: func(int, error) { failCalled.Store(true) },
// 					onDown:    func(error) { downCalled.Store(true) },
// 				},
// 			)
// 		}()
//
// 		select {
// 		case <-done:
// 		case <-time.After(2 * time.Second):
// 			t.Fatal("runBackendProbe did not exit promptly after context cancel")
// 		}
// 		if failCalled.Load() || downCalled.Load() {
// 			t.Fatalf("canceled probe must not report failure/down: fail=%v down=%v",
// 				failCalled.Load(), downCalled.Load())
// 		}
// 	})
//
// 	t.Run("invalid parameters return immediately", func(t *testing.T) {
// 		noop := func(context.Context) error { return nil }
// 		runBackendProbe(context.Background(), 0, time.Second, 1, noop, probeHooks{})
// 		runBackendProbe(context.Background(), time.Second, 0, 1, noop, probeHooks{})
// 		runBackendProbe(context.Background(), time.Second, time.Second, 0, noop, probeHooks{})
// 		runBackendProbe(context.Background(), time.Second, time.Second, 1, nil, probeHooks{})
// 	})
// }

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

	// Verifica esplicita della cancellazione durante il backoff (60ms dopo il
	// primo tentativo, prima della scadenza di backendInitialBackoff = 200ms).
	t.Run("signal cancellation during backoff aborts promptly", func(t *testing.T) {
		signalCtx, cancel := context.WithCancel(context.Background())
		defer cancel()

		var (
			cancelOnce  sync.Once
			timerMu     sync.Mutex
			cancelTimer *time.Timer
		)
		t.Cleanup(func() {
			timerMu.Lock()
			if cancelTimer != nil {
				cancelTimer.Stop()
			}
			timerMu.Unlock()
		})

		backend := newFakeMCPBackend(t, "mcp-backoff-cancel", fakeBackendOpts{
			stateless:  true,
			alwaysFail: true,
			onAttempt: func(int) {
				cancelOnce.Do(func() {
					timerMu.Lock()
					cancelTimer = time.AfterFunc(60*time.Millisecond, cancel)
					timerMu.Unlock()
				})
			},
		})

		bCtx, bCancel := context.WithCancel(context.Background())
		defer bCancel()

		cfg := mcpadapter.DefaultClientConfig("mcp-backoff-cancel", backend.srv.URL)
		cfg.DisableStandaloneSSE = true

		start := time.Now()
		client, err := connectBackendWithRetry(signalCtx, bCtx, bCancel, cfg, 5*time.Second, quietLogger)
		if client != nil {
			_ = client.Close()
		}
		elapsed := time.Since(start)

		assertBackendNotReachableErr(t, err, cfg.BackendID, 1, context.Canceled)
		if got := backend.attempts(); got != 1 {
			t.Fatalf("logical connect attempts = %d, want 1", got)
		}
		if elapsed > 2*time.Second {
			t.Fatalf("backoff cancel took %v, expected prompt abort", elapsed)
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
			{
				name: "negative max tools",
				cfg: func() mcpadapter.ClientConfig {
					c := mcpadapter.DefaultClientConfig("mcp-neg", "http://127.0.0.1:9001/mcp")
					c.MaxTools = -1
					return c
				}(),
				wantErr: mcpadapter.ErrNegativeLimit,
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

type gatewayTestOpts struct {
	disableStandaloneSSE bool
	probeInterval        string // "" => default loadConfig; "0" => sonda disabilitata
	probeTimeout         string
	probeFailures        string
}

func startGatewayForTest(t *testing.T, opts gatewayTestOpts, backends ...*fakeMCPBackend) (string, <-chan struct{}, <-chan error) {
	t.Helper()

	// Ordine LIFO effettivo dei cleanup registrati da qui in avanti:
	// 1) chiusura backend + attesa runDone (registrato per ultimo)
	// 2) ln.Close() (copre uscite anticipate prima di Serve)
	// 3) ripristino Setenv (isolateGatewayEnv + override) e rimozione TempDir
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

	// Lo stub policy risponde 404 a ogni richiesta: va bene finché i fake backend
	// non espongono tool validi (nessuna chiamata a /v1/evaluate). Se un test
	// aggiungerà tool validi, sostituirlo con uno stub 200 su /v1/evaluate.
	polSrv := httptest.NewServer(http.NotFoundHandler())
	t.Cleanup(polSrv.Close)

	entries := make([]string, len(backends))
	for i, b := range backends {
		entries[i] = b.id + "=" + b.srv.URL
	}
	auditPath := filepath.Join(t.TempDir(), "audit.jsonl")

	isolateGatewayEnv(t)

	t.Setenv("AEGIS_BACKENDS", strings.Join(entries, ","))
	t.Setenv("AEGIS_BACKEND_STARTUP_TIMEOUT", "2s")
	t.Setenv("AEGIS_DISABLE_STANDALONE_SSE", strconv.FormatBool(opts.disableStandaloneSSE))
	if opts.probeInterval != "" {
		t.Setenv("AEGIS_BACKEND_PROBE_INTERVAL", opts.probeInterval)
	}
	if opts.probeTimeout != "" {
		t.Setenv("AEGIS_BACKEND_PROBE_TIMEOUT", opts.probeTimeout)
	}
	if opts.probeFailures != "" {
		t.Setenv("AEGIS_BACKEND_PROBE_FAILURES", opts.probeFailures)
	}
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
	addr := ln.Addr().String()
	t.Setenv("AEGIS_LISTEN_ADDR", addr)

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

	waitForGatewayHealth(t, addr, runDone, runErrCh)
	return addr, runDone, runErrCh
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
	// Nei test SSE la sonda viene spenta (probeInterval="0") per isolare il
	// percorso client.Wait(), e ogni backend attende sseStarted prima del close().
	t.Run("single backend disconnects via SSE", func(t *testing.T) {
		only := newFakeMCPBackend(t, "mcp-only", fakeBackendOpts{stateless: false})
		_, runDone, runErrCh := startGatewayForTest(t, gatewayTestOpts{
			disableStandaloneSSE: false,
			probeInterval:        "0",
		}, only)

		only.waitForSSE(t, runDone, runErrCh, 5*time.Second)
		only.close()

		select {
		case <-runDone:
			runErr := <-runErrCh
			want := fmt.Sprintf("backend MCP %q disconnected (session_closed)", only.id)
			if runErr == nil || !strings.Contains(runErr.Error(), want) {
				t.Fatalf("runWithListener() err = %v, want substring %q", runErr, want)
			}
		case <-time.After(5 * time.Second):
			t.Fatal("gateway did not exit within 5s after backend disconnect")
		}
	})

	t.Run("one of two backends disconnects via SSE", func(t *testing.T) {
		honest := newFakeMCPBackend(t, "mcp-honest", fakeBackendOpts{stateless: false})
		poisoned := newFakeMCPBackend(t, "mcp-poisoned", fakeBackendOpts{stateless: false})
		_, runDone, runErrCh := startGatewayForTest(t, gatewayTestOpts{
			disableStandaloneSSE: false,
			probeInterval:        "0",
		}, honest, poisoned)

		honest.waitForSSE(t, runDone, runErrCh, 5*time.Second)
		poisoned.waitForSSE(t, runDone, runErrCh, 5*time.Second)
		poisoned.close()

		select {
		case <-runDone:
			runErr := <-runErrCh
			want := fmt.Sprintf("backend MCP %q disconnected (session_closed)", poisoned.id)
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

	t.Run("single backend disconnects via active probe without SSE", func(t *testing.T) {
		only := newFakeMCPBackend(t, "mcp-only", fakeBackendOpts{stateless: true})
		_, runDone, runErrCh := startGatewayForTest(t, gatewayTestOpts{
			disableStandaloneSSE: true,
			probeInterval:        "30ms",
			probeTimeout:         "150ms",
			probeFailures:        "2",
		}, only)

		only.close()

		select {
		case <-runDone:
			runErr := <-runErrCh
			want := fmt.Sprintf("backend MCP %q disconnected (health_probe)", only.id)
			if runErr == nil || !strings.Contains(runErr.Error(), want) {
				t.Fatalf("runWithListener() err = %v, want substring %q", runErr, want)
			}
		case <-time.After(5 * time.Second):
			t.Fatal("gateway did not exit within 5s after backend disconnect with active probe")
		}
	})

	t.Run("one of two backends disconnects via active probe without SSE", func(t *testing.T) {
		honest := newFakeMCPBackend(t, "mcp-honest", fakeBackendOpts{stateless: true})
		poisoned := newFakeMCPBackend(t, "mcp-poisoned", fakeBackendOpts{stateless: true})
		_, runDone, runErrCh := startGatewayForTest(t, gatewayTestOpts{
			disableStandaloneSSE: true,
			probeInterval:        "30ms",
			probeTimeout:         "150ms",
			probeFailures:        "2",
		}, honest, poisoned)

		poisoned.close()

		select {
		case <-runDone:
			runErr := <-runErrCh
			want := fmt.Sprintf("backend MCP %q disconnected (health_probe)", poisoned.id)
			if runErr == nil || !strings.Contains(runErr.Error(), want) {
				t.Fatalf("runWithListener() err = %v, want substring %q", runErr, want)
			}
			if strings.Contains(runErr.Error(), honest.id) {
				t.Fatalf("runWithListener() err = %q unexpectedly named live backend %q", runErr.Error(), honest.id)
			}
		case <-time.After(5 * time.Second):
			t.Fatal("gateway did not exit within 5s after poisoned backend disconnect with active probe")
		}
	})
}

func TestRun_InvalidCatalogDoesNotTriggerProbeDisconnect(t *testing.T) {
	invalid := newFakeMCPBackend(t, "mcp-poisoned-catalog", fakeBackendOpts{
		stateless:      true,
		duplicateTools: true,
	})
	honest := newFakeMCPBackend(t, "mcp-honest", fakeBackendOpts{
		stateless: true,
	})

	// 1) Verifica che il catalogo del fake sia davvero rifiutato da mcpadapter.Client.
	checkCfg := mcpadapter.DefaultClientConfig(invalid.id, invalid.srv.URL)
	checkCfg.DisableStandaloneSSE = true
	checkClient, err := mcpadapter.Connect(context.Background(), checkCfg)
	if err != nil {
		t.Fatalf("direct Connect to invalid backend failed: %v", err)
	}
	protoVersion := checkClient.ProtocolVersion()
	t.Logf("negotiated protocol version: %s", protoVersion)
	_, listErr := checkClient.ListTools(context.Background())
	_ = checkClient.Close()
	if listErr == nil {
		t.Fatal("expected ListTools on duplicate-tool backend to fail, got nil")
	}

	// 2) Avvia il gateway con sonda attiva e SSE disabilitato.
	addr, runDone, runErrCh := startGatewayForTest(t, gatewayTestOpts{
		disableStandaloneSSE: true,
		probeInterval:        "20ms",
		probeTimeout:         "150ms",
		probeFailures:        "2",
	}, invalid, honest)

	pingBaseline := invalid.pings()
	toolsBaseline := invalid.toolsListCalls()

	if isProtocolWithoutPing(protoVersion) {
		timer := time.NewTimer(200 * time.Millisecond)
		defer timer.Stop()
		select {
		case <-runDone:
			t.Fatalf("gateway exited while invalid-catalog backend was still reachable: %v", <-runErrCh)
		case <-timer.C:
		}
		if got := invalid.pings(); got != pingBaseline {
			t.Fatalf("expected no wire pings on protocol %s, got %d", protoVersion, got-pingBaseline)
		}
	} else {
		wantPings := pingBaseline + 5
		deadline := time.Now().Add(5 * time.Second)
		for invalid.pings() < wantPings {
			select {
			case <-runDone:
				t.Fatalf("gateway exited while invalid-catalog backend was still reachable: %v", <-runErrCh)
			default:
			}
			if time.Now().After(deadline) {
				t.Fatalf("expected at least %d pings (baseline %d), got %d", wantPings, pingBaseline, invalid.pings())
			}
			time.Sleep(10 * time.Millisecond)
		}
	}

	if got := invalid.toolsListCalls(); got != toolsBaseline {
		t.Fatalf("active probe called tools/list %d times (baseline %d -> %d)", got-toolsBaseline, toolsBaseline, got)
	}

	httpClient := &http.Client{Timeout: 500 * time.Millisecond}
	defer httpClient.CloseIdleConnections()
	resp, err := httpClient.Get("http://" + addr + "/health")
	if err != nil {
		t.Fatalf("GET /health failed: %v", err)
	}
	_, _ = io.Copy(io.Discard, resp.Body)
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("GET /health status = %d, want 200", resp.StatusCode)
	}

	// 3) Chiudendo davvero il trasporto, la sonda deve comunque rilevare la disconnessione.
	invalid.close()
	select {
	case <-runDone:
		runErr := <-runErrCh
		want := fmt.Sprintf("backend MCP %q disconnected (health_probe)", invalid.id)
		if runErr == nil || !strings.Contains(runErr.Error(), want) {
			t.Fatalf("runWithListener() err = %v, want substring %q", runErr, want)
		}
		if strings.Contains(runErr.Error(), honest.id) {
			t.Fatalf("runWithListener() err = %q unexpectedly named live backend %q", runErr.Error(), honest.id)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("gateway did not exit within 5s after real disconnect of invalid-catalog backend")
	}
}

// package main
//
// import (
// 	"bytes"
// 	"context"
// 	"encoding/json"
// 	"errors"
// 	"fmt"
// 	"io"
// 	"log/slog"
// 	"net"
// 	"net/http"
// 	"net/http/httptest"
// 	"path/filepath"
// 	"slices"
// 	"strings"
// 	"sync"
// 	"testing"
// 	"time"
//
// 	"github.com/modelcontextprotocol/go-sdk/mcp"
//
// 	mcpadapter "github.com/stefano478/AEGIS/gateway/internal/adapter/mcp"
// )
//
// type fakeBackendOpts struct {
// 	stateless  bool
// 	failBefore int // se > 0, i tentativi logici < failBefore rispondono 503
// 	alwaysFail bool
// 	hang       bool
// 	onAttempt  func(attempt int)
// }
//
// type fakeMCPBackend struct {
// 	id        string
// 	srv       *httptest.Server
// 	hangDone  chan struct{}
// 	closeOnce sync.Once
//
// 	mu          sync.Mutex
// 	attemptCnt  int
// 	sawDiscover bool
// }
//
// func newFakeMCPBackend(t *testing.T, id string, opts fakeBackendOpts) *fakeMCPBackend {
// 	t.Helper()
//
// 	mcpSrv := mcp.NewServer(&mcp.Implementation{
// 		Name:    id,
// 		Version: "0.1.0",
// 	}, &mcp.ServerOptions{
// 		Capabilities: &mcp.ServerCapabilities{
// 			Tools: &mcp.ToolCapabilities{ListChanged: false},
// 		},
// 	})
//
// 	streamOpts := &mcp.StreamableHTTPOptions{
// 		Stateless:    opts.stateless,
// 		JSONResponse: true,
// 	}
// 	if !opts.stateless {
// 		streamOpts.SessionTimeout = time.Minute
// 	}
// 	handler := mcp.NewStreamableHTTPHandler(func(*http.Request) *mcp.Server {
// 		return mcpSrv
// 	}, streamOpts)
//
// 	b := &fakeMCPBackend{id: id, hangDone: make(chan struct{})}
// 	b.srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
// 		if opts.hang {
// 			select {
// 			case <-r.Context().Done():
// 			case <-b.hangDone:
// 			}
// 			return
// 		}
// 		if r.Method == http.MethodPost {
// 			origBody := r.Body
// 			body, err := io.ReadAll(origBody)
// 			_ = origBody.Close()
// 			if err != nil {
// 				http.Error(w, "read body failed", http.StatusInternalServerError)
// 				return
// 			}
// 			r.Body = io.NopCloser(bytes.NewReader(body))
//
// 			var rpc struct {
// 				Method string `json:"method"`
// 			}
// 			if json.Unmarshal(body, &rpc) == nil {
// 				var attempt int
// 				counts := false
// 				b.mu.Lock()
// 				switch rpc.Method {
// 				case "server/discover":
// 					// Un tentativo logico = server/discover + eventuale initialize di fallback.
// 					b.attemptCnt++
// 					attempt = b.attemptCnt
// 					b.sawDiscover = true
// 					counts = true
// 				case "initialize":
// 					if !b.sawDiscover {
// 						b.attemptCnt++
// 					}
// 					b.sawDiscover = false
// 					attempt = b.attemptCnt
// 					counts = true
// 				}
// 				b.mu.Unlock()
//
// 				if counts && opts.onAttempt != nil {
// 					opts.onAttempt(attempt)
// 				}
// 				if counts && (opts.alwaysFail || (opts.failBefore > 0 && attempt < opts.failBefore)) {
// 					http.Error(w, "backend warming up", http.StatusServiceUnavailable)
// 					return
// 				}
// 			}
// 		}
// 		handler.ServeHTTP(w, r)
// 	}))
//
// 	t.Cleanup(b.close)
// 	return b
// }
//
// func (b *fakeMCPBackend) attempts() int {
// 	b.mu.Lock()
// 	defer b.mu.Unlock()
// 	return b.attemptCnt
// }
//
// func (b *fakeMCPBackend) close() {
// 	b.closeOnce.Do(func() {
// 		close(b.hangDone)
// 		b.srv.CloseClientConnections()
// 		b.srv.Close()
// 	})
// }
//
// func assertBackendNotReachableErr(t *testing.T, err error, backendID string, wantAttempts int, wantCtxErr error) {
// 	t.Helper()
// 	if err == nil {
// 		t.Fatal("expected error, got nil")
// 	}
// 	if !errors.Is(err, wantCtxErr) {
// 		t.Fatalf("err = %v, want errors.Is(_, %v)", err, wantCtxErr)
// 	}
// 	if wantAttempts > 0 {
// 		tpl := strings.TrimSuffix(strings.Replace(msgBackendNotReachable, "%w", "%s", 1), "%w")
// 		wantPrefix := fmt.Sprintf(tpl, backendID, wantAttempts, wantCtxErr)
// 		if !strings.HasPrefix(err.Error(), wantPrefix) {
// 			t.Fatalf("err = %q, want prefix %q", err.Error(), wantPrefix)
// 		}
// 		return
// 	}
// 	beforeCount, afterCount, ok := strings.Cut(msgBackendNotReachable, "%d")
// 	if !ok {
// 		t.Fatalf("msgBackendNotReachable = %q missing %%d", msgBackendNotReachable)
// 	}
// 	wantPrefix := fmt.Sprintf(beforeCount, backendID)
// 	afterTpl := strings.TrimSuffix(strings.Replace(afterCount, "%w", "%s", 1), "%w")
// 	wantMid := fmt.Sprintf(afterTpl, wantCtxErr)
// 	if !strings.HasPrefix(err.Error(), wantPrefix) || !strings.Contains(err.Error(), wantMid) {
// 		t.Fatalf("err = %q, want prefix %q and substring %q", err.Error(), wantPrefix, wantMid)
// 	}
// }
//
// func TestParseBackends(t *testing.T) {
// 	cases := []struct {
// 		name            string
// 		raw             string
// 		want            []backendConfig
// 		wantErrContains string
// 	}{
// 		{
// 			name: "single valid entry",
// 			raw:  "mcp-honest=http://127.0.0.1:9001/mcp",
// 			want: []backendConfig{{ID: "mcp-honest", URL: "http://127.0.0.1:9001/mcp"}},
// 		},
// 		{
// 			name: "multiple entries with whitespace and query param",
// 			raw:  " mcp-honest = http://127.0.0.1:9001/mcp?token=abc , mcp-poisoned = https://127.0.0.1:9443/mcp ",
// 			want: []backendConfig{
// 				{ID: "mcp-honest", URL: "http://127.0.0.1:9001/mcp?token=abc"},
// 				{ID: "mcp-poisoned", URL: "https://127.0.0.1:9443/mcp"},
// 			},
// 		},
// 		{
// 			name:            "trailing empty entry",
// 			raw:             "mcp-honest=http://127.0.0.1:9001/mcp,",
// 			wantErrContains: "empty entry at position 2",
// 		},
// 		{
// 			name:            "middle empty entry",
// 			raw:             "mcp-a=http://127.0.0.1:9001/mcp, ,mcp-b=http://127.0.0.1:9002/mcp",
// 			wantErrContains: "empty entry at position 2",
// 		},
// 		{
// 			name:            "missing equals",
// 			raw:             "mcp-honest",
// 			wantErrContains: "invalid entry",
// 		},
// 		{
// 			name:            "empty id",
// 			raw:             "=http://127.0.0.1:9001/mcp",
// 			wantErrContains: "invalid entry",
// 		},
// 		{
// 			name:            "empty url",
// 			raw:             "mcp-honest=",
// 			wantErrContains: "invalid entry",
// 		},
// 		{
// 			name:            "whitespace in id",
// 			raw:             "mcp honest=http://127.0.0.1:9001/mcp",
// 			wantErrContains: "cannot contain whitespace",
// 		},
// 		{
// 			name:            "tab in id",
// 			raw:             "mcp\thonest=http://127.0.0.1:9001/mcp",
// 			wantErrContains: "cannot contain whitespace",
// 		},
// 		{
// 			name:            "duplicate id",
// 			raw:             "mcp-a=http://127.0.0.1:9001/mcp,mcp-a=http://127.0.0.1:9002/mcp",
// 			wantErrContains: "duplicate backend id",
// 		},
// 		{
// 			name:            "unsupported scheme",
// 			raw:             "mcp-a=ftp://127.0.0.1:9001/mcp",
// 			wantErrContains: "expected http or https URL with host",
// 		},
// 		{
// 			name:            "missing host",
// 			raw:             "mcp-a=http://",
// 			wantErrContains: "expected http or https URL with host",
// 		},
// 	}
//
// 	for _, tc := range cases {
// 		t.Run(tc.name, func(t *testing.T) {
// 			got, err := parseBackends(tc.raw)
// 			if tc.wantErrContains != "" {
// 				if err == nil {
// 					t.Fatalf("parseBackends(%q) err = nil, want substring %q", tc.raw, tc.wantErrContains)
// 				}
// 				if !strings.Contains(err.Error(), tc.wantErrContains) {
// 					t.Fatalf("parseBackends(%q) err = %q, want substring %q", tc.raw, err.Error(), tc.wantErrContains)
// 				}
// 				return
// 			}
// 			if err != nil {
// 				t.Fatalf("parseBackends(%q) unexpected err = %v", tc.raw, err)
// 			}
// 			if !slices.Equal(got, tc.want) {
// 				t.Fatalf("parseBackends(%q) = %+v, want %+v", tc.raw, got, tc.want)
// 			}
// 		})
// 	}
// }
//
// func TestLoadBackends(t *testing.T) {
// 	cases := []struct {
// 		name            string
// 		backends        string
// 		backendID       string
// 		backendURL      string
// 		want            []backendConfig
// 		wantErrContains string
// 	}{
// 		{
// 			name:       "AEGIS_BACKENDS takes precedence",
// 			backends:   "mcp-a=http://127.0.0.1:9001/mcp, mcp-b=https://example.com/mcp",
// 			backendID:  "ignored",
// 			backendURL: "http://127.0.0.1:9999/mcp",
// 			want: []backendConfig{
// 				{ID: "mcp-a", URL: "http://127.0.0.1:9001/mcp"},
// 				{ID: "mcp-b", URL: "https://example.com/mcp"},
// 			},
// 		},
// 		{
// 			name:            "AEGIS_BACKENDS invalid returns error",
// 			backends:        "broken-entry",
// 			backendURL:      "http://127.0.0.1:9999/mcp",
// 			wantErrContains: "invalid entry",
// 		},
// 		{
// 			name:            "missing both AEGIS_BACKENDS and AEGIS_BACKEND_URL",
// 			wantErrContains: "AEGIS_BACKENDS or AEGIS_BACKEND_URL is required",
// 		},
// 		{
// 			name:       "fallback single backend with default id",
// 			backendURL: "http://127.0.0.1:9001/mcp",
// 			want: []backendConfig{
// 				{ID: "backend", URL: "http://127.0.0.1:9001/mcp"},
// 			},
// 		},
// 		{
// 			name:       "fallback single backend with custom id",
// 			backendID:  "mcp-single",
// 			backendURL: "https://127.0.0.1:9443/mcp",
// 			want: []backendConfig{
// 				{ID: "mcp-single", URL: "https://127.0.0.1:9443/mcp"},
// 			},
// 		},
// 		{
// 			name:            "fallback single backend with invalid URL",
// 			backendURL:      "ftp://127.0.0.1:9001/mcp",
// 			wantErrContains: "expected http or https URL with host",
// 		},
// 	}
//
// 	for _, tc := range cases {
// 		t.Run(tc.name, func(t *testing.T) {
// 			t.Setenv("AEGIS_BACKENDS", tc.backends)
// 			t.Setenv("AEGIS_BACKEND_ID", tc.backendID)
// 			t.Setenv("AEGIS_BACKEND_URL", tc.backendURL)
//
// 			got, err := loadBackends()
// 			if tc.wantErrContains != "" {
// 				if err == nil {
// 					t.Fatalf("loadBackends() err = nil, want substring %q", tc.wantErrContains)
// 				}
// 				if !strings.Contains(err.Error(), tc.wantErrContains) {
// 					t.Fatalf("loadBackends() err = %q, want substring %q", err.Error(), tc.wantErrContains)
// 				}
// 				return
// 			}
// 			if err != nil {
// 				t.Fatalf("loadBackends() unexpected err = %v", err)
// 			}
// 			if !slices.Equal(got, tc.want) {
// 				t.Fatalf("loadBackends() = %+v, want %+v", got, tc.want)
// 			}
// 		})
// 	}
// }
//
// func TestHealthCheckFor(t *testing.T) {
// 	var mu sync.Mutex
// 	down := make(map[string]struct{})
// 	check := healthCheckFor(&mu, down)
//
// 	if err := check(context.Background()); err != nil {
// 		t.Fatalf("empty downBackends: err = %v, want nil", err)
// 	}
//
// 	mu.Lock()
// 	down["mcp-poisoned"] = struct{}{}
// 	mu.Unlock()
//
// 	err := check(context.Background())
// 	want := "backend MCP disconnected: mcp-poisoned"
// 	if err == nil || err.Error() != want {
// 		t.Fatalf("single down backend: err = %v, want %q", err, want)
// 	}
//
// 	mu.Lock()
// 	down["mcp-alpha"] = struct{}{}
// 	down["mcp-honest"] = struct{}{}
// 	mu.Unlock()
//
// 	err = check(context.Background())
// 	want = "backend MCP disconnected: mcp-alpha, mcp-honest, mcp-poisoned"
// 	if err == nil || err.Error() != want {
// 		t.Fatalf("multiple down backends: err = %v, want %q", err, want)
// 	}
// }
//
// func TestConnectBackendWithRetry(t *testing.T) {
// 	quietLogger := slog.New(slog.DiscardHandler)
//
// 	t.Run("retries until backend becomes ready", func(t *testing.T) {
// 		backend := newFakeMCPBackend(t, "mcp-retry", fakeBackendOpts{
// 			stateless:  false,
// 			failBefore: 3,
// 		})
//
// 		bCtx, bCancel := context.WithCancel(context.Background())
// 		t.Cleanup(bCancel)
//
// 		cfg := mcpadapter.DefaultClientConfig("mcp-retry", backend.srv.URL)
// 		cfg.DisableStandaloneSSE = false
//
// 		client, err := connectBackendWithRetry(context.Background(), bCtx, bCancel, cfg, 5*time.Second, quietLogger)
// 		if err != nil {
// 			t.Fatalf("connectBackendWithRetry() unexpected err = %v", err)
// 		}
// 		// Registrato dopo backend.close e bCancel (LIFO): chiude prima il client.
// 		t.Cleanup(func() { _ = client.Close() })
//
// 		if bCtx.Err() != nil {
// 			t.Fatalf("backendCtx canceled after successful connect: %v", bCtx.Err())
// 		}
// 		if got := backend.attempts(); got != 3 {
// 			t.Fatalf("logical connect attempts = %d, want 3", got)
// 		}
// 		if _, err := client.ListTools(context.Background()); err != nil {
// 			t.Fatalf("ListTools() unexpected err = %v", err)
// 		}
// 		if got := backend.attempts(); got != 3 {
// 			t.Fatalf("logical connect attempts changed after ListTools: got %d, want 3", got)
// 		}
// 	})
//
// 	t.Run("exhausts startup budget", func(t *testing.T) {
// 		backend := newFakeMCPBackend(t, "mcp-budget", fakeBackendOpts{
// 			stateless:  true,
// 			alwaysFail: true,
// 		})
//
// 		bCtx, bCancel := context.WithCancel(context.Background())
// 		defer bCancel()
//
// 		cfg := mcpadapter.DefaultClientConfig("mcp-budget", backend.srv.URL)
// 		cfg.DisableStandaloneSSE = true
//
// 		start := time.Now()
// 		client, err := connectBackendWithRetry(context.Background(), bCtx, bCancel, cfg, 450*time.Millisecond, quietLogger)
// 		if client != nil {
// 			_ = client.Close()
// 		}
// 		elapsed := time.Since(start)
//
// 		// Non verifichiamo bCtx.Err() qui: se la scadenza di 450ms cade durante un
// 		// Connect anziché nel backoff, context.AfterFunc cancella legittimamente bCtx.
// 		assertBackendNotReachableErr(t, err, cfg.BackendID, 0, context.DeadlineExceeded)
// 		if got := backend.attempts(); got < 1 {
// 			t.Fatalf("logical connect attempts = %d, want >= 1", got)
// 		}
// 		if elapsed > 2*time.Second {
// 			t.Fatalf("startup took %v, expected near 450ms budget", elapsed)
// 		}
// 	})
//
// 	t.Run("signal cancellation aborts retry promptly", func(t *testing.T) {
// 		signalCtx, cancel := context.WithCancel(context.Background())
// 		defer cancel()
//
// 		var cancelOnce sync.Once
// 		backend := newFakeMCPBackend(t, "mcp-cancel", fakeBackendOpts{
// 			stateless:  true,
// 			alwaysFail: true,
// 			onAttempt: func(int) {
// 				cancelOnce.Do(cancel)
// 			},
// 		})
//
// 		bCtx, bCancel := context.WithCancel(context.Background())
// 		defer bCancel()
//
// 		cfg := mcpadapter.DefaultClientConfig("mcp-cancel", backend.srv.URL)
// 		cfg.DisableStandaloneSSE = true
//
// 		start := time.Now()
// 		client, err := connectBackendWithRetry(signalCtx, bCtx, bCancel, cfg, 5*time.Second, quietLogger)
// 		if client != nil {
// 			_ = client.Close()
// 		}
// 		elapsed := time.Since(start)
//
// 		assertBackendNotReachableErr(t, err, cfg.BackendID, 1, context.Canceled)
// 		if elapsed > 2*time.Second {
// 			t.Fatalf("cancel took %v, expected prompt abort", elapsed)
// 		}
// 	})
//
// 	t.Run("deadline during hanging connect cancels backendCtx", func(t *testing.T) {
// 		backend := newFakeMCPBackend(t, "mcp-hang", fakeBackendOpts{
// 			stateless: true,
// 			hang:      true,
// 		})
//
// 		bCtx, bCancel := context.WithCancel(context.Background())
// 		defer bCancel()
//
// 		cfg := mcpadapter.DefaultClientConfig("mcp-hang", backend.srv.URL)
// 		cfg.DisableStandaloneSSE = true
//
// 		start := time.Now()
// 		client, err := connectBackendWithRetry(context.Background(), bCtx, bCancel, cfg, 80*time.Millisecond, quietLogger)
// 		if client != nil {
// 			_ = client.Close()
// 		}
// 		elapsed := time.Since(start)
//
// 		assertBackendNotReachableErr(t, err, cfg.BackendID, 1, context.DeadlineExceeded)
// 		if bCtx.Err() == nil {
// 			t.Fatal("expected backendCtx to be canceled when deadline fired during Connect")
// 		}
// 		if elapsed > 2*time.Second {
// 			t.Fatalf("hanging connect took %v, expected abort near 80ms", elapsed)
// 		}
// 	})
//
// 	t.Run("local config error fails fast without retry", func(t *testing.T) {
// 		cases := []struct {
// 			name    string
// 			cfg     mcpadapter.ClientConfig
// 			wantErr error
// 		}{
// 			{
// 				name:    "empty backend id",
// 				cfg:     mcpadapter.DefaultClientConfig("", "http://127.0.0.1:9001/mcp"),
// 				wantErr: mcpadapter.ErrEmptyBackend,
// 			},
// 			{
// 				name:    "invalid endpoint",
// 				cfg:     mcpadapter.DefaultClientConfig("mcp-bad", "ftp://127.0.0.1:9001/mcp"),
// 				wantErr: mcpadapter.ErrInvalidEndpoint,
// 			},
// 		}
// 		for _, tc := range cases {
// 			t.Run(tc.name, func(t *testing.T) {
// 				bCtx, bCancel := context.WithCancel(context.Background())
// 				defer bCancel()
//
// 				start := time.Now()
// 				_, err := connectBackendWithRetry(context.Background(), bCtx, bCancel, tc.cfg, 5*time.Second, quietLogger)
// 				if !errors.Is(err, tc.wantErr) {
// 					t.Fatalf("err = %v, want %v", err, tc.wantErr)
// 				}
// 				if time.Since(start) > time.Second {
// 					t.Fatalf("expected immediate config failure, took %v", time.Since(start))
// 				}
// 			})
// 		}
// 	})
// }
//
// func startGatewayForTest(t *testing.T, backends ...*fakeMCPBackend) (<-chan struct{}, <-chan error) {
// 	t.Helper()
//
// 	// Ordine LIFO effettivo dei cleanup registrati da qui in avanti:
// 	// 1) chiusura backend + attesa runDone (registrato per ultimo)
// 	// 2) ln.Close() (copre uscite anticipate prima di Serve)
// 	// 3) ripristino Setenv e rimozione TempDir
// 	// 4) chiusura detSrv e polSrv
// 	// 5) ripristino slog.Default() (registrato per primo => eseguito per ultimo)
// 	prevLogger := slog.Default()
// 	t.Cleanup(func() { slog.SetDefault(prevLogger) })
//
// 	detSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
// 		if r.URL.Path == "/v1/version" {
// 			w.Header().Set("Content-Type", "application/json")
// 			_, _ = io.WriteString(w, `{"detector_version":"det-test"}`)
// 			return
// 		}
// 		http.NotFound(w, r)
// 	}))
// 	t.Cleanup(detSrv.Close)
//
// 	polSrv := httptest.NewServer(http.NotFoundHandler())
// 	t.Cleanup(polSrv.Close)
//
// 	entries := make([]string, len(backends))
// 	for i, b := range backends {
// 		entries[i] = b.id + "=" + b.srv.URL
// 	}
// 	auditPath := filepath.Join(t.TempDir(), "audit.jsonl")
//
// 	t.Setenv("AEGIS_BACKENDS", strings.Join(entries, ","))
// 	t.Setenv("AEGIS_BACKEND_STARTUP_TIMEOUT", "2s")
// 	t.Setenv("AEGIS_DISABLE_STANDALONE_SSE", "false")
// 	t.Setenv("AEGIS_DETECTOR_URL", detSrv.URL)
// 	t.Setenv("AEGIS_DETECTOR_STARTUP_TIMEOUT", "2s")
// 	t.Setenv("AEGIS_POLICY_URL", polSrv.URL)
// 	t.Setenv("AEGIS_AUDIT_PATH", auditPath)
// 	t.Setenv("AEGIS_SHUTDOWN_TIMEOUT", "2s")
// 	t.Setenv("AEGIS_STATELESS", "false")
// 	t.Setenv("AEGIS_LOG_LEVEL", "error")
//
// 	ln, err := net.Listen("tcp", "127.0.0.1:0")
// 	if err != nil {
// 		t.Fatalf("net.Listen: %v", err)
// 	}
// 	t.Cleanup(func() { _ = ln.Close() })
// 	t.Setenv("AEGIS_LISTEN_ADDR", ln.Addr().String())
//
// 	started := false
// 	runDone := make(chan struct{})
// 	runErrCh := make(chan error, 1)
// 	t.Cleanup(func() {
// 		for _, b := range backends {
// 			b.close()
// 		}
// 		if started {
// 			select {
// 			case <-runDone:
// 			case <-time.After(5 * time.Second):
// 				t.Errorf("gateway did not exit within 5s during cleanup")
// 			}
// 		}
// 	})
//
// 	started = true
// 	go func() {
// 		defer close(runDone)
// 		runErrCh <- runWithListener(ln)
// 	}()
//
// 	waitForGatewayHealth(t, ln.Addr().String(), runDone, runErrCh)
// 	return runDone, runErrCh
// }
//
// func waitForGatewayHealth(t *testing.T, addr string, runDone <-chan struct{}, runErrCh <-chan error) {
// 	t.Helper()
//
// 	httpClient := &http.Client{Timeout: 500 * time.Millisecond}
// 	defer httpClient.CloseIdleConnections()
//
// 	healthURL := "http://" + addr + "/health"
// 	deadline := time.Now().Add(5 * time.Second)
// 	for time.Now().Before(deadline) {
// 		select {
// 		case <-runDone:
// 			t.Fatalf("gateway exited before becoming healthy: %v", <-runErrCh)
// 		default:
// 		}
// 		resp, err := httpClient.Get(healthURL)
// 		if err == nil {
// 			_, _ = io.Copy(io.Discard, resp.Body)
// 			_ = resp.Body.Close()
// 			if resp.StatusCode == http.StatusOK {
// 				return
// 			}
// 		}
// 		time.Sleep(20 * time.Millisecond)
// 	}
// 	t.Fatalf("gateway did not become healthy at %s within 5s", healthURL)
// }
//
// func TestRun_BackendDisconnectExitsWithError(t *testing.T) {
// 	t.Run("single backend disconnects", func(t *testing.T) {
// 		only := newFakeMCPBackend(t, "mcp-only", fakeBackendOpts{stateless: false})
// 		runDone, runErrCh := startGatewayForTest(t, only)
//
// 		only.close()
//
// 		select {
// 		case <-runDone:
// 			runErr := <-runErrCh
// 			want := fmt.Sprintf("backend MCP %q disconnected", only.id)
// 			if runErr == nil || !strings.Contains(runErr.Error(), want) {
// 				t.Fatalf("runWithListener() err = %v, want substring %q", runErr, want)
// 			}
// 		case <-time.After(5 * time.Second):
// 			t.Fatal("gateway did not exit within 5s after backend disconnect")
// 		}
// 	})
//
// 	t.Run("one of two backends disconnects", func(t *testing.T) {
// 		honest := newFakeMCPBackend(t, "mcp-honest", fakeBackendOpts{stateless: false})
// 		poisoned := newFakeMCPBackend(t, "mcp-poisoned", fakeBackendOpts{stateless: false})
// 		runDone, runErrCh := startGatewayForTest(t, honest, poisoned)
//
// 		poisoned.close()
//
// 		select {
// 		case <-runDone:
// 			runErr := <-runErrCh
// 			want := fmt.Sprintf("backend MCP %q disconnected", poisoned.id)
// 			if runErr == nil || !strings.Contains(runErr.Error(), want) {
// 				t.Fatalf("runWithListener() err = %v, want substring %q", runErr, want)
// 			}
// 			if strings.Contains(runErr.Error(), honest.id) {
// 				t.Fatalf("runWithListener() err = %q unexpectedly named live backend %q", runErr.Error(), honest.id)
// 			}
// 		case <-time.After(5 * time.Second):
// 			t.Fatal("gateway did not exit within 5s after poisoned backend disconnect")
// 		}
// 	})
// }
