package main

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"slices"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	cacheadapter "github.com/stefano478/AEGIS/gateway/internal/adapter/cache"
	detectoradapter "github.com/stefano478/AEGIS/gateway/internal/adapter/detector"
	mcpadapter "github.com/stefano478/AEGIS/gateway/internal/adapter/mcp"
	"github.com/stefano478/AEGIS/gateway/internal/domain"
	"github.com/stefano478/AEGIS/gateway/internal/mediation"
)

type fakeBridgeBackend struct {
	mu     sync.Mutex
	tools  []domain.Tool
	calls  atomic.Int32
	onList func()
}

func (b *fakeBridgeBackend) setTools(tools ...domain.Tool) {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.tools = slices.Clone(tools)
}

func (b *fakeBridgeBackend) ListTools(context.Context) ([]domain.Tool, error) {
	b.calls.Add(1)
	if b.onList != nil {
		b.onList()
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	return slices.Clone(b.tools), nil
}

type fakeBridgePolicy struct{}

func (fakeBridgePolicy) Decide(_ context.Context, t domain.Tool, _ domain.Verdict) (domain.PolicyOutcome, error) {
	fp, err := t.Fingerprint()
	if err != nil {
		return domain.PolicyOutcome{}, err
	}
	return domain.PolicyOutcome{
		Decision:      domain.Allow,
		PolicyID:      "aegis.tool_access",
		PolicyVersion: "1",
		Fingerprint:   fp,
		AuditEventID:  "evt-test",
	}, nil
}

type fakeBridgeAudit struct{}

func (fakeBridgeAudit) Record(context.Context, mediation.AuditEvent) error { return nil }

func bridgeTool(backend, name string) domain.Tool {
	return domain.Tool{
		Backend:      backend,
		Name:         name,
		Title:        name,
		Description:  "test tool " + name,
		InputSchema:  json.RawMessage(`{"type":"object"}`),
		OutputSchema: json.RawMessage("null"),
	}
}

func newTestBridge(
	t *testing.T,
	backend *fakeBridgeBackend,
	ttl time.Duration,
) (*refreshingBridge, *mediation.Registry, *atomic.Int32) {
	t.Helper()

	var versionCalls atomic.Int32
	detSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/v1/version":
			versionCalls.Add(1)
			io.WriteString(w, `{"detector_version":"det-1"}`)
		case "/v1/classify":
			io.WriteString(w, `{"schema_version":1,"verdict":{"label":"BENIGN","score":0.1,"reason_codes":[],"detector_version":"det-1"}}`)
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(detSrv.Close)

	logger := slog.New(slog.DiscardHandler)
	detClient, err := detectoradapter.New(context.Background(), detectoradapter.Config{
		BaseURL:        detSrv.URL,
		StartupTimeout: 2 * time.Second,
		InitialBackoff: time.Millisecond,
	}, logger)
	if err != nil {
		t.Fatalf("init detector client: %v", err)
	}
	// Azzerato dopo lo startup per contare solo i Refresh eseguiti da ListApprovedTools.
	versionCalls.Store(0)

	registry := mediation.NewRegistry()
	svc, err := mediation.New(mediation.Deps{
		Backend:  backend,
		Detector: detClient,
		Policy:   fakeBridgePolicy{},
		Cache:    cacheadapter.New(16, time.Minute),
		Audit:    fakeBridgeAudit{},
		Registry: registry,
		Log:      logger,
	}, time.Second, time.Second, time.Second, 4)
	if err != nil {
		t.Fatalf("init mediation service: %v", err)
	}

	bridge := &refreshingBridge{
		mediationBridge: &mediationBridge{svc: svc},
		detector:        detClient,
		refreshTimeout:  time.Second,
		registry:        registry,
		ttl:             ttl,
		log:             logger,
	}
	return bridge, registry, &versionCalls
}

type discoveryWaitContext struct {
	context.Context
	waiting chan<- struct{}
}

func (c discoveryWaitContext) Done() <-chan struct{} {
	// discover chiama Done nel select, dopo essersi registrato con DoChan.
	c.waiting <- struct{}{}
	return c.Context.Done()
}

func TestRefreshingBridge_SingleflightCoalesces50Requests(t *testing.T) {
	const workers = 50

	entered := make(chan struct{})
	release := make(chan struct{})
	var enterOnce, releaseOnce sync.Once
	unlock := func() { releaseOnce.Do(func() { close(release) }) }
	t.Cleanup(unlock)

	backend := &fakeBridgeBackend{
		onList: func() {
			enterOnce.Do(func() { close(entered) })
			<-release
		},
	}
	backend.setTools(bridgeTool("mcp-honest", "tool_a"))

	bridge, _, versionCalls := newTestBridge(t, backend, 5*time.Second)

	results := make([][]domain.Tool, workers)
	errs := make([]error, workers)
	waiting := make(chan struct{}, workers)
	var wg sync.WaitGroup
	for i := range workers {
		wg.Go(func() {
			ctx := discoveryWaitContext{Context: t.Context(), waiting: waiting}
			results[i], errs[i] = bridge.ListApprovedTools(ctx, mcpadapter.RequestMeta{})
		})
	}

	waitAdmissionTest(t, entered)
	for range workers {
		waitAdmissionTest(t, waiting)
	}
	unlock()
	wg.Wait()

	for i := range workers {
		if errs[i] != nil {
			t.Fatalf("worker %d failed: %v", i, errs[i])
		}
		if len(results[i]) != 1 || results[i][0].Name != "tool_a" {
			t.Fatalf("worker %d got %+v, want [tool_a]", i, results[i])
		}
	}
	if got := backend.calls.Load(); got != 1 {
		t.Fatalf("ListTools calls = %d, want 1", got)
	}
	if got := versionCalls.Load(); got != 1 {
		t.Fatalf("detector Refresh calls = %d, want 1", got)
	}

	// Mutare slice e schema restituiti non deve inquinare la lista in cache.
	results[0][0].Name = "mutated"
	results[0][0].InputSchema.(json.RawMessage)[0] = 'X'

	cached, err := bridge.ListApprovedTools(context.Background(), mcpadapter.RequestMeta{})
	if err != nil {
		t.Fatalf("cached read failed: %v", err)
	}
	if len(cached) != 1 || cached[0].Name != "tool_a" || string(cached[0].InputSchema.(json.RawMessage)) != `{"type":"object"}` {
		t.Fatalf("cached entry polluted: %+v", cached)
	}
	if got := backend.calls.Load(); got != 1 {
		t.Fatalf("ListTools calls after cached read = %d, want 1", got)
	}
	if got := versionCalls.Load(); got != 2 {
		t.Fatalf("detector Refresh calls after cached read = %d, want 2 (one per request)", got)
	}
}

func TestRefreshingBridge_RevocationInvalidatesImmediately(t *testing.T) {
	now := time.Date(2026, 12, 23, 18, 0, 0, 0, time.UTC)
	toolA := bridgeTool("mcp-honest", "tool_a")
	toolB := bridgeTool("mcp-honest", "tool_b")

	backend := &fakeBridgeBackend{}
	backend.setTools(toolA)

	bridge, registry, versionCalls := newTestBridge(t, backend, 5*time.Second)
	bridge.now = func() time.Time { return now }

	got, err := bridge.ListApprovedTools(context.Background(), mcpadapter.RequestMeta{})
	if err != nil {
		t.Fatalf("initial discovery failed: %v", err)
	}
	if len(got) != 1 || got[0].Name != "tool_a" {
		t.Fatalf("initial tools = %+v, want [tool_a]", got)
	}
	if backend.calls.Load() != 1 || versionCalls.Load() != 1 {
		t.Fatalf("initial calls: list=%d refresh=%d, want 1/1", backend.calls.Load(), versionCalls.Load())
	}

	// Stesso istante: verifica la versione ma riusa il catalogo dalla cache.
	if _, err := bridge.ListApprovedTools(context.Background(), mcpadapter.RequestMeta{}); err != nil {
		t.Fatalf("second discovery failed: %v", err)
	}
	if backend.calls.Load() != 1 || versionCalls.Load() != 2 {
		t.Fatalf("expected catalog cache hit after version check: list=%d refresh=%d, want 1/2", backend.calls.Load(), versionCalls.Load())
	}

	// Revoca per rug pull senza avanzare l'orologio: deve invalidare subito.
	backend.setTools(toolB)
	fpA, err := toolA.Fingerprint()
	if err != nil {
		t.Fatalf("fingerprint tool_a: %v", err)
	}
	if !registry.Revoke(toolA.Name, fpA) {
		t.Fatal("expected Revoke to remove tool_a and bump epoch")
	}

	got, err = bridge.ListApprovedTools(context.Background(), mcpadapter.RequestMeta{})
	if err != nil {
		t.Fatalf("post-revoke discovery failed: %v", err)
	}
	if len(got) != 1 || got[0].Name != "tool_b" {
		t.Fatalf("post-revoke tools = %+v, want [tool_b]", got)
	}
	if backend.calls.Load() != 2 || versionCalls.Load() != 3 {
		t.Fatalf("expected immediate rediscovery after revoke: list=%d refresh=%d, want 2/3", backend.calls.Load(), versionCalls.Load())
	}

	// La nuova lista torna subito in cache.
	if _, err := bridge.ListApprovedTools(context.Background(), mcpadapter.RequestMeta{}); err != nil {
		t.Fatalf("post-revoke cached discovery failed: %v", err)
	}
	if backend.calls.Load() != 2 || versionCalls.Load() != 4 {
		t.Fatalf("expected catalog cache hit after version check: list=%d refresh=%d, want 2/4", backend.calls.Load(), versionCalls.Load())
	}
}

func TestRefreshingBridge_TTLExpirationRefreshes(t *testing.T) {
	base := time.Date(2026, 12, 23, 18, 0, 0, 0, time.UTC)
	now := base

	backend := &fakeBridgeBackend{}
	backend.setTools(bridgeTool("mcp-honest", "tool_a"))

	bridge, _, versionCalls := newTestBridge(t, backend, 5*time.Second)
	bridge.now = func() time.Time { return now }

	if _, err := bridge.ListApprovedTools(context.Background(), mcpadapter.RequestMeta{}); err != nil {
		t.Fatal(err)
	}

	now = base.Add(5*time.Second - time.Nanosecond)
	if _, err := bridge.ListApprovedTools(context.Background(), mcpadapter.RequestMeta{}); err != nil {
		t.Fatal(err)
	}
	if backend.calls.Load() != 1 || versionCalls.Load() != 2 {
		t.Fatalf("expected catalog cache hit before TTL boundary: list=%d refresh=%d, want 1/2", backend.calls.Load(), versionCalls.Load())
	}

	now = base.Add(5 * time.Second)
	if _, err := bridge.ListApprovedTools(context.Background(), mcpadapter.RequestMeta{}); err != nil {
		t.Fatal(err)
	}
	if backend.calls.Load() != 2 || versionCalls.Load() != 3 {
		t.Fatalf("expected catalog rediscovery at TTL boundary: list=%d refresh=%d, want 2/3", backend.calls.Load(), versionCalls.Load())
	}
}

func TestRefreshingBridge_RevocationDuringCacheReadRetries(t *testing.T) {
	backend := &fakeBridgeBackend{}
	toolA := bridgeTool("mcp-honest", "tool_a")
	toolB := bridgeTool("mcp-honest", "tool_b")
	backend.setTools(toolA)
	bridge, registry, _ := newTestBridge(t, backend, time.Minute)
	entered, release := make(chan struct{}), make(chan struct{})
	unblock := sync.OnceFunc(func() { close(release) })
	defer unblock()
	var pause atomic.Bool
	now := time.Now()
	bridge.now = func() time.Time {
		if pause.CompareAndSwap(true, false) {
			close(entered)
			<-release
		}
		return now
	}
	meta := mcpadapter.RequestMeta{}
	if _, err := bridge.ListApprovedTools(t.Context(), meta); err != nil {
		t.Fatal(err)
	}
	type result struct {
		tools []domain.Tool
		err   error
	}
	done := make(chan result, 1)
	pause.Store(true)
	go func() {
		tools, err := bridge.ListApprovedTools(t.Context(), meta)
		done <- result{tools: tools, err: err}
	}()
	waitAdmissionTest(t, entered)
	fp, err := toolA.Fingerprint()
	if err != nil || !registry.Revoke(toolA.Name, fp) {
		t.Fatalf("revoke tool_a: fingerprint error = %v", err)
	}
	backend.setTools(toolB)
	unblock()
	res := waitAdmissionTest(t, done)
	if res.err != nil || len(res.tools) != 1 || res.tools[0].Name != toolB.Name {
		t.Fatalf("discovery after concurrent revocation = (%+v, %v), want tool_b", res.tools, res.err)
	}
}

func TestRefreshingBridge_CallerCancelDoesNotAbortSingleflight(t *testing.T) {
	entered := make(chan struct{})
	release := make(chan struct{})
	var enterOnce, releaseOnce sync.Once
	unlock := func() { releaseOnce.Do(func() { close(release) }) }
	t.Cleanup(unlock)

	backend := &fakeBridgeBackend{
		onList: func() {
			enterOnce.Do(func() { close(entered) })
			<-release
		},
	}
	backend.setTools(bridgeTool("mcp-honest", "tool_a"))

	bridge, _, versionCalls := newTestBridge(t, backend, 5*time.Second)

	ctx1, cancel1 := context.WithCancel(context.Background())
	defer cancel1()

	err1Ch := make(chan error, 1)
	go func() {
		_, err := bridge.ListApprovedTools(ctx1, mcpadapter.RequestMeta{})
		err1Ch <- err
	}()

	waitAdmissionTest(t, entered)

	res2Ch := make(chan []domain.Tool, 1)
	err2Ch := make(chan error, 1)
	waiting := make(chan struct{}, 1)
	go func() {
		ctx := discoveryWaitContext{Context: t.Context(), waiting: waiting}
		tools, err := bridge.ListApprovedTools(ctx, mcpadapter.RequestMeta{})
		res2Ch <- tools
		err2Ch <- err
	}()

	waitAdmissionTest(t, waiting)
	cancel1()

	if err := <-err1Ch; !errors.Is(err, context.Canceled) {
		t.Fatalf("leader err = %v, want context.Canceled", err)
	}

	unlock()

	if err := <-err2Ch; err != nil {
		t.Fatalf("follower failed after leader canceled: %v", err)
	}
	tools := <-res2Ch
	if len(tools) != 1 || tools[0].Name != "tool_a" {
		t.Fatalf("follower got %+v, want [tool_a]", tools)
	}
	if backend.calls.Load() != 1 || versionCalls.Load() != 1 {
		t.Fatalf("expected single flight: list=%d refresh=%d, want 1/1", backend.calls.Load(), versionCalls.Load())
	}
}
