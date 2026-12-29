package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"net/http"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	mcpadapter "github.com/stefano478/AEGIS/gateway/internal/adapter/mcp"
	"github.com/stefano478/AEGIS/gateway/internal/domain"
	"github.com/stefano478/AEGIS/gateway/internal/mediation"
)

type admissionForwarder func(context.Context, string, string, json.RawMessage) (*mcp.CallToolResult, error)

func (f admissionForwarder) CallTool(ctx context.Context, backend, name string, args json.RawMessage) (*mcp.CallToolResult, error) {
	return f(ctx, backend, name, args)
}

type admissionObserver struct {
	*refreshingBridge
	errs chan error
}

func (s admissionObserver) AuthorizeCall(ctx context.Context, meta mcpadapter.RequestMeta, name string) (domain.Tool, error) {
	tool, err := s.refreshingBridge.AuthorizeCall(ctx, meta, name)
	s.errs <- err
	return tool, err
}

func connectAdmissionSession(t *testing.T, svc mcpadapter.ToolService, forwarder mcpadapter.Forwarder) (context.Context, *mcp.ClientSession) {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	t.Cleanup(cancel)
	cfg := mcpadapter.DefaultServerConfig()
	cfg.Logger = slog.New(slog.DiscardHandler)
	srv, err := mcpadapter.NewServer(svc, forwarder, cfg)
	if err != nil {
		t.Fatal(err)
	}
	clientTransport, serverTransport := mcp.NewInMemoryTransports()
	server, err := srv.MCPServer().Connect(ctx, serverTransport, nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = server.Close() })
	client := mcp.NewClient(&mcp.Implementation{Name: "admission-test", Version: "1.0.0"}, nil)
	session, err := client.Connect(ctx, clientTransport, nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = session.Close() })
	return ctx, session
}

func waitAdmissionTest[T any](t *testing.T, ch <-chan T) T {
	t.Helper()
	select {
	case v := <-ch:
		return v
	case <-time.After(5 * time.Second):
		t.Fatal("timed out waiting for test synchronization")
		var zero T
		return zero
	}
}

func assertOnlyCallDenied(t *testing.T, audit *detectorRefreshTestAudit, reason string) mediation.AuditEvent {
	t.Helper()
	events := audit.callDecisions()
	if len(events) != 1 || events[0].EventType != mediation.AuditCallDenied ||
		events[0].Decision != domain.Deny.String() || events[0].Reason != reason || events[0].Tool != "read_data" {
		t.Fatalf("call decisions = %+v, want one call_denied with DENY and reason %q", events, reason)
	}
	return events[0]
}

func TestMCPToolsCall_SlowForwardingAllowsDiscoveryAndOtherBackend(t *testing.T) {
	f := newDetectorRefreshFixture(t)
	f.backend.tools = append(f.backend.tools, bridgeTool("mcp-other", "other_tool"))
	entered, release := make(chan struct{}), make(chan struct{})
	unblock := sync.OnceFunc(func() { close(release) })
	defer unblock()
	forwarder := admissionForwarder(func(ctx context.Context, backend, name string, _ json.RawMessage) (*mcp.CallToolResult, error) {
		switch {
		case backend == "mcp-test" && name == "read_data":
			close(entered)
			select {
			case <-release:
			case <-ctx.Done():
				return nil, ctx.Err()
			}
		case backend == "mcp-other" && name == "other_tool":
		default:
			return nil, errors.New("unexpected backend or tool")
		}
		return &mcp.CallToolResult{}, nil
	})
	ctx, session := connectAdmissionSession(t, f.bridge, forwarder)
	slowDone := make(chan error, 1)
	go func() {
		_, err := session.CallTool(ctx, &mcp.CallToolParams{Name: "read_data"})
		slowDone <- err
	}()
	waitAdmissionTest(t, entered)

	f.version.Store("det-2")
	list, err := session.ListTools(ctx, &mcp.ListToolsParams{})
	if err != nil || len(list.Tools) != 2 || f.classifyCalls.Load() != 4 {
		t.Fatalf("discovery during slow call = (%+v, %v), classifications = %d", list, err, f.classifyCalls.Load())
	}
	if _, err := session.CallTool(ctx, &mcp.CallToolParams{Name: "other_tool"}); err != nil {
		t.Fatalf("call to second backend while first is blocked: %v", err)
	}
	select {
	case err := <-slowDone:
		t.Fatalf("first call returned before release: %v", err)
	default:
	}
	unblock()
	if err := waitAdmissionTest(t, slowDone); err != nil {
		t.Fatalf("admitted call failed after detector version change: %v", err)
	}
}

func TestMCPToolsCall_BackendFailureDoesNotHoldAuthorization(t *testing.T) {
	for _, tc := range []struct {
		name        string
		callTimeout time.Duration
		wantError   error
	}{
		{name: "error", callTimeout: 4 * time.Second, wantError: errors.New("backend call failed")},
		{name: "timeout", callTimeout: 300 * time.Millisecond, wantError: context.DeadlineExceeded},
		{name: "cancellation", callTimeout: 4 * time.Second, wantError: context.Canceled},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newDetectorRefreshFixture(t)
			entered, release := make(chan struct{}), make(chan struct{})
			defer close(release)
			backend := newFakeMCPBackend(t, "mcp-test", fakeBackendOpts{
				stateless: true,
				callTool: func(ctx context.Context, _ *mcp.CallToolRequest) (*mcp.CallToolResult, error) {
					close(entered)
					if tc.name == "error" {
						return nil, tc.wantError
					}
					select {
					case <-ctx.Done():
					case <-release:
						return nil, errors.New("backend released during cleanup")
					}
					return nil, ctx.Err()
				},
			})
			cfg := mcpadapter.DefaultClientConfig(backend.id, backend.srv.URL)
			cfg.CallTimeout = tc.callTimeout
			cfg.DisableStandaloneSSE = true
			router, err := mcpadapter.Connect(t.Context(), cfg)
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = router.Close() })
			ctx, session := connectAdmissionSession(t, f.bridge, mcpadapter.Router{backend.id: router})
			callCtx, cancel := context.WithCancel(ctx)
			defer cancel()
			done := make(chan error, 1)
			go func() {
				_, err := session.CallTool(callCtx, &mcp.CallToolParams{Name: "read_data"})
				done <- err
			}()
			waitAdmissionTest(t, entered)
			if tc.name == "cancellation" {
				cancel()
			}
			if err := waitAdmissionTest(t, done); err == nil {
				t.Fatal("tools/call succeeded despite forwarding failure")
			}
			outcome := waitAdmissionTest(t, f.audit.outcomes)
			if outcome.Reason != mediation.ReasonForwardError || !strings.Contains(outcome.Error, tc.wantError.Error()) {
				t.Fatalf("backend failure outcome = %+v, want %v", outcome, tc.wantError)
			}
			if events := f.audit.callDecisions(); len(events) != 1 || events[0].EventType != mediation.AuditCallAllowed {
				t.Fatalf("call decisions = %+v, want a single call_allowed", events)
			}
			f.version.Store("det-2")
			if _, err := f.bridge.AuthorizeCall(ctx, mcpadapter.RequestMeta{}, "read_data"); err != nil {
				t.Fatalf("authorization after backend failure: %v", err)
			}
		})
	}
}

func TestMCPToolsCall_AdmissionDoesNotLockDiscoveryDuringAudit(t *testing.T) {
	f := newDetectorRefreshFixture(t)
	entered, release := make(chan struct{}), make(chan struct{})
	unblock := sync.OnceFunc(func() { close(release) })
	defer unblock()
	f.audit.onRecord = func(ctx context.Context, event mediation.AuditEvent) error {
		if event.EventType == mediation.AuditCallAllowed {
			close(entered)
			select {
			case <-release:
			case <-ctx.Done():
				return ctx.Err()
			}
		}
		return nil
	}
	var forwards atomic.Int32
	ctx, session := connectAdmissionSession(t, f.bridge, admissionForwarder(func(context.Context, string, string, json.RawMessage) (*mcp.CallToolResult, error) {
		forwards.Add(1)
		return &mcp.CallToolResult{}, nil
	}))
	done := make(chan error, 1)
	go func() {
		_, err := session.CallTool(ctx, &mcp.CallToolParams{Name: "read_data"})
		done <- err
	}()
	waitAdmissionTest(t, entered)
	f.version.Store("det-2")
	if _, err := session.ListTools(ctx, &mcp.ListToolsParams{}); err != nil {
		t.Fatalf("discovery during pre-execution audit: %v", err)
	}
	if forwards.Load() != 0 {
		t.Fatal("forwarding started before audit was persisted")
	}
	unblock()
	if err := waitAdmissionTest(t, done); err != nil {
		t.Fatalf("admitted call no longer succeeded: %v", err)
	}
	if events := f.audit.callDecisions(); len(events) != 1 || events[0].EventType != mediation.AuditCallAllowed || forwards.Load() != 1 {
		t.Fatalf("decisions = %+v, forwards = %d, want one call_allowed and forward", events, forwards.Load())
	}
}

func TestMCPToolsCall_VerificationInvalidatedDuringRefetch(t *testing.T) {
	for _, transition := range []string{"new_version", "rollback", "outage_recovery"} {
		t.Run(transition, func(t *testing.T) {
			f := newDetectorRefreshFixture(t)
			entered, release := make(chan struct{}), make(chan struct{})
			unblock := sync.OnceFunc(func() { close(release) })
			defer unblock()
			var pause atomic.Bool
			f.backend.onList = func(ctx context.Context) error {
				if pause.CompareAndSwap(true, false) {
					close(entered)
					select {
					case <-release:
					case <-ctx.Done():
						return ctx.Err()
					}
				}
				return nil
			}
			var forwards atomic.Int32
			observer := admissionObserver{refreshingBridge: f.bridge, errs: make(chan error, 1)}
			ctx, session := connectAdmissionSession(t, observer, admissionForwarder(func(context.Context, string, string, json.RawMessage) (*mcp.CallToolResult, error) {
				forwards.Add(1)
				return &mcp.CallToolResult{}, nil
			}))
			meta := mcpadapter.RequestMeta{}
			if _, err := f.bridge.ListApprovedTools(ctx, meta); err != nil {
				t.Fatal(err)
			}
			pause.Store(true)
			done := make(chan error, 1)
			go func() {
				_, err := session.CallTool(ctx, &mcp.CallToolParams{Name: "read_data"})
				done <- err
			}()
			waitAdmissionTest(t, entered)

			if transition == "outage_recovery" {
				f.available.Store(false)
				if _, err := f.bridge.ListApprovedTools(ctx, meta); !errors.Is(err, mediation.ErrDetectorUnavailable) {
					t.Fatalf("discovery during outage error = %v", err)
				}
				f.available.Store(true)
			} else {
				f.version.Store("det-2")
				if _, err := f.bridge.ListApprovedTools(ctx, meta); err != nil {
					t.Fatal(err)
				}
				if transition == "rollback" {
					f.version.Store("det-1")
				}
			}
			if _, err := f.bridge.ListApprovedTools(ctx, meta); err != nil {
				t.Fatal(err)
			}
			if _, ok := f.bridge.registry.Lookup("read_data"); !ok {
				t.Fatal("new discovery must publish the same fingerprint")
			}
			unblock()
			if err := waitAdmissionTest(t, done); err == nil || !strings.Contains(err.Error(), "bloccato dal gateway") {
				t.Fatalf("stale authorization error = %v, want blocked RPC error", err)
			}
			if err := waitAdmissionTest(t, observer.errs); !errors.Is(err, mcpadapter.ErrToolBlocked) ||
				!errors.Is(err, mediation.ErrToolBlocked) || !errors.Is(err, mediation.ErrDetectorAuthorizationStale) {
				t.Fatalf("authorization error = %v, want both ErrToolBlocked sentinels and ErrDetectorAuthorizationStale", err)
			}
			if got := forwards.Load(); got != 0 {
				t.Fatalf("stale call forwarded %d times", got)
			}
			event := assertOnlyCallDenied(t, f.audit, mediation.ReasonDetectorAuthorizationStale)
			if event.Backend != "mcp-test" || event.RequestID == "" || event.ClientName != "admission-test" ||
				event.ExpectedFingerprint == "" || event.ExpectedFingerprint != event.ObservedFingerprint {
				t.Fatalf("unexpected stale authorization audit: %+v", event)
			}
		})
	}
}

func TestRefreshingBridge_DiscoveryFailuresAreAuditedAndBlocked(t *testing.T) {
	for _, tc := range []struct {
		name   string
		setup  func(*detectorRefreshFixture)
		cause  error
		reason string
	}{
		{
			name: "refresh_failure",
			setup: func(f *detectorRefreshFixture) {
				f.refreshStatus.Store(http.StatusInternalServerError)
			},
			cause:  mediation.ErrDetectorRefresh,
			reason: mediation.ReasonDetectorError,
		},
		{
			name: "unverified_version",
			setup: func(f *detectorRefreshFixture) {
				f.version.Store("det-2")
				f.classifyVersion.Store("det-3")
			},
			cause:  mediation.ErrDetectorVersionUnverified,
			reason: mediation.ReasonDetectorVersionUnverified,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newDetectorRefreshFixture(t)
			meta := mcpadapter.RequestMeta{RequestID: tc.name}
			var forwards atomic.Int32
			observer := admissionObserver{refreshingBridge: f.bridge, errs: make(chan error, 1)}
			ctx, session := connectAdmissionSession(t, observer, admissionForwarder(func(context.Context, string, string, json.RawMessage) (*mcp.CallToolResult, error) {
				forwards.Add(1)
				return &mcp.CallToolResult{}, nil
			}))
			if _, err := f.bridge.ListApprovedTools(ctx, meta); err != nil {
				t.Fatal(err)
			}
			tc.setup(f)
			if _, err := session.CallTool(ctx, &mcp.CallToolParams{Name: "read_data"}); err == nil ||
				!strings.Contains(err.Error(), "bloccato dal gateway") {
				t.Fatalf("tools/call error = %v, want blocked RPC error", err)
			}
			if err := waitAdmissionTest(t, observer.errs); !errors.Is(err, mcpadapter.ErrToolBlocked) ||
				!errors.Is(err, mediation.ErrToolBlocked) || !errors.Is(err, tc.cause) {
				t.Fatalf("authorization error = %v, want ErrToolBlocked and %v", err, tc.cause)
			}
			assertOnlyCallDenied(t, f.audit, tc.reason)
			if got := forwards.Load(); got != 0 {
				t.Fatalf("denied call forwarded %d times", got)
			}
			if errors.Is(tc.cause, mediation.ErrDetectorVersionUnverified) {
				if _, ok := f.bridge.registry.Lookup("read_data"); ok || f.bridge.hasCached {
					t.Fatal("unstable discovery left an approved catalog")
				}
			}
		})
	}
}

func TestRefreshingBridge_VersionChangeClearsRegistryBeforeFailedDiscovery(t *testing.T) {
	f := newDetectorRefreshFixture(t)
	var fail atomic.Bool
	var foundOldEntry atomic.Bool
	f.backend.onList = func(context.Context) error {
		if !fail.Load() {
			return nil
		}
		_, ok := f.bridge.registry.Lookup("read_data")
		foundOldEntry.Store(ok)
		return errors.New("catalog fetch failed")
	}
	meta := mcpadapter.RequestMeta{}
	if _, err := f.bridge.ListApprovedTools(t.Context(), meta); err != nil {
		t.Fatal(err)
	}
	fail.Store(true)
	f.version.Store("det-2")
	if _, err := f.bridge.AuthorizeCall(t.Context(), meta, "read_data"); !errors.Is(err, mcpadapter.ErrToolBlocked) {
		t.Fatalf("authorization error = %v, want ErrToolBlocked", err)
	}
	assertOnlyCallDenied(t, f.audit, "discovery_failed")
	if _, ok := f.bridge.registry.Lookup("read_data"); ok || foundOldEntry.Load() || f.bridge.hasCached {
		t.Fatal("previous catalog survived version change and failed rediscovery")
	}
	fail.Store(false)
	if _, err := f.bridge.AuthorizeCall(t.Context(), meta, "read_data"); err != nil || f.classifyCalls.Load() != 2 {
		t.Fatalf("authorization after rediscovery: err = %v, classifications = %d", err, f.classifyCalls.Load())
	}
}

func TestRefreshingBridge_DenialAuditFailureStillBlocks(t *testing.T) {
	f := newDetectorRefreshFixture(t)
	var logs bytes.Buffer
	f.bridge.svc.Log = slog.New(slog.NewTextHandler(&logs, nil))
	var attempts atomic.Int32
	f.audit.onRecord = func(_ context.Context, event mediation.AuditEvent) error {
		if event.EventType == mediation.AuditCallDenied {
			attempts.Add(1)
			return errors.New("audit storage failed")
		}
		return nil
	}
	f.available.Store(false)
	if _, err := f.bridge.AuthorizeCall(t.Context(), mcpadapter.RequestMeta{}, "read_data"); !errors.Is(err, mcpadapter.ErrToolBlocked) {
		t.Fatalf("authorization error = %v, want ErrToolBlocked", err)
	}
	if attempts.Load() != 1 || !strings.Contains(logs.String(), "audit storage failed") {
		t.Fatalf("audit attempts = %d, logs = %s", attempts.Load(), &logs)
	}
}

func TestRefreshingBridge_RugPullStillRevokes(t *testing.T) {
	f := newDetectorRefreshFixture(t)
	meta := mcpadapter.RequestMeta{}
	if _, err := f.bridge.ListApprovedTools(t.Context(), meta); err != nil {
		t.Fatal(err)
	}
	f.backend.tools[0].Description = "changed live tool"
	if _, err := f.bridge.AuthorizeCall(t.Context(), meta, "read_data"); !errors.Is(err, mcpadapter.ErrToolBlocked) ||
		!errors.Is(err, mediation.ErrRugPullDetected) {
		t.Fatalf("authorization error = %v, want blocked rug pull", err)
	}
	assertOnlyCallDenied(t, f.audit, mediation.ReasonRugPullDetected)
	if _, ok := f.bridge.registry.Lookup("read_data"); ok {
		t.Fatal("changed tool was not revoked")
	}
}
