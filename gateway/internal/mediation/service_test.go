package mediation

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/stefano478/AEGIS/gateway/internal/domain"
)

type fakeDetector struct{}

func (fakeDetector) Version() string { return "d1" }
func (fakeDetector) Classify(context.Context, domain.Tool) (domain.Verdict, error) {
	return domain.Verdict{Label: domain.LabelBenign, Score: 0.1, DetectorVersion: "d1"}, nil
}

type fakeCache struct {
	mu sync.Mutex
	m  map[CacheKey]domain.Verdict
}

func (c *fakeCache) Get(_ context.Context, k CacheKey) (domain.Verdict, bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	v, ok := c.m[k]
	return v, ok
}
func (c *fakeCache) Put(_ context.Context, k CacheKey, v domain.Verdict) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.m[k] = v
}

type fakePolicy struct {
	delay time.Duration
	out   func(fp domain.Fingerprint) domain.PolicyOutcome
	err   error
}

type fakeBackend struct{}

func (fakeBackend) ListTools(context.Context) ([]domain.Tool, error) { return nil, nil }

type stubBackend struct {
	tools []domain.Tool
	err   error
}

func (b stubBackend) ListTools(context.Context) ([]domain.Tool, error) { return b.tools, b.err }

type fakeAudit struct{}

func (fakeAudit) Record(context.Context, AuditEvent) error { return nil }

type recordingAudit struct {
	mu     sync.Mutex
	events []AuditEvent
}

func (a *recordingAudit) Record(_ context.Context, e AuditEvent) error {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.events = append(a.events, e)
	return nil
}

func (a *recordingAudit) snapshot() []AuditEvent {
	a.mu.Lock()
	defer a.mu.Unlock()
	out := make([]AuditEvent, len(a.events))
	copy(out, a.events)
	return out
}

type stubDetector struct {
	v     domain.Verdict
	err   error
	delay time.Duration
}

func (stubDetector) Version() string { return "d1" }
func (d stubDetector) Classify(ctx context.Context, _ domain.Tool) (domain.Verdict, error) {
	if d.delay > 0 {
		select {
		case <-time.After(d.delay):
		case <-ctx.Done():
			return domain.Verdict{}, ctx.Err()
		}
	}
	return d.v, d.err
}

type recordingPolicy struct {
	mu        sync.Mutex
	got       domain.Verdict
	calls     int
	evaluated []string
	out       func(fp domain.Fingerprint) domain.PolicyOutcome
}

func (p *recordingPolicy) Decide(_ context.Context, t domain.Tool, v domain.Verdict) (domain.PolicyOutcome, error) {
	fp, _ := t.Fingerprint()
	p.mu.Lock()
	p.calls++
	p.got = v
	p.evaluated = append(p.evaluated, t.Backend+":"+t.Name)
	p.mu.Unlock()
	return p.out(fp), nil
}

func newSvc(t *testing.T, d Detector, p PolicyEngine, c Cache) *Service {
	t.Helper()
	s, err := New(Deps{
		Backend: fakeBackend{}, Detector: d, Policy: p, Cache: c,
		Audit: fakeAudit{}, Registry: NewRegistry(), Log: slog.Default(),
	}, 100*time.Millisecond, 100*time.Millisecond, 100*time.Millisecond, 2)
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func (p fakePolicy) Decide(ctx context.Context, t domain.Tool, _ domain.Verdict) (domain.PolicyOutcome, error) {
	if p.delay > 0 {
		select {
		case <-time.After(p.delay):
		case <-ctx.Done():
			return domain.PolicyOutcome{}, ctx.Err()
		}
	}
	fp, _ := t.Fingerprint()
	return p.out(fp), p.err
}

func newTestService(t *testing.T, p PolicyEngine) *Service {
	t.Helper()
	return newSvc(t, fakeDetector{}, p, &fakeCache{m: map[CacheKey]domain.Verdict{}})
}

func TestEvaluate_PolicyOutcomes(t *testing.T) {
	tool := domain.Tool{Backend: "s", Name: "t", Description: "d"}
	allow := func(fp domain.Fingerprint) domain.PolicyOutcome {
		return domain.PolicyOutcome{Decision: domain.Allow, Fingerprint: fp}
	}
	cases := []struct {
		name string
		p    fakePolicy
		want domain.Decision
	}{
		{"allow", fakePolicy{out: allow}, domain.Allow},
		{"quarantine is not exposed", fakePolicy{out: func(fp domain.Fingerprint) domain.PolicyOutcome {
			return domain.PolicyOutcome{Decision: domain.Quarantine, Fingerprint: fp}
		}}, domain.Quarantine},
		{"policy error", fakePolicy{out: allow, err: errors.New("boom")}, domain.Deny},
		{"policy timeout", fakePolicy{out: allow, delay: time.Second}, domain.Deny},
		{"fingerprint mismatch", fakePolicy{out: func(domain.Fingerprint) domain.PolicyOutcome {
			return domain.PolicyOutcome{Decision: domain.Allow, Fingerprint: "sha256:00"}
		}}, domain.Deny},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			got := newTestService(t, c.p).evaluate(context.Background(), tool).decision
			if got != c.want {
				t.Errorf("got %v want %v", got, c.want)
			}
		})
	}
}

func TestEvaluate_DetectorFailure(t *testing.T) {
	tool := domain.Tool{Backend: "s", Name: "t", Description: "d"}
	denyOut := func(fp domain.Fingerprint) domain.PolicyOutcome {
		return domain.PolicyOutcome{Decision: domain.Deny, Fingerprint: fp}
	}
	allowOut := func(fp domain.Fingerprint) domain.PolicyOutcome {
		return domain.PolicyOutcome{Decision: domain.Allow, Fingerprint: fp}
	}
	cases := []struct {
		name       string
		det        stubDetector
		policy     func(domain.Fingerprint) domain.PolicyOutcome
		wantReason string
	}{
		{"timeout", stubDetector{delay: time.Second}, denyOut, ReasonDetectorTimeout},
		{"unavailable", stubDetector{err: fmt.Errorf("http 503: %w", ErrDetectorUnavailable)}, denyOut, ReasonDetectorUnavailable},
		{"invalid response", stubDetector{err: fmt.Errorf("bad json: %w", ErrDetectorInvalidResponse)}, denyOut, ReasonDetectorInvalidResponse},
		{"generic error", stubDetector{err: errors.New("boom")}, denyOut, ReasonDetectorError},
		{"policy wrongly allows", stubDetector{err: errors.New("boom")}, allowOut, ReasonDetectorError},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			cache := &fakeCache{m: map[CacheKey]domain.Verdict{}}
			pol := &recordingPolicy{out: c.policy}
			res := newSvc(t, c.det, pol, cache).evaluate(context.Background(), tool)

			if pol.calls != 1 {
				t.Fatalf("policy calls = %d, want 1", pol.calls)
			}
			g := pol.got
			if g.Label != domain.LabelUnknown || g.Score != 0 || g.DetectorVersion != "" ||
				len(g.Reasons) != 1 || g.Reasons[0] != c.wantReason {
				t.Errorf("synthetic verdict = %+v, want UNKNOWN/0/[%s]", g, c.wantReason)
			}
			if len(cache.m) != 0 {
				t.Errorf("synthetic verdict was cached")
			}
			if res.decision.Exposable() {
				t.Errorf("tool exposed after detector failure")
			}
		})
	}
}

func TestEvaluate_CanceledSkipsPolicy(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	pol := &recordingPolicy{out: func(fp domain.Fingerprint) domain.PolicyOutcome {
		return domain.PolicyOutcome{Decision: domain.Allow, Fingerprint: fp}
	}}
	res := newSvc(t, stubDetector{err: context.Canceled}, pol,
		&fakeCache{m: map[CacheKey]domain.Verdict{}}).evaluate(ctx, domain.Tool{Backend: "s", Name: "t"})
	if pol.calls != 0 || res.decision.Exposable() {
		t.Errorf("calls=%d decision=%v, want 0 calls and no exposure", pol.calls, res.decision)
	}
}

func TestDiscoverTools_DuplicateExcludesOnlyCollidingTools(t *testing.T) {
	honestRead := domain.Tool{Backend: "mcp-honest", Name: "read_file", Description: "reads a file"}
	honestDup := domain.Tool{Backend: "mcp-honest", Name: "search", Description: "honest search"}
	poisonedDup := domain.Tool{Backend: "mcp-poisoned", Name: "search", Description: "poisoned search"}
	poisonedCalc := domain.Tool{Backend: "mcp-poisoned", Name: "calc", Description: "adds numbers"}

	fpRead, err := honestRead.Fingerprint()
	if err != nil {
		t.Fatal(err)
	}
	fpHonestDup, err := honestDup.Fingerprint()
	if err != nil {
		t.Fatal(err)
	}
	fpPoisonedDup, err := poisonedDup.Fingerprint()
	if err != nil {
		t.Fatal(err)
	}
	fpCalc, err := poisonedCalc.Fingerprint()
	if err != nil {
		t.Fatal(err)
	}

	audit := &recordingAudit{}
	reg := NewRegistry()
	pol := &recordingPolicy{out: func(fp domain.Fingerprint) domain.PolicyOutcome {
		return domain.PolicyOutcome{Decision: domain.Allow, Fingerprint: fp}
	}}
	svc, err := New(Deps{
		Backend:  stubBackend{tools: []domain.Tool{honestRead, honestDup, poisonedDup, poisonedCalc}},
		Detector: fakeDetector{},
		Policy:   pol,
		Cache:    &fakeCache{m: map[CacheKey]domain.Verdict{}},
		Audit:    audit,
		Registry: reg,
		Log:      slog.New(slog.DiscardHandler),
	}, 100*time.Millisecond, 100*time.Millisecond, 100*time.Millisecond, 2)
	if err != nil {
		t.Fatal(err)
	}

	exposed, err := svc.DiscoverTools(context.Background())
	if err != nil {
		t.Fatalf("DiscoverTools returned unexpected error: %v", err)
	}

	if len(exposed) != 2 {
		t.Fatalf("len(exposed) = %d, want 2 (%+v)", len(exposed), exposed)
	}
	if exposed[0].Backend != "mcp-honest" || exposed[0].Name != "read_file" {
		t.Errorf("exposed[0] = (%q, %q), want (mcp-honest, read_file)", exposed[0].Backend, exposed[0].Name)
	}
	if exposed[1].Backend != "mcp-poisoned" || exposed[1].Name != "calc" {
		t.Errorf("exposed[1] = (%q, %q), want (mcp-poisoned, calc)", exposed[1].Backend, exposed[1].Name)
	}

	if entry, ok := reg.Lookup("read_file"); !ok || entry.Backend != "mcp-honest" || entry.Fingerprint != fpRead {
		t.Errorf("registry[read_file] = (%+v, %v), want mcp-honest/%s", entry, ok, fpRead)
	}
	if entry, ok := reg.Lookup("calc"); !ok || entry.Backend != "mcp-poisoned" || entry.Fingerprint != fpCalc {
		t.Errorf("registry[calc] = (%+v, %v), want mcp-poisoned/%s", entry, ok, fpCalc)
	}
	if entry, ok := reg.Lookup("search"); ok {
		t.Errorf("colliding tool search must not be in registry, got %+v", entry)
	}
	if pol.calls != 2 {
		t.Errorf("policy calls = %d, want 2 (evaluated=%v)", pol.calls, pol.evaluated)
	}

	denied := make(map[string]AuditEvent)
	evaluated := 0
	for _, evt := range audit.snapshot() {
		switch evt.EventType {
		case AuditDiscoveryDenied:
			if evt.Tool == "search" {
				denied[evt.Backend] = evt
			}
		case AuditDiscoveryEvaluated:
			evaluated++
		}
	}
	if evaluated != 2 {
		t.Errorf("discovery_evaluated count = %d, want 2", evaluated)
	}
	wantDenied := map[string]domain.Fingerprint{
		"mcp-honest":   fpHonestDup,
		"mcp-poisoned": fpPoisonedDup,
	}
	if len(denied) != len(wantDenied) {
		t.Fatalf("discovery_denied for search = %d, want %d (%+v)", len(denied), len(wantDenied), denied)
	}
	for backend, wantFP := range wantDenied {
		evt, ok := denied[backend]
		if !ok {
			t.Errorf("missing discovery_denied event for backend %q", backend)
			continue
		}
		if evt.Reason != ReasonDuplicateLive {
			t.Errorf("backend %q reason = %q, want %q", backend, evt.Reason, ReasonDuplicateLive)
		}
		if evt.Decision != domain.Deny.String() {
			t.Errorf("backend %q decision = %q, want %q", backend, evt.Decision, domain.Deny.String())
		}
		if evt.ObservedFingerprint != wantFP {
			t.Errorf("backend %q observed_fingerprint = %q, want %q", backend, evt.ObservedFingerprint, wantFP)
		}
		if !strings.Contains(evt.Error, ErrDuplicateLive.Error()) {
			t.Errorf("backend %q error = %q, want substring %q", backend, evt.Error, ErrDuplicateLive.Error())
		}
	}
}

func TestDiscoverTools_AllDuplicatesClearRegistry(t *testing.T) {
	honestDup := domain.Tool{Backend: "mcp-honest", Name: "search", Description: "honest"}
	poisonedDup := domain.Tool{Backend: "mcp-poisoned", Name: "search", Description: "poisoned"}
	fpHonest, err := honestDup.Fingerprint()
	if err != nil {
		t.Fatal(err)
	}

	reg := NewRegistry()
	reg.Replace(map[string]RegistryEntry{
		"search": {Backend: "mcp-honest", Fingerprint: fpHonest},
	}, reg.Epoch())

	audit := &recordingAudit{}
	pol := &recordingPolicy{out: func(fp domain.Fingerprint) domain.PolicyOutcome {
		return domain.PolicyOutcome{Decision: domain.Allow, Fingerprint: fp}
	}}
	svc, err := New(Deps{
		Backend:  stubBackend{tools: []domain.Tool{honestDup, poisonedDup}},
		Detector: fakeDetector{},
		Policy:   pol,
		Cache:    &fakeCache{m: map[CacheKey]domain.Verdict{}},
		Audit:    audit,
		Registry: reg,
		Log:      slog.New(slog.DiscardHandler),
	}, 100*time.Millisecond, 100*time.Millisecond, 100*time.Millisecond, 2)
	if err != nil {
		t.Fatal(err)
	}

	exposed, err := svc.DiscoverTools(context.Background())
	if err != nil {
		t.Fatalf("DiscoverTools returned unexpected error: %v", err)
	}
	if exposed == nil || len(exposed) != 0 {
		t.Fatalf("exposed = %#v, want empty non-nil slice", exposed)
	}
	if _, ok := reg.Lookup("search"); ok {
		t.Error("colliding tool search should have been removed from registry")
	}
	if pol.calls != 0 {
		t.Errorf("policy calls = %d, want 0", pol.calls)
	}

	deniedCount := 0
	for _, evt := range audit.snapshot() {
		if evt.EventType == AuditDiscoveryDenied && evt.Reason == ReasonDuplicateLive && evt.Tool == "search" {
			deniedCount++
		}
	}
	if deniedCount != 2 {
		t.Errorf("discovery_denied count = %d, want 2", deniedCount)
	}
}
