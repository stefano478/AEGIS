package mediation

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"testing"
	"time"

	"github.com/stefano478/AEGIS/gateway/internal/domain"
)

type fakeDetector struct{}

func (fakeDetector) Version() string { return "d1" }
func (fakeDetector) Classify(context.Context, domain.Tool) (domain.Verdict, error) {
	return domain.Verdict{Label: domain.LabelBenign, Score: 0.1, DetectorVersion: "d1"}, nil
}

type fakeCache struct{ m map[CacheKey]domain.Verdict }

func (c *fakeCache) Get(_ context.Context, k CacheKey) (domain.Verdict, bool) {
	v, ok := c.m[k]
	return v, ok
}
func (c *fakeCache) Put(_ context.Context, k CacheKey, v domain.Verdict) { c.m[k] = v }

type fakePolicy struct {
	delay time.Duration
	out   func(fp domain.Fingerprint) domain.PolicyOutcome
	err   error
}

// NOTE: Inserendo questi due doppi vuoti i test girano in maniera corretta
type fakeBackend struct{}

func (fakeBackend) ListTools(context.Context) ([]domain.Tool, error) { return nil, nil }

type fakeAudit struct{}

func (fakeAudit) Record(context.Context, AuditEvent) {}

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
	got   domain.Verdict
	calls int
	out   func(fp domain.Fingerprint) domain.PolicyOutcome
}

func (p *recordingPolicy) Decide(_ context.Context, t domain.Tool, v domain.Verdict) (domain.PolicyOutcome, error) {
	p.calls++
	p.got = v
	fp, _ := t.Fingerprint()
	return p.out(fp), nil
}

func newSvc(t *testing.T, d Detector, p PolicyEngine, c Cache) *Service {
	t.Helper()
	s, err := New(Deps{
		Backend: fakeBackend{}, Detector: d, Policy: p, Cache: c,
		Audit: fakeAudit{}, Registry: NewRegistry(), Log: slog.Default(),
	}, 100*time.Millisecond, 100*time.Millisecond, 2)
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
