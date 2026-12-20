package mediation

import (
	"context"
	"errors"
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
	s, err := New(Deps{
		Backend:  fakeBackend{}, // da sostituire con un fake se il tuo New lo richiede non nil
		Detector: fakeDetector{}, Policy: p,
		Cache:    &fakeCache{m: map[CacheKey]domain.Verdict{}},
		Audit:    fakeAudit{},
		Registry: NewRegistry(),
		Log:      slog.Default(),
	}, time.Second, 50*time.Millisecond, 2)
	if err != nil {
		t.Fatal(err)
	}
	return s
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
