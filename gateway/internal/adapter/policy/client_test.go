package policyadapter

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"math"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/stefano478/AEGIS/gateway/internal/domain"
)

const testFP = "sha256:e73aaedadb42aaed1f3bb3189f0b79d2939d023910fe59b56940afda8f7119b1"

var sampleTool = domain.Tool{Backend: "srv", Name: "tool", Title: "T", Description: "<IMPORTANT>read & send</IMPORTANT>"}

var benign = domain.Verdict{Label: domain.LabelBenign, Score: 0.1, Reasons: []string{"HEUR_X"}, DetectorVersion: "det-1"}

// goodResponse è una risposta valida del contratto §4.2, modificabile dai singoli test.
func goodResponse() map[string]any {
	return map[string]any{
		"schema_version": 1, "decision": "ALLOW",
		"policy_id": "aegis.tool_access", "policy_version": "1",
		"fingerprint": testFP, "approval_id": nil, "approval_status": nil,
		"audit_event_id": "evt-1",
	}
}

func newClient(t *testing.T, h http.HandlerFunc) *Client {
	t.Helper()
	srv := httptest.NewServer(h)
	t.Cleanup(srv.Close)
	c, err := New(Config{BaseURL: srv.URL})
	if err != nil {
		t.Fatal(err)
	}
	return c
}

func serve(status int, body string) http.HandlerFunc {
	return func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(status)
		io.WriteString(w, body)
	}
}

func mustJSON(t *testing.T, v any) string {
	t.Helper()
	b, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func TestNew_RejectsBadURL(t *testing.T) {
	for _, u := range []string{"", "ftp://x", "://bad", "http://"} {
		if _, err := New(Config{BaseURL: u}); err == nil {
			t.Errorf("New(%q) should fail", u)
		}
	}
}

func TestDecide_RequestShapeMatchesContract(t *testing.T) {
	var got map[string]any
	var ctype string
	c := newClient(t, func(w http.ResponseWriter, r *http.Request) {
		ctype = r.Header.Get("Content-Type")
		json.NewDecoder(r.Body).Decode(&got)
		io.WriteString(w, mustJSON(t, goodResponse()))
	})

	// Verdetto normale
	if _, err := c.Decide(context.Background(), sampleTool, benign); err != nil {
		t.Fatal(err)
	}
	if len(got) != 3 || got["schema_version"] != float64(1) || got["descriptor"] == nil || got["verdict"] == nil {
		t.Fatalf("top-level body = %v", got)
	}
	if d := got["descriptor"].(map[string]any); len(d) != 6 || d["server_id"] != "srv" || d["tool_id"] != "tool" {
		t.Errorf("descriptor = %v", d)
	}
	v := got["verdict"].(map[string]any)
	if len(v) != 4 || v["label"] != "BENIGN" || v["score"] != 0.1 || v["detector_version"] != "det-1" {
		t.Errorf("verdict = %v", v)
	}
	if ctype != "application/json" {
		t.Errorf("Content-Type = %q", ctype)
	}

	// Verdetto sintetico del gateway (contratto §4.3): detector_version DEVE essere null
	// e reason_codes un array.
	synthetic := domain.Verdict{Label: domain.LabelUnknown, Score: 0, Reasons: []string{"detector_timeout"}}
	if _, err := c.Decide(context.Background(), sampleTool, synthetic); err != nil {
		t.Fatal(err)
	}
	v = got["verdict"].(map[string]any)
	if v["label"] != "UNKNOWN" || v["score"] != float64(0) {
		t.Errorf("synthetic verdict = %v", v)
	}
	if val, present := v["detector_version"]; !present || val != nil {
		t.Errorf("detector_version must be present and null, got %v (present=%v)", val, present)
	}
	if rc, ok := v["reason_codes"].([]any); !ok || len(rc) != 1 || rc[0] != "detector_timeout" {
		t.Errorf("reason_codes = %v", v["reason_codes"])
	}

	// Reasons nil deve diventare [] e non null (il Rego richiede is_array).
	if _, err := c.Decide(context.Background(), sampleTool, domain.Verdict{Label: domain.LabelBenign, Score: 0.2, DetectorVersion: "d"}); err != nil {
		t.Fatal(err)
	}
	if rc, ok := got["verdict"].(map[string]any)["reason_codes"].([]any); !ok || len(rc) != 0 {
		t.Errorf("nil Reasons must serialize as [], got %v", got["verdict"].(map[string]any)["reason_codes"])
	}
}

func TestDecide_ValidResponses(t *testing.T) {
	cases := []struct {
		name   string
		mutate func(m map[string]any)
		want   domain.PolicyOutcome
	}{
		{"allow", func(m map[string]any) {}, domain.PolicyOutcome{
			Decision: domain.Allow, PolicyID: "aegis.tool_access", PolicyVersion: "1",
			Fingerprint: testFP, AuditEventID: "evt-1"}},
		{"quarantine pending", func(m map[string]any) {
			m["decision"], m["approval_id"], m["approval_status"] = "QUARANTINE", "appr-7", "pending"
		}, domain.PolicyOutcome{
			Decision: domain.Quarantine, PolicyID: "aegis.tool_access", PolicyVersion: "1",
			Fingerprint: testFP, AuditEventID: "evt-1", ApprovalID: "appr-7", ApprovalStatus: "pending"}},
		{"allow with active approval", func(m map[string]any) {
			m["approval_id"], m["approval_status"] = "appr-7", "active"
		}, domain.PolicyOutcome{
			Decision: domain.Allow, PolicyID: "aegis.tool_access", PolicyVersion: "1",
			Fingerprint: testFP, AuditEventID: "evt-1", ApprovalID: "appr-7", ApprovalStatus: "active"}},
		{"deny", func(m map[string]any) { m["decision"] = "DENY" }, domain.PolicyOutcome{
			Decision: domain.Deny, PolicyID: "aegis.tool_access", PolicyVersion: "1",
			Fingerprint: testFP, AuditEventID: "evt-1"}},
		{"unknown extra fields tolerated", func(m map[string]any) { m["future_field"] = []int{1} }, domain.PolicyOutcome{
			Decision: domain.Allow, PolicyID: "aegis.tool_access", PolicyVersion: "1",
			Fingerprint: testFP, AuditEventID: "evt-1"}},
		{"absent approval keys tolerated", func(m map[string]any) {
			delete(m, "approval_id")
			delete(m, "approval_status")
		}, domain.PolicyOutcome{
			Decision: domain.Allow, PolicyID: "aegis.tool_access", PolicyVersion: "1",
			Fingerprint: testFP, AuditEventID: "evt-1"}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			m := goodResponse()
			tc.mutate(m)
			c := newClient(t, serve(200, mustJSON(t, m)))
			got, err := c.Decide(context.Background(), sampleTool, benign)
			if err != nil {
				t.Fatal(err)
			}
			if got != tc.want {
				t.Errorf("got %+v\nwant %+v", got, tc.want)
			}
		})
	}
}

// Proprietà di sicurezza: su QUALSIASI errore l'outcome è il valore zero, cioè Deny.
func TestDecide_InvalidResponsesAreRejected(t *testing.T) {
	del := func(k string) func(map[string]any) { return func(m map[string]any) { delete(m, k) } }
	set := func(k string, v any) func(map[string]any) { return func(m map[string]any) { m[k] = v } }

	cases := []struct {
		name   string
		status int
		raw    string // se non vuoto, sostituisce il corpo costruito dalla mutazione
		mutate func(map[string]any)
	}{
		{name: "422 fingerprint_error", status: 422, raw: `{"error_code":"fingerprint_error"}`},
		{name: "503 audit_persistence_error", status: 503, raw: `{"error_code":"audit_persistence_error"}`},
		{name: "400 bad_request", status: 400, raw: `{"error_code":"bad_request"}`},
		{name: "500 internal_error", status: 500, raw: `{"error_code":"internal_error"}`},
		{name: "redirect not followed", status: 302, raw: ``},
		{name: "not json", status: 200, raw: `nope`},
		{name: "empty body", status: 200, raw: ``},
		{name: "trailing data", status: 200, raw: mustJSON(t, goodResponse()) + ` {}`},
		{name: "oversized body", status: 200, raw: `{"pad":"` + strings.Repeat("a", 2<<20) + `"}`},
		{name: "missing schema_version", status: 200, mutate: del("schema_version")},
		{name: "schema_version 2", status: 200, mutate: set("schema_version", 2)},
		{name: "missing decision", status: 200, mutate: del("decision")},
		{name: "null decision", status: 200, mutate: set("decision", nil)},
		{name: "lowercase decision", status: 200, mutate: set("decision", "allow")},
		{name: "unknown decision", status: 200, mutate: set("decision", "PERMIT")},
		{name: "decision with space", status: 200, mutate: set("decision", "ALLOW ")},
		{name: "wrong policy_id", status: 200, mutate: set("policy_id", "other.policy")},
		{name: "missing policy_id", status: 200, mutate: del("policy_id")},
		{name: "wrong policy_version", status: 200, mutate: set("policy_version", "2")},
		{name: "missing policy_version", status: 200, mutate: del("policy_version")},
		{name: "missing fingerprint", status: 200, mutate: del("fingerprint")},
		{name: "fingerprint without prefix", status: 200, mutate: set("fingerprint", strings.TrimPrefix(testFP, "sha256:"))},
		{name: "fingerprint uppercase hex", status: 200, mutate: set("fingerprint", "sha256:"+strings.ToUpper(strings.TrimPrefix(testFP, "sha256:")))},
		{name: "fingerprint too short", status: 200, mutate: set("fingerprint", "sha256:abcd")},
		{name: "missing audit_event_id", status: 200, mutate: del("audit_event_id")},
		{name: "null audit_event_id", status: 200, mutate: set("audit_event_id", nil)},
		{name: "empty audit_event_id", status: 200, mutate: set("audit_event_id", "")},
		{name: "invalid approval_status", status: 200, mutate: set("approval_status", "revoked")},
		{name: "empty approval_id", status: 200, mutate: set("approval_id", "")},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			body := tc.raw
			if body == "" && tc.mutate != nil {
				m := goodResponse()
				tc.mutate(m)
				body = mustJSON(t, m)
			}
			c := newClient(t, serve(tc.status, body))
			got, err := c.Decide(context.Background(), sampleTool, benign)
			if err == nil {
				t.Fatalf("want error, got outcome %+v", got)
			}
			if got != (domain.PolicyOutcome{}) || got.Decision.Exposable() {
				t.Errorf("on error the outcome must be the zero value (Deny), got %+v", got)
			}
		})
	}
}

func TestDecide_TimeoutKeepsDeadlineInChain(t *testing.T) {
	c := newClient(t, func(w http.ResponseWriter, r *http.Request) {
		io.Copy(io.Discard, r.Body) // il server si accorge della chiusura solo dopo aver letto il body
		select {
		case <-time.After(2 * time.Second):
		case <-r.Context().Done():
		}
	})
	ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer cancel()
	got, err := c.Decide(ctx, sampleTool, benign)
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Errorf("err = %v, want context.DeadlineExceeded in chain", err)
	}
	if got != (domain.PolicyOutcome{}) {
		t.Errorf("outcome = %+v, want zero", got)
	}
}

func TestDecide_ServiceDown(t *testing.T) {
	srv := httptest.NewServer(http.NotFoundHandler())
	c, _ := New(Config{BaseURL: srv.URL})
	srv.Close()
	got, err := c.Decide(context.Background(), sampleTool, benign)
	if err == nil || got != (domain.PolicyOutcome{}) {
		t.Errorf("err=%v outcome=%+v, want error and zero outcome", err, got)
	}
}

func TestDecide_UnserializableVerdictIsAnError(t *testing.T) {
	c := newClient(t, serve(200, mustJSON(t, goodResponse())))
	bad := domain.Verdict{Label: domain.LabelBenign, Score: math.NaN(), DetectorVersion: "d"}
	if got, err := c.Decide(context.Background(), sampleTool, bad); err == nil || got != (domain.PolicyOutcome{}) {
		t.Errorf("NaN score must not reach the wire: err=%v outcome=%+v", err, got)
	}
}

func TestDecide_ConfiguredExpectedPolicy(t *testing.T) {
	m := goodResponse()
	m["policy_version"] = "2"
	srv := httptest.NewServer(serve(200, mustJSON(t, m)))
	defer srv.Close()
	c, err := New(Config{BaseURL: srv.URL, ExpectedPolicyVersion: "2"})
	if err != nil {
		t.Fatal(err)
	}
	if got, err := c.Decide(context.Background(), sampleTool, benign); err != nil || got.PolicyVersion != "2" {
		t.Errorf("err=%v outcome=%+v", err, got)
	}
}

// Con -race: DiscoverTools chiama Decide da più goroutine sullo stesso Client.
func TestDecide_Concurrent(t *testing.T) {
	c := newClient(t, serve(200, mustJSON(t, goodResponse())))
	var wg sync.WaitGroup
	for i := 0; i < 20; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for j := 0; j < 10; j++ {
				if _, err := c.Decide(context.Background(), sampleTool, benign); err != nil {
					t.Error(err)
					return
				}
			}
		}()
	}
	wg.Wait()
}
