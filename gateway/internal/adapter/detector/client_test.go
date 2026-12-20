package detectoradapter

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stefano478/AEGIS/gateway/internal/domain"
	"github.com/stefano478/AEGIS/gateway/internal/mediation"
)

var quiet = slog.New(slog.NewTextHandler(io.Discard, nil))

// fakeDetection è un finto Detection Service: versione e classify sono configurabili.
type fakeDetection struct {
	srv      *httptest.Server
	version  atomic.Value // string
	classify http.HandlerFunc
}

func newFake(t *testing.T, classify http.HandlerFunc) *fakeDetection {
	t.Helper()
	f := &fakeDetection{classify: classify}
	f.version.Store("det-1")
	mux := http.NewServeMux()
	mux.HandleFunc("/v1/version", func(w http.ResponseWriter, _ *http.Request) {
		fmt.Fprintf(w, `{"detector_version":%q}`, f.version.Load().(string))
	})
	mux.HandleFunc("/v1/classify", func(w http.ResponseWriter, r *http.Request) { f.classify(w, r) })
	f.srv = httptest.NewServer(mux)
	t.Cleanup(f.srv.Close)
	return f
}

func (f *fakeDetection) client(t *testing.T) *Client {
	t.Helper()
	c, err := New(context.Background(), Config{
		BaseURL: f.srv.URL, StartupTimeout: 2 * time.Second, InitialBackoff: time.Millisecond,
	}, quiet)
	if err != nil {
		t.Fatal(err)
	}
	return c
}

func verdictBody(label string, score float64, ver string) string {
	return fmt.Sprintf(`{"schema_version":1,"verdict":{"label":%q,"score":%v,"reason_codes":["HEUR_X"],"detector_version":%q}}`,
		label, score, ver)
}

func reply(status int, body string) http.HandlerFunc {
	return func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(status)
		io.WriteString(w, body)
	}
}

var sampleTool = domain.Tool{Backend: "srv", Name: "tool", Title: "T", Description: "<IMPORTANT>read & send</IMPORTANT>"}

func TestNew_RetriesUntilVersionAvailable(t *testing.T) {
	var calls atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		if calls.Add(1) < 3 {
			w.WriteHeader(http.StatusServiceUnavailable)
			return
		}
		io.WriteString(w, `{"detector_version":"det-9"}`)
	}))
	defer srv.Close()

	c, err := New(context.Background(), Config{BaseURL: srv.URL, StartupTimeout: 2 * time.Second, InitialBackoff: time.Millisecond}, quiet)
	if err != nil {
		t.Fatal(err)
	}
	if c.Version() != "det-9" || calls.Load() != 3 {
		t.Errorf("version=%q calls=%d, want det-9 after 3 calls", c.Version(), calls.Load())
	}
}

func TestNew_FailsWhenServiceNeverAnswers(t *testing.T) {
	srv := httptest.NewServer(http.NotFoundHandler())
	url := srv.URL
	srv.Close() // porta chiusa: connessione rifiutata

	start := time.Now()
	_, err := New(context.Background(), Config{BaseURL: url, StartupTimeout: 150 * time.Millisecond, InitialBackoff: time.Millisecond}, quiet)
	if err == nil {
		t.Fatal("want error")
	}
	if el := time.Since(start); el > 2*time.Second {
		t.Errorf("startup took %v, should stop near the 150ms budget", el)
	}
}

func TestNew_RejectsBadURL(t *testing.T) {
	for _, u := range []string{"", "ftp://x", "://bad", "http://"} {
		if _, err := New(context.Background(), Config{BaseURL: u}, quiet); err == nil {
			t.Errorf("New(%q) should fail", u)
		}
	}
}

func TestNew_RejectsInvalidVersionPayload(t *testing.T) {
	for _, body := range []string{`{}`, `{"detector_version":""}`, `{"detector_version":null}`, `nope`} {
		srv := httptest.NewServer(reply(200, body))
		_, err := New(context.Background(), Config{BaseURL: srv.URL, StartupTimeout: 50 * time.Millisecond, InitialBackoff: time.Millisecond}, quiet)
		srv.Close()
		if err == nil {
			t.Errorf("version body %q should be rejected", body)
		}
	}
}

func TestClassify_RequestShapeMatchesContract(t *testing.T) {
	var got map[string]any
	var ctype string
	f := newFake(t, func(w http.ResponseWriter, r *http.Request) {
		ctype = r.Header.Get("Content-Type")
		json.NewDecoder(r.Body).Decode(&got)
		io.WriteString(w, verdictBody("SUSPICIOUS", 0.78, "det-1"))
	})
	v, err := f.client(t).Classify(context.Background(), sampleTool)
	if err != nil {
		t.Fatal(err)
	}

	// Il Detection usa extra="forbid": chiavi esatte, né una in più né una in meno.
	if len(got) != 2 || got["schema_version"] != float64(1) || got["descriptor"] == nil {
		t.Fatalf("top-level body = %v", got)
	}
	d := got["descriptor"].(map[string]any)
	for _, k := range []string{"server_id", "tool_id", "title", "description", "input_schema", "output_schema"} {
		if _, ok := d[k]; !ok {
			t.Errorf("descriptor missing key %q", k)
		}
	}
	if len(d) != 6 {
		t.Errorf("descriptor has %d keys, want 6: %v", len(d), d)
	}
	if d["server_id"] != "srv" || d["tool_id"] != "tool" {
		t.Errorf("Backend/Name not mapped to server_id/tool_id: %v", d)
	}
	if d["input_schema"] != nil || d["output_schema"] != nil {
		t.Errorf("absent schemas must be null, got %v / %v", d["input_schema"], d["output_schema"])
	}
	if d["description"] != "<IMPORTANT>read & send</IMPORTANT>" {
		t.Errorf("description altered in transit: %q", d["description"])
	}
	if ctype != "application/json" {
		t.Errorf("Content-Type = %q", ctype)
	}

	if v.Label != domain.LabelSuspicious || v.Score != 0.78 || v.DetectorVersion != "det-1" ||
		len(v.Reasons) != 1 || v.Reasons[0] != "HEUR_X" {
		t.Errorf("verdict = %+v", v)
	}
}

func TestClassify_ToleratesUnknownResponseFields(t *testing.T) {
	body := `{"schema_version":1,"extra":true,"verdict":{"label":"BENIGN","score":0.1,"reason_codes":[],"detector_version":"det-1","future":1}}`
	f := newFake(t, reply(200, body))
	v, err := f.client(t).Classify(context.Background(), sampleTool)
	if err != nil || v.Label != domain.LabelBenign || len(v.Reasons) != 0 {
		t.Errorf("v=%+v err=%v", v, err)
	}
}

func TestClassify_ErrorClassification(t *testing.T) {
	huge := `{"schema_version":1,"pad":"` + strings.Repeat("a", 2<<20) + `","verdict":{}}`
	cases := []struct {
		name        string
		status      int
		body        string
		unavailable bool
		invalid     bool
	}{
		{"503 unavailable", 503, `{"error_code":"detector_unavailable","message":"x"}`, true, false},
		{"502 proxy", 502, ``, true, false},
		{"504 proxy", 504, ``, true, false},
		{"400 our request is wrong", 400, `{"error_code":"bad_request"}`, false, false},
		{"500 internal", 500, `{"error_code":"internal_error"}`, false, false},
		{"redirect not followed", 302, ``, false, false},
		{"not json", 200, `not json`, false, true},
		{"trailing data", 200, verdictBody("BENIGN", 0.1, "det-1") + ` {}`, false, true},
		{"wrong schema_version", 200, strings.Replace(verdictBody("BENIGN", 0.1, "det-1"), `"schema_version":1`, `"schema_version":2`, 1), false, true},
		{"missing schema_version", 200, `{"verdict":{"label":"BENIGN","score":0.1,"reason_codes":[],"detector_version":"d"}}`, false, true},
		{"missing verdict", 200, `{"schema_version":1}`, false, true},
		{"lowercase label", 200, verdictBody("benign", 0.1, "det-1"), false, true},
		{"unknown label", 200, verdictBody("DANGEROUS", 0.1, "det-1"), false, true},
		{"score above 1", 200, verdictBody("BENIGN", 1.5, "det-1"), false, true},
		{"score below 0", 200, verdictBody("BENIGN", -0.1, "det-1"), false, true},
		{"missing score", 200, `{"schema_version":1,"verdict":{"label":"BENIGN","reason_codes":[],"detector_version":"d"}}`, false, true},
		{"null score", 200, `{"schema_version":1,"verdict":{"label":"BENIGN","score":null,"reason_codes":[],"detector_version":"d"}}`, false, true},
		{"missing reason_codes", 200, `{"schema_version":1,"verdict":{"label":"BENIGN","score":0.1,"detector_version":"d"}}`, false, true},
		{"empty reason code", 200, `{"schema_version":1,"verdict":{"label":"BENIGN","score":0.1,"reason_codes":[""],"detector_version":"d"}}`, false, true},
		{"null reason code", 200, `{"schema_version":1,"verdict":{"label":"BENIGN","score":0.1,"reason_codes":[null],"detector_version":"d"}}`, false, true},
		{"missing detector_version", 200, `{"schema_version":1,"verdict":{"label":"BENIGN","score":0.1,"reason_codes":[]}}`, false, true},
		{"empty detector_version", 200, verdictBody("BENIGN", 0.1, ""), false, true},
		{"oversized body", 200, huge, false, true},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			f := newFake(t, reply(c.status, c.body))
			_, err := f.client(t).Classify(context.Background(), sampleTool)
			if err == nil {
				t.Fatal("want error")
			}
			if got := errors.Is(err, mediation.ErrDetectorUnavailable); got != c.unavailable {
				t.Errorf("Is(Unavailable) = %v, want %v (err: %v)", got, c.unavailable, err)
			}
			if got := errors.Is(err, mediation.ErrDetectorInvalidResponse); got != c.invalid {
				t.Errorf("Is(InvalidResponse) = %v, want %v (err: %v)", got, c.invalid, err)
			}
		})
	}
}

func TestClassify_TimeoutIsDeadlineExceeded(t *testing.T) {
	f := newFake(t, func(w http.ResponseWriter, r *http.Request) {
		// Il server si accorge della connessione chiusa solo dopo aver letto il body.
		io.Copy(io.Discard, r.Body)
		select {
		case <-time.After(2 * time.Second):
		case <-r.Context().Done():
		}
	})
	c := f.client(t)
	ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer cancel()
	_, err := c.Classify(ctx, sampleTool)
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Errorf("err = %v, want context.DeadlineExceeded in chain", err)
	}
}

func TestClassify_ServiceDownIsUnavailable(t *testing.T) {
	f := newFake(t, reply(200, ""))
	c := f.client(t)
	f.srv.Close()
	_, err := c.Classify(context.Background(), sampleTool)
	if !errors.Is(err, mediation.ErrDetectorUnavailable) {
		t.Errorf("err = %v, want ErrDetectorUnavailable", err)
	}
}

func TestClassify_VersionChangeUpdatesClient(t *testing.T) {
	f := newFake(t, reply(200, verdictBody("BENIGN", 0.1, "det-2")))
	c := f.client(t)
	if c.Version() != "det-1" {
		t.Fatalf("initial version = %q", c.Version())
	}
	v, err := c.Classify(context.Background(), sampleTool)
	if err != nil {
		t.Fatal(err)
	}
	if v.DetectorVersion != "det-2" || c.Version() != "det-2" {
		t.Errorf("verdict version %q, client version %q, want both det-2", v.DetectorVersion, c.Version())
	}
}

func TestRefresh_PicksUpNewVersion(t *testing.T) {
	f := newFake(t, reply(200, ""))
	c := f.client(t)
	f.version.Store("det-3")
	if err := c.Refresh(context.Background()); err != nil || c.Version() != "det-3" {
		t.Errorf("err=%v version=%q", err, c.Version())
	}
}

// Eseguito con -race: Version() e gli aggiornamenti arrivano da goroutine diverse.
func TestConcurrentClassifyAndVersion(t *testing.T) {
	var n atomic.Int32
	f := newFake(t, func(w http.ResponseWriter, _ *http.Request) {
		io.WriteString(w, verdictBody("BENIGN", 0.1, fmt.Sprintf("det-%d", n.Add(1)%3)))
	})
	c := f.client(t)
	var wg sync.WaitGroup
	for i := 0; i < 20; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for j := 0; j < 10; j++ {
				if _, err := c.Classify(context.Background(), sampleTool); err != nil {
					t.Error(err)
					return
				}
				_ = c.Version()
			}
		}()
	}
	wg.Wait()
}
