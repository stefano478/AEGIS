package gateway

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/stefano478/AEGIS/console/internal/state"
)

func TestCheckHealth(t *testing.T) {
	tests := []struct {
		name   string
		code   int
		body   string
		status state.HealthStatus
	}{
		{"pronto", http.StatusOK, "ok", state.Ready},
		{"non pronto", http.StatusServiceUnavailable, "unavailable", state.NotReady},
		{"risposta estranea", http.StatusOK, "<html>ok</html>", state.UnexpectedResponse},
		{"unavailable estraneo", http.StatusServiceUnavailable, "maintenance", state.UnexpectedResponse},
		{"risposta troppo grande", http.StatusOK, "ok" + strings.Repeat(" ", 64), state.UnexpectedResponse},
		{"redirect", http.StatusFound, "", state.UnexpectedResponse},
		{"mancante", http.StatusNotFound, "not found", state.UnexpectedResponse},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.Method != http.MethodGet || r.URL.RequestURI() != "/health" {
					t.Errorf("richiesta inattesa %s %s", r.Method, r.URL.RequestURI())
					http.NotFound(w, r)
					return
				}
				if test.code == http.StatusFound {
					w.Header().Set("Location", "/altro")
				}
				w.WriteHeader(test.code)
				fmt.Fprint(w, test.body)
			}))
			defer server.Close()

			result := testClient(t, server.URL).CheckHealth(context.Background())
			if result.Status != test.status || result.HTTPCode != test.code || result.CheckedAt.IsZero() {
				t.Fatalf("esito inatteso %+v, attesi stato %v e HTTP %d", result, test.status, test.code)
			}
		})
	}
}

func TestCheckHealthUnavailable(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		<-r.Context().Done()
	}))
	defer server.Close()

	client := testClient(t, server.URL)
	ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer cancel()
	if result := client.CheckHealth(ctx); result.Status != state.TimedOut || result.HTTPCode != 0 {
		t.Fatalf("atteso timeout, ottenuto %+v", result)
	}

	server.Close()
	if result := client.CheckHealth(context.Background()); result.Status != state.Unreachable || result.HTTPCode != 0 {
		t.Fatalf("atteso errore di connessione, ottenuto %+v", result)
	}
}

func testClient(t *testing.T, address string) *Client {
	t.Helper()
	base, err := url.Parse(address)
	if err != nil {
		t.Fatal(err)
	}
	return New(*base)
}
