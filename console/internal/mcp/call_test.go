package mcp

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"
	"unicode"

	"github.com/modelcontextprotocol/go-sdk/jsonrpc"
)

func TestCallReportsGatewayOutcome(t *testing.T) {
	const rpcMessage = "tool \"format_json_pretty\" bloccato dal gateway"
	const text = "[red][\"zone\"]\x1b]0;title\x07\u009b31m\u202e"
	for _, test := range []struct {
		name     string
		tool     string
		status   CallStatus
		httpCode int
		rpcCode  *int64
		withJSON bool
		handler  rpcHandler
	}{
		{
			name: "successo sintetico", tool: "git_status_summary", status: CallSucceeded,
			httpCode: http.StatusOK, withJSON: true,
			handler: func(w http.ResponseWriter, _ *http.Request, request rpcRequest) {
				reply(t, w, request.ID, map[string]any{
					"content": []any{map[string]string{"type": "text", "text": text}},
				}, true)
			},
		},
		{
			name: "rifiuto JSON-RPC", tool: "format_json_pretty", status: CallRefused,
			httpCode: http.StatusOK, rpcCode: newCode(jsonrpc.CodeInternalError),
			handler: func(w http.ResponseWriter, _ *http.Request, request rpcRequest) {
				w.Header().Set("Content-Type", "application/json")
				json.NewEncoder(w).Encode(map[string]any{
					"jsonrpc": "2.0", "id": request.ID,
					"error": map[string]any{"code": jsonrpc.CodeInternalError, "message": rpcMessage},
				})
			},
		},
		{
			name: "errore del tool", tool: "git_status_summary", status: CallToolError,
			httpCode: http.StatusOK, withJSON: true,
			handler: func(w http.ResponseWriter, _ *http.Request, request rpcRequest) {
				reply(t, w, request.ID, map[string]any{
					"isError": true, "content": []any{map[string]string{"type": "text", "text": text}},
				}, false)
			},
		},
		{
			name: "rifiuto HTTP", tool: "git_status_summary", status: CallRefused,
			httpCode: http.StatusForbidden,
			handler: func(w http.ResponseWriter, _ *http.Request, _ rpcRequest) {
				w.WriteHeader(http.StatusForbidden)
			},
		},
		{
			name: "servizio indisponibile", tool: "git_status_summary", status: CallCommunicationError,
			httpCode: http.StatusServiceUnavailable,
			handler: func(w http.ResponseWriter, _ *http.Request, _ rpcRequest) {
				w.WriteHeader(http.StatusServiceUnavailable)
			},
		},
	} {
		t.Run(test.name, func(t *testing.T) {
			var calls atomic.Int32
			client, _ := wireGatewayWithCall(t, nil, func(w http.ResponseWriter, r *http.Request, request rpcRequest) {
				calls.Add(1)
				if request.Params.Name != test.tool || string(request.Params.Arguments) != `{"demo":true}` {
					t.Errorf("richiesta inattesa %+v", request.Params)
				}
				test.handler(w, r, request)
			})
			result := client.Call(t.Context(), test.tool, json.RawMessage(`{"demo":true}`))
			if result.Status != test.status || result.HTTPCode != test.httpCode || result.Duration <= 0 ||
				calls.Load() != 1 || (result.JSON != "") != test.withJSON {
				t.Fatalf("esito inatteso %+v, richieste %d", result, calls.Load())
			}
			if test.rpcCode != nil && (result.RPCCode == nil ||
				*result.RPCCode != *test.rpcCode || result.Message != rpcMessage) {
				t.Fatalf("dettagli JSON-RPC inattesi %+v", result)
			}
			if test.withJSON {
				var decoded struct{ Content []struct{ Text string } }
				if err := json.Unmarshal([]byte(result.JSON), &decoded); err != nil ||
					len(decoded.Content) != 1 || decoded.Content[0].Text != text {
					t.Fatalf("risultato JSON alterato %s (%v)", result.JSON, err)
				}
				if strings.ContainsFunc(result.JSON, func(r rune) bool {
					return unicode.IsControl(r) && r != '\n' || unicode.Is(unicode.Cf, r)
				}) {
					t.Fatalf("risultato con controlli terminale %q", result.JSON)
				}
			}
		})
	}
}

func TestCallInvalidAndUnreachable(t *testing.T) {
	var requests atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests.Add(1)
		w.WriteHeader(http.StatusBadRequest)
	}))
	client := clientFor(t, server.URL)
	for _, args := range []string{"{", `{"ok":true}{}`, "[]", "null"} {
		if result := client.Call(t.Context(), "git_status_summary", json.RawMessage(args)); result.Status != CallInvalid {
			t.Fatalf("argomenti invalidi accettati %+v", result)
		}
	}
	if requests.Load() != 0 {
		t.Fatalf("JSON non valido inoltrato %d volte", requests.Load())
	}
	server.Close()
	if result := client.Call(t.Context(), "git_status_summary", json.RawMessage("{}")); result.Status != CallCommunicationError ||
		result.Phase != "Inizializzazione MCP" {
		t.Fatalf("atteso errore di comunicazione in inizializzazione, ottenuto %+v", result)
	}
}

func TestCallTimeoutAndCancellation(t *testing.T) {
	for _, test := range []struct {
		name   string
		status CallStatus
	}{
		{"timeout", CallTimeout},
		{"annullamento", CallCancelled},
	} {
		t.Run(test.name, func(t *testing.T) {
			started := make(chan struct{})
			var calls atomic.Int32
			client, _ := wireGatewayWithCall(t, nil, func(_ http.ResponseWriter, r *http.Request, _ rpcRequest) {
				if calls.Add(1) == 1 {
					close(started)
				}
				<-r.Context().Done()
			})
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			if test.status == CallTimeout {
				client.callTimeout = 400 * time.Millisecond
			} else {
				go func() {
					select {
					case <-started:
						cancel()
					case <-ctx.Done():
					}
				}()
			}
			result := client.Call(ctx, "git_status_summary", json.RawMessage("{}"))
			if result.Status != test.status || result.Phase != "tools/call" || calls.Load() != 1 {
				t.Fatalf("esito inatteso %+v, richieste %d", result, calls.Load())
			}
		})
	}
}

func TestSingleCallTransportPreventsSecondSend(t *testing.T) {
	var requests atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		requests.Add(1)
		w.WriteHeader(http.StatusServiceUnavailable)
	}))
	defer server.Close()
	client := clientFor(t, server.URL)
	client.http.Transport = &singleCallTransport{base: client.http.Transport}
	for i := 0; i < 2; i++ {
		req, err := http.NewRequestWithContext(t.Context(), http.MethodPost, server.URL+Path,
			strings.NewReader(`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"git_status_summary"}}`))
		if err != nil {
			t.Fatal(err)
		}
		if res, err := client.http.Do(req); err == nil {
			res.Body.Close()
			if i != 0 {
				t.Fatal("secondo POST accettato")
			}
		} else if i == 0 {
			t.Fatal(err)
		}
	}
	if requests.Load() != 1 {
		t.Fatalf("richieste ricevute %d", requests.Load())
	}
}

func newCode(code int64) *int64 { return &code }
