package mcp

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"reflect"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	sdk "github.com/modelcontextprotocol/go-sdk/mcp"
)

const testProtocol = "2025-06-18"

type rpcRequest struct {
	ID     json.RawMessage
	Method string
	Params struct {
		Cursor          string
		Name            string
		Arguments       json.RawMessage
		ProtocolVersion string
	}
}

func TestDiscoverSessionAndPagination(t *testing.T) {
	var mu sync.Mutex
	var cursors []string
	client, sessions := wireGateway(t, func(w http.ResponseWriter, _ *http.Request, request rpcRequest) {
		mu.Lock()
		cursors = append(cursors, request.Params.Cursor)
		mu.Unlock()
		switch request.Params.Cursor {
		case "":
			reply(t, w, request.ID, map[string]any{
				"tools": []any{fixtureTool("first")}, "nextCursor": "empty-page",
			}, false)
		case "empty-page":
			reply(t, w, request.ID, map[string]any{"tools": []any{}, "nextCursor": "last"}, false)
		case "last":
			reply(t, w, request.ID, map[string]any{"tools": []any{fixtureTool("second")}}, true)
		default:
			t.Errorf("cursore inatteso %q", request.Params.Cursor)
			http.Error(w, "unexpected cursor", http.StatusBadRequest)
		}
	})

	catalog, err := client.Discover(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	if catalog.Protocol != testProtocol || catalog.Duration <= 0 ||
		len(catalog.Tools) != 2 || catalog.Tools[0].Name != "first" || catalog.Tools[1].Name != "second" {
		t.Fatalf("catalogo inatteso %+v", catalog)
	}
	mu.Lock()
	defer mu.Unlock()
	if want := []string{"", "empty-page", "last"}; !reflect.DeepEqual(cursors, want) {
		t.Fatalf("cursori %v, attesi %v", cursors, want)
	}
	if sessions.Load() != 1 {
		t.Fatalf("attesa la chiusura di una sessione, ricevute %d", sessions.Load())
	}
}

func TestDiscoverEmptyCatalog(t *testing.T) {
	client, _ := wireGateway(t, func(w http.ResponseWriter, _ *http.Request, request rpcRequest) {
		reply(t, w, request.ID, map[string]any{"tools": []any{}}, false)
	})
	catalog, err := client.Discover(t.Context())
	if err != nil || len(catalog.Tools) != 0 || catalog.Protocol != testProtocol {
		t.Fatalf("atteso catalogo vuoto disponibile, ottenuto %+v (%v)", catalog, err)
	}
}

func TestDiscoverRejectsPartialResults(t *testing.T) {
	for _, test := range []struct {
		name  string
		cause error
		label string
		fail  rpcHandler
	}{
		{
			name: "cursore ripetuto", label: "ha ripetuto un cursore",
			fail: func(w http.ResponseWriter, _ *http.Request, request rpcRequest) {
				reply(t, w, request.ID, map[string]any{"tools": []any{}, "nextCursor": "more"}, false)
			},
		},
		{
			name: "sessione disconnessa", label: "sessione scaduta o disconnessa", cause: sdk.ErrSessionMissing,
			fail: func(w http.ResponseWriter, r *http.Request, _ rpcRequest) { http.NotFound(w, r) },
		},
		{
			name: "errore JSON-RPC", label: "richiesta rifiutata",
			fail: func(w http.ResponseWriter, _ *http.Request, request rpcRequest) {
				w.Header().Set("Content-Type", "application/json")
				fmt.Fprintf(w, `{"jsonrpc":"2.0","id":%s,"error":{"code":-32603,"message":"untrusted sdk error"}}`, request.ID)
			},
		},
	} {
		t.Run(test.name, func(t *testing.T) {
			client, _ := wireGateway(t, func(w http.ResponseWriter, r *http.Request, request rpcRequest) {
				if request.Params.Cursor == "" {
					reply(t, w, request.ID, map[string]any{
						"tools": []any{fixtureTool("partial")}, "nextCursor": "more",
					}, false)
					return
				}
				test.fail(w, r, request)
			})
			catalog, err := client.Discover(t.Context())
			if len(catalog.Tools) > 0 || err == nil || !strings.Contains(err.Error(), test.label) {
				t.Fatalf("atteso errore %q senza risultati parziali, ottenuto %+v (%v)", test.label, catalog, err)
			}
			if test.cause != nil && !errors.Is(err, test.cause) {
				t.Fatalf("causa inattesa %v", err)
			}
		})
	}
}

func TestDiscoverTimesOut(t *testing.T) {
	client, _ := wireGateway(t, func(_ http.ResponseWriter, r *http.Request, _ rpcRequest) {
		<-r.Context().Done()
	})
	client.timeout = 200 * time.Millisecond
	catalog, err := client.Discover(t.Context())
	if len(catalog.Tools) != 0 || !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("atteso timeout, ottenuto %+v (%v)", catalog, err)
	}
}

func TestDiscoverBlocksRedirect(t *testing.T) {
	var forwarded atomic.Bool
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		forwarded.Store(true)
		http.NotFound(w, r)
	}))
	defer target.Close()
	source := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, target.URL+Path, http.StatusTemporaryRedirect)
	}))
	defer source.Close()

	if _, err := clientFor(t, source.URL).Discover(t.Context()); err == nil || forwarded.Load() {
		t.Fatalf("redirect non bloccato (%v)", err)
	}
}

type rpcHandler func(http.ResponseWriter, *http.Request, rpcRequest)

func wireGateway(t *testing.T, list rpcHandler) (*Client, *atomic.Int32) {
	t.Helper()
	return wireGatewayWithCall(t, list, nil)
}

func wireGatewayWithCall(t *testing.T, list, call rpcHandler) (*Client, *atomic.Int32) {
	t.Helper()
	var deleted atomic.Int32
	var initialized atomic.Bool
	const session = "test-session"
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.RequestURI() != Path {
			t.Errorf("percorso inatteso %s", r.URL.RequestURI())
			http.NotFound(w, r)
			return
		}
		var request rpcRequest
		switch r.Method {
		case http.MethodPost:
			if err := json.NewDecoder(r.Body).Decode(&request); err != nil {
				t.Errorf("decodifica richiesta: %v", err)
				w.WriteHeader(http.StatusBadRequest)
				return
			}
		case http.MethodDelete:
			deleted.Add(1)
		default:
			t.Errorf("metodo HTTP inatteso %s", r.Method)
			w.WriteHeader(http.StatusMethodNotAllowed)
			return
		}

		if request.Method == "initialize" {
			if request.Params.ProtocolVersion != requestedProtocol {
				t.Errorf("proposta di protocollo inattesa %q", request.Params.ProtocolVersion)
			}
			w.Header().Set("MCP-Session-Id", session)
			reply(t, w, request.ID, map[string]any{
				"protocolVersion": testProtocol,
				"serverInfo":      map[string]string{"name": "local fixture", "version": "1"},
				"capabilities":    map[string]any{"tools": map[string]any{}},
			}, false)
			return
		}
		if r.Header.Get("MCP-Session-Id") != session || r.Header.Get("MCP-Protocol-Version") != testProtocol {
			t.Error("sessione o versione negoziata assente nella richiesta")
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		switch request.Method {
		case "notifications/initialized":
			initialized.Store(true)
			w.WriteHeader(http.StatusAccepted)
		case "", "notifications/cancelled":
			w.WriteHeader(http.StatusAccepted)
		case "tools/list":
			if !initialized.Load() {
				t.Error("tools/list prima della notifica initialized")
			}
			list(w, r, request)
		case "tools/call":
			if !initialized.Load() || call == nil {
				t.Error("tools/call inatteso")
				w.WriteHeader(http.StatusBadRequest)
				return
			}
			call(w, r, request)
		default:
			t.Errorf("metodo MCP inatteso %s", request.Method)
			w.WriteHeader(http.StatusBadRequest)
		}
	}))
	t.Cleanup(server.Close)
	return clientFor(t, server.URL), &deleted
}

func clientFor(t *testing.T, address string) *Client {
	t.Helper()
	base, err := url.Parse(address)
	if err != nil {
		t.Fatal(err)
	}
	client := New(*base)
	t.Cleanup(client.http.CloseIdleConnections)
	return client
}

func fixtureTool(name string) map[string]any {
	return map[string]any{"name": name, "inputSchema": map[string]any{"type": "object"}}
}

func reply(t *testing.T, w http.ResponseWriter, id json.RawMessage, result any, sse bool) {
	t.Helper()
	message, err := json.Marshal(map[string]any{"jsonrpc": "2.0", "id": id, "result": result})
	if err != nil {
		t.Error(err)
		w.WriteHeader(http.StatusInternalServerError)
		return
	}
	if sse {
		w.Header().Set("Content-Type", "text/event-stream")
		fmt.Fprintf(w, "event: message\ndata: %s\n\n", message)
	} else {
		w.Header().Set("Content-Type", "application/json")
		w.Write(message)
	}
}
