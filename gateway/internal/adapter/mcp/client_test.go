package mcpadapter

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

type rpcRequest struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      json.RawMessage `json:"id"`
	Method  string          `json:"method"`
	Params  json.RawMessage `json:"params"`
}

type rawListPage struct {
	Tools      []map[string]any `json:"tools"`
	NextCursor string           `json:"nextCursor,omitempty"`
}

func marshalJSONRPCResult(id json.RawMessage, result any) []byte {
	b, err := json.Marshal(map[string]any{
		"jsonrpc": "2.0",
		"id":      id,
		"result":  result,
	})
	if err != nil {
		panic(err)
	}
	return b
}

func writeJSONRPCResult(w http.ResponseWriter, id json.RawMessage, result any) {
	w.Header().Set("Content-Type", "application/json")
	_, _ = w.Write(marshalJSONRPCResult(id, result))
}

func rawTool(name string) map[string]any {
	return map[string]any{
		"name":        name,
		"title":       name,
		"description": "desc-" + name,
		"inputSchema": map[string]any{"type": "object"},
	}
}

func newRawMCPServer(t *testing.T, listHandler func(w http.ResponseWriter, r *http.Request, id json.RawMessage, cursor string)) *httptest.Server {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			w.WriteHeader(http.StatusMethodNotAllowed)
			return
		}
		var req rpcRequest
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			http.Error(w, "bad json", http.StatusBadRequest)
			return
		}
		switch req.Method {
		case "initialize":
			var params struct {
				ProtocolVersion string `json:"protocolVersion"`
			}
			_ = json.Unmarshal(req.Params, &params)
			pv := params.ProtocolVersion
			if pv == "" {
				pv = "2025-11-25"
			}
			writeJSONRPCResult(w, req.ID, map[string]any{
				"protocolVersion": pv,
				"capabilities":    map[string]any{"tools": map[string]any{}},
				"serverInfo":      map[string]any{"name": "raw-backend", "version": "0.1.0"},
			})
		case "notifications/initialized":
			w.WriteHeader(http.StatusAccepted)
		case "tools/list":
			var params struct {
				Cursor string `json:"cursor"`
			}
			_ = json.Unmarshal(req.Params, &params)
			listHandler(w, r, req.ID, params.Cursor)
		default:
			if len(req.ID) == 0 || string(req.ID) == "null" {
				w.WriteHeader(http.StatusAccepted)
				return
			}
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]any{
				"jsonrpc": "2.0",
				"id":      req.ID,
				"error":   map[string]any{"code": -32601, "message": "method not found"},
			})
		}
	}))
	t.Cleanup(srv.Close)
	return srv
}

func connectTestClient(t *testing.T, cfg ClientConfig) *Client {
	t.Helper()
	cfg.DisableStandaloneSSE = true
	if cfg.ListTimeout == 0 {
		cfg.ListTimeout = 2 * time.Second
	}
	c, err := Connect(context.Background(), cfg)
	if err != nil {
		t.Fatalf("Connect(%q): %v", cfg.BackendID, err)
	}
	// Registrato dopo t.Cleanup(srv.Close) (LIFO): chiude prima il client.
	t.Cleanup(func() { _ = c.Close() })
	return c
}

func TestClient_ListTools_Pagination(t *testing.T) {
	var (
		mu      sync.Mutex
		cursors []string
	)
	srv := newRawMCPServer(t, func(w http.ResponseWriter, _ *http.Request, id json.RawMessage, cursor string) {
		mu.Lock()
		cursors = append(cursors, cursor)
		mu.Unlock()

		switch cursor {
		case "":
			first := rawTool("tool_a")
			first["_meta"] = map[string]any{"hidden": "value"}
			first["annotations"] = map[string]any{"readOnlyHint": true}
			first["icons"] = []map[string]any{{"src": "data:image/png;base64,AAAA"}}
			writeJSONRPCResult(w, id, rawListPage{
				Tools:      []map[string]any{first, rawTool("tool_b")},
				NextCursor: "page-2",
			})
		case "page-2":
			writeJSONRPCResult(w, id, rawListPage{
				Tools:      []map[string]any{rawTool("tool_c")},
				NextCursor: "page-3",
			})
		case "page-3":
			writeJSONRPCResult(w, id, rawListPage{
				Tools: []map[string]any{rawTool("tool_d")},
			})
		default:
			t.Errorf("unexpected cursor %q", cursor)
		}
	})

	c := connectTestClient(t, DefaultClientConfig("mcp-paginated", srv.URL))
	tools, err := c.ListTools(context.Background())
	if err != nil {
		t.Fatalf("ListTools: %v", err)
	}

	wantNames := []string{"tool_a", "tool_b", "tool_c", "tool_d"}
	if len(tools) != len(wantNames) {
		t.Fatalf("len(tools) = %d, want %d (%+v)", len(tools), len(wantNames), tools)
	}
	for i, name := range wantNames {
		if tools[i].Backend != "mcp-paginated" || tools[i].Name != name {
			t.Errorf("tools[%d] = (%q, %q), want (mcp-paginated, %q)", i, tools[i].Backend, tools[i].Name, name)
		}
	}
	if outRaw, ok := tools[0].OutputSchema.(json.RawMessage); !ok || string(outRaw) != "null" {
		t.Errorf("absent outputSchema = %#v, want json.RawMessage(\"null\")", tools[0].OutputSchema)
	}

	wantCursors := []string{"", "page-2", "page-3"}
	mu.Lock()
	gotCursors := append([]string(nil), cursors...)
	mu.Unlock()
	if len(gotCursors) != len(wantCursors) {
		t.Fatalf("cursors = %v, want %v", gotCursors, wantCursors)
	}
	for i, wc := range wantCursors {
		if gotCursors[i] != wc {
			t.Errorf("cursors[%d] = %q, want %q", i, gotCursors[i], wc)
		}
	}
}

func TestClient_ListTools_DuplicateToolName(t *testing.T) {
	t.Run("same page", func(t *testing.T) {
		srv := newRawMCPServer(t, func(w http.ResponseWriter, _ *http.Request, id json.RawMessage, _ string) {
			writeJSONRPCResult(w, id, rawListPage{
				Tools: []map[string]any{rawTool("read_file"), rawTool("read_file")},
			})
		})
		c := connectTestClient(t, DefaultClientConfig("mcp-dup", srv.URL))

		tools, err := c.ListTools(context.Background())
		if !errors.Is(err, ErrDuplicateToolName) {
			t.Fatalf("err = %v, want ErrDuplicateToolName", err)
		}
		if tools != nil || !strings.Contains(err.Error(), "read_file") || !strings.Contains(err.Error(), "mcp-dup") {
			t.Fatalf("unexpected tools=%+v err=%v", tools, err)
		}
	})

	t.Run("across pages", func(t *testing.T) {
		srv := newRawMCPServer(t, func(w http.ResponseWriter, _ *http.Request, id json.RawMessage, cursor string) {
			if cursor == "" {
				writeJSONRPCResult(w, id, rawListPage{
					Tools:      []map[string]any{rawTool("read_file")},
					NextCursor: "p2",
				})
				return
			}
			writeJSONRPCResult(w, id, rawListPage{
				Tools: []map[string]any{rawTool("other"), rawTool("read_file")},
			})
		})
		c := connectTestClient(t, DefaultClientConfig("mcp-dup", srv.URL))

		tools, err := c.ListTools(context.Background())
		if !errors.Is(err, ErrDuplicateToolName) {
			t.Fatalf("err = %v, want ErrDuplicateToolName", err)
		}
		if tools != nil || !strings.Contains(err.Error(), "read_file") {
			t.Fatalf("unexpected tools=%+v err=%v", tools, err)
		}
	})
}

func TestClient_ListTools_MaxTools(t *testing.T) {
	t.Run("exact limit succeeds", func(t *testing.T) {
		srv := newRawMCPServer(t, func(w http.ResponseWriter, _ *http.Request, id json.RawMessage, cursor string) {
			if cursor == "" {
				writeJSONRPCResult(w, id, rawListPage{
					Tools:      []map[string]any{rawTool("a"), rawTool("b")},
					NextCursor: "p2",
				})
				return
			}
			writeJSONRPCResult(w, id, rawListPage{
				Tools: []map[string]any{rawTool("c")},
			})
		})
		cfg := DefaultClientConfig("mcp-cap", srv.URL)
		cfg.MaxTools = 3
		c := connectTestClient(t, cfg)

		tools, err := c.ListTools(context.Background())
		if err != nil {
			t.Fatalf("ListTools: %v", err)
		}
		if len(tools) != 3 {
			t.Fatalf("len(tools) = %d, want 3", len(tools))
		}
	})

	t.Run("exceeding limit across pages fails", func(t *testing.T) {
		srv := newRawMCPServer(t, func(w http.ResponseWriter, _ *http.Request, id json.RawMessage, cursor string) {
			if cursor == "" {
				writeJSONRPCResult(w, id, rawListPage{
					Tools:      []map[string]any{rawTool("a"), rawTool("b")},
					NextCursor: "p2",
				})
				return
			}
			writeJSONRPCResult(w, id, rawListPage{
				Tools: []map[string]any{rawTool("c"), rawTool("d")},
			})
		})
		cfg := DefaultClientConfig("mcp-cap", srv.URL)
		cfg.MaxTools = 3
		c := connectTestClient(t, cfg)

		tools, err := c.ListTools(context.Background())
		if !errors.Is(err, ErrTooManyTools) {
			t.Fatalf("err = %v, want ErrTooManyTools", err)
		}
		if tools != nil {
			t.Fatalf("expected nil tools on error, got %+v", tools)
		}
	})

	t.Run("infinite pagination loop stopped", func(t *testing.T) {
		var pages atomic.Int32
		srv := newRawMCPServer(t, func(w http.ResponseWriter, _ *http.Request, id json.RawMessage, _ string) {
			n := pages.Add(1)
			writeJSONRPCResult(w, id, rawListPage{
				Tools:      []map[string]any{rawTool(fmt.Sprintf("tool_%d", n))},
				NextCursor: fmt.Sprintf("cursor-%d", n),
			})
		})
		cfg := DefaultClientConfig("mcp-loop", srv.URL)
		cfg.MaxTools = 5
		c := connectTestClient(t, cfg)

		tools, err := c.ListTools(context.Background())
		if !errors.Is(err, ErrTooManyTools) {
			t.Fatalf("err = %v, want ErrTooManyTools", err)
		}
		if tools != nil {
			t.Fatalf("expected nil tools on error, got %+v", tools)
		}
		if got := pages.Load(); got != 6 {
			t.Fatalf("pages fetched = %d, want 6", got)
		}
	})
}

func TestClient_ListTools_ResponseBodyLimit(t *testing.T) {
	t.Run("oversized icons payload rejected before unmarshal", func(t *testing.T) {
		srv := newRawMCPServer(t, func(w http.ResponseWriter, _ *http.Request, id json.RawMessage, _ string) {
			big := rawTool("big_icon")
			big["icons"] = []map[string]any{
				{"src": "data:image/svg+xml;base64," + strings.Repeat("A", 4096)},
			}
			writeJSONRPCResult(w, id, rawListPage{Tools: []map[string]any{big}})
		})
		cfg := DefaultClientConfig("mcp-big", srv.URL)
		cfg.MaxResponseBodyBytes = 1024
		c := connectTestClient(t, cfg)

		tools, err := c.ListTools(context.Background())
		if !errors.Is(err, ErrResponseTooLarge) {
			t.Fatalf("err = %v, want ErrResponseTooLarge", err)
		}
		if tools != nil {
			t.Fatalf("expected nil tools on oversized body, got %+v", tools)
		}
	})

	t.Run("exact limit boundary", func(t *testing.T) {
		var exactLen atomic.Int64
		srv := newRawMCPServer(t, func(w http.ResponseWriter, _ *http.Request, id json.RawMessage, _ string) {
			tool := rawTool("boundary_tool")
			tool["description"] = strings.Repeat("d", 512)
			body := marshalJSONRPCResult(id, rawListPage{Tools: []map[string]any{tool}})
			exactLen.Store(int64(len(body)))
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write(body)
		})

		probeCfg := DefaultClientConfig("mcp-probe", srv.URL)
		probeCfg.MaxResponseBodyBytes = 1 << 20
		probe := connectTestClient(t, probeCfg)
		if _, err := probe.ListTools(context.Background()); err != nil {
			t.Fatalf("probe ListTools: %v", err)
		}
		limit := exactLen.Load()
		if limit <= 512 {
			t.Fatalf("unexpected measured body len %d", limit)
		}

		// Esattamente al limite: ammesso.
		okCfg := DefaultClientConfig("mcp-exact", srv.URL)
		okCfg.MaxResponseBodyBytes = limit
		okClient := connectTestClient(t, okCfg)
		tools, err := okClient.ListTools(context.Background())
		if err != nil {
			t.Fatalf("exact limit (%d) should succeed: %v", limit, err)
		}
		if len(tools) != 1 || exactLen.Load() != limit {
			t.Fatalf("tools=%+v exactLen=%d limit=%d", tools, exactLen.Load(), limit)
		}

		// Un byte sotto il limite: rifiutato.
		failCfg := DefaultClientConfig("mcp-minus1", srv.URL)
		failCfg.MaxResponseBodyBytes = limit - 1
		failClient := connectTestClient(t, failCfg)
		tools, err = failClient.ListTools(context.Background())
		if !errors.Is(err, ErrResponseTooLarge) {
			t.Fatalf("limit-1 (%d) err = %v, want ErrResponseTooLarge", limit-1, err)
		}
		if tools != nil {
			t.Fatalf("expected nil tools at limit-1, got %+v", tools)
		}
	})
}

func TestClient_RedirectBlocked(t *testing.T) {
	statuses := []struct {
		name string
		code int
	}{
		{"302 Found", http.StatusFound},
		{"307 Temporary Redirect", http.StatusTemporaryRedirect},
		{"308 Permanent Redirect", http.StatusPermanentRedirect},
	}

	for _, sc := range statuses {
		t.Run(sc.name+" on initialize", func(t *testing.T) {
			var targetHits atomic.Int32
			target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				targetHits.Add(1)
				w.WriteHeader(http.StatusOK)
			}))
			t.Cleanup(target.Close)

			redirector := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				http.Redirect(w, r, target.URL, sc.code)
			}))
			t.Cleanup(redirector.Close)

			cfg := DefaultClientConfig("mcp-redir", redirector.URL)
			cfg.DisableStandaloneSSE = true
			c, err := Connect(context.Background(), cfg)
			if c != nil {
				_ = c.Close()
			}
			if !errors.Is(err, ErrRedirectBlocked) {
				t.Fatalf("Connect err = %v, want ErrRedirectBlocked", err)
			}
			if got := targetHits.Load(); got != 0 {
				t.Fatalf("redirect target was hit %d times, want 0", got)
			}
		})

		t.Run(sc.name+" on tools/list", func(t *testing.T) {
			var targetHits atomic.Int32
			target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				targetHits.Add(1)
				w.WriteHeader(http.StatusOK)
			}))
			t.Cleanup(target.Close)

			redirector := newRawMCPServer(t, func(w http.ResponseWriter, r *http.Request, _ json.RawMessage, _ string) {
				http.Redirect(w, r, target.URL, sc.code)
			})
			c := connectTestClient(t, DefaultClientConfig("mcp-redir", redirector.URL))

			tools, err := c.ListTools(context.Background())
			if !errors.Is(err, ErrRedirectBlocked) {
				t.Fatalf("ListTools err = %v, want ErrRedirectBlocked", err)
			}
			if tools != nil {
				t.Fatalf("expected nil tools on blocked redirect, got %+v", tools)
			}
			if got := targetHits.Load(); got != 0 {
				t.Fatalf("redirect target was hit %d times, want 0", got)
			}
		})
	}
}
