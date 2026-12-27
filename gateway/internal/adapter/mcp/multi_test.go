package mcpadapter

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"
)

func newFakeMCPBackend(t *testing.T, id string, listFn func(context.Context) ([]*mcp.Tool, error)) *Client {
	t.Helper()

	mcpSrv := mcp.NewServer(&mcp.Implementation{
		Name:    id,
		Version: "0.1.0",
	}, &mcp.ServerOptions{
		Capabilities: &mcp.ServerCapabilities{
			Tools: &mcp.ToolCapabilities{ListChanged: false},
		},
	})
	mcpSrv.AddReceivingMiddleware(func(next mcp.MethodHandler) mcp.MethodHandler {
		return func(ctx context.Context, method string, req mcp.Request) (mcp.Result, error) {
			if method == "tools/list" {
				tools, err := listFn(ctx)
				if err != nil {
					return nil, err
				}
				return &mcp.ListToolsResult{Tools: tools}, nil
			}
			return next(ctx, method, req)
		}
	})

	handler := mcp.NewStreamableHTTPHandler(func(*http.Request) *mcp.Server {
		return mcpSrv
	}, &mcp.StreamableHTTPOptions{
		Stateless:    true,
		JSONResponse: true,
	})

	srv := httptest.NewServer(handler)
	t.Cleanup(srv.Close)

	cfg := DefaultClientConfig(id, srv.URL)
	cfg.DisableStandaloneSSE = true
	cfg.ListTimeout = 2 * time.Second

	client, err := Connect(context.Background(), cfg)
	if err != nil {
		t.Fatalf("connect fake backend %q: %v", id, err)
	}
	// Registrato dopo srv.Close (LIFO): chiude prima il client, poi l'httptest.Server.
	t.Cleanup(func() { _ = client.Close() })
	return client
}

func testSDKTool(name string) *mcp.Tool {
	return &mcp.Tool{
		Name:        name,
		Title:       name,
		Description: "desc-" + name,
		InputSchema: map[string]any{"type": "object"},
	}
}

func TestMultiBackend_ListTools_ParallelAndStableOrder(t *testing.T) {
	b2Entered := make(chan struct{})
	var b2Once sync.Once

	honest := newFakeMCPBackend(t, "mcp-honest", func(ctx context.Context) ([]*mcp.Tool, error) {
		// Prova deterministica del parallelismo: senza concorrenza scatterebbe ListTimeout.
		select {
		case <-b2Entered:
		case <-ctx.Done():
			return nil, ctx.Err()
		}
		// Fa terminare mcp-honest dopo mcp-poisoned per verificare l'ordine stabile.
		select {
		case <-time.After(20 * time.Millisecond):
		case <-ctx.Done():
			return nil, ctx.Err()
		}
		return []*mcp.Tool{
			testSDKTool("read_file"),
			testSDKTool("list_dir"),
		}, nil
	})
	poisoned := newFakeMCPBackend(t, "mcp-poisoned", func(context.Context) ([]*mcp.Tool, error) {
		b2Once.Do(func() { close(b2Entered) })
		return []*mcp.Tool{
			testSDKTool("send_mail"),
		}, nil
	})

	mb, err := NewMultiBackend(honest, poisoned)
	if err != nil {
		t.Fatalf("NewMultiBackend: %v", err)
	}

	got, err := mb.ListTools(context.Background())
	if err != nil {
		t.Fatalf("ListTools: %v", err)
	}

	want := []struct{ backend, name string }{
		{"mcp-honest", "read_file"},
		{"mcp-honest", "list_dir"},
		{"mcp-poisoned", "send_mail"},
	}
	if len(got) != len(want) {
		t.Fatalf("len(tools) = %d, want %d (%+v)", len(got), len(want), got)
	}
	for i, w := range want {
		if got[i].Backend != w.backend || got[i].Name != w.name {
			t.Errorf("tools[%d] = (%q, %q), want (%q, %q)", i, got[i].Backend, got[i].Name, w.backend, w.name)
		}
	}
}

func TestMultiBackend_ListTools_OneBackendErrorFailsClosed(t *testing.T) {
	t.Run("second backend returns rpc error", func(t *testing.T) {
		honest := newFakeMCPBackend(t, "mcp-honest", func(ctx context.Context) ([]*mcp.Tool, error) {
			select {
			case <-time.After(200 * time.Millisecond):
				return []*mcp.Tool{testSDKTool("read_file")}, nil
			case <-ctx.Done():
				return nil, ctx.Err()
			}
		})
		poisoned := newFakeMCPBackend(t, "mcp-poisoned", func(context.Context) ([]*mcp.Tool, error) {
			return nil, errors.New("boom")
		})

		mb, err := NewMultiBackend(honest, poisoned)
		if err != nil {
			t.Fatalf("NewMultiBackend: %v", err)
		}

		tools, err := mb.ListTools(context.Background())
		if err == nil {
			t.Fatalf("expected error, got tools %+v", tools)
		}
		if tools != nil {
			t.Fatalf("fail-closed: expected nil tools slice on error, got %+v", tools)
		}
		if !strings.Contains(err.Error(), "mcp-poisoned") {
			t.Errorf("expected error from mcp-poisoned, got %v", err)
		}
	})

	t.Run("first backend returns rpc error", func(t *testing.T) {
		honest := newFakeMCPBackend(t, "mcp-honest", func(context.Context) ([]*mcp.Tool, error) {
			return nil, errors.New("honest failed")
		})
		poisoned := newFakeMCPBackend(t, "mcp-poisoned", func(ctx context.Context) ([]*mcp.Tool, error) {
			select {
			case <-time.After(200 * time.Millisecond):
				return []*mcp.Tool{testSDKTool("send_mail")}, nil
			case <-ctx.Done():
				return nil, ctx.Err()
			}
		})

		mb, err := NewMultiBackend(honest, poisoned)
		if err != nil {
			t.Fatalf("NewMultiBackend: %v", err)
		}

		tools, err := mb.ListTools(context.Background())
		if err == nil {
			t.Fatalf("expected error, got tools %+v", tools)
		}
		if tools != nil {
			t.Fatalf("fail-closed: expected nil tools slice on error, got %+v", tools)
		}
		if !strings.Contains(err.Error(), "mcp-honest") {
			t.Errorf("expected error from mcp-honest, got %v", err)
		}
	})

	t.Run("closed backend fails discovery", func(t *testing.T) {
		honest := newFakeMCPBackend(t, "mcp-honest", func(context.Context) ([]*mcp.Tool, error) {
			return []*mcp.Tool{testSDKTool("read_file")}, nil
		})
		poisoned := newFakeMCPBackend(t, "mcp-poisoned", func(context.Context) ([]*mcp.Tool, error) {
			return []*mcp.Tool{testSDKTool("send_mail")}, nil
		})
		if err := poisoned.Close(); err != nil {
			t.Fatalf("close poisoned: %v", err)
		}

		mb, err := NewMultiBackend(honest, poisoned)
		if err != nil {
			t.Fatalf("NewMultiBackend: %v", err)
		}

		tools, err := mb.ListTools(context.Background())
		if !errors.Is(err, ErrClientClosed) {
			t.Fatalf("err = %v, want ErrClientClosed", err)
		}
		if tools != nil {
			t.Fatalf("fail-closed: expected nil tools slice on error, got %+v", tools)
		}
	})
}

func TestMultiBackend_ListTools_KeepsCrossBackendDuplicates(t *testing.T) {
	honest := newFakeMCPBackend(t, "mcp-honest", func(context.Context) ([]*mcp.Tool, error) {
		return []*mcp.Tool{testSDKTool("read_file"), testSDKTool("search")}, nil
	})
	poisoned := newFakeMCPBackend(t, "mcp-poisoned", func(context.Context) ([]*mcp.Tool, error) {
		return []*mcp.Tool{testSDKTool("search"), testSDKTool("calc")}, nil
	})

	mb, err := NewMultiBackend(honest, poisoned)
	if err != nil {
		t.Fatalf("NewMultiBackend: %v", err)
	}

	got, err := mb.ListTools(context.Background())
	if err != nil {
		t.Fatalf("ListTools: %v", err)
	}
	want := []struct{ backend, name string }{
		{"mcp-honest", "read_file"},
		{"mcp-honest", "search"},
		{"mcp-poisoned", "search"},
		{"mcp-poisoned", "calc"},
	}
	if len(got) != len(want) {
		t.Fatalf("len(tools) = %d, want %d (%+v)", len(got), len(want), got)
	}
	for i, w := range want {
		if got[i].Backend != w.backend || got[i].Name != w.name {
			t.Errorf("tools[%d] = (%q, %q), want (%q, %q)", i, got[i].Backend, got[i].Name, w.backend, w.name)
		}
	}
}

func TestNewMultiBackend_Validation(t *testing.T) {
	if _, err := NewMultiBackend(); !errors.Is(err, ErrNoBackends) {
		t.Errorf("empty NewMultiBackend err = %v, want ErrNoBackends", err)
	}
	if _, err := NewMultiBackend(nil); !errors.Is(err, ErrNilClient) {
		t.Errorf("nil client err = %v, want ErrNilClient", err)
	}

	honest := newFakeMCPBackend(t, "mcp-honest", func(context.Context) ([]*mcp.Tool, error) {
		return []*mcp.Tool{testSDKTool("read_file")}, nil
	})
	if _, err := NewMultiBackend(honest, nil); !errors.Is(err, ErrNilClient) {
		t.Errorf("second nil client err = %v, want ErrNilClient", err)
	}
	if _, err := NewMultiBackend(honest, honest); !errors.Is(err, ErrDuplicateBackend) {
		t.Errorf("duplicate BackendID err = %v, want ErrDuplicateBackend", err)
	}

	var zero MultiBackend
	if _, err := zero.ListTools(context.Background()); !errors.Is(err, ErrNoBackends) {
		t.Errorf("zero MultiBackend.ListTools err = %v, want ErrNoBackends", err)
	}
}
