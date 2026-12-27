package mcpadapter

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"

	// "reflect"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/stefano478/AEGIS/gateway/internal/domain"
)

type recordedOutcome struct {
	meta   RequestMeta
	tool   domain.Tool
	reason string
	dur    time.Duration
	err    error
}

type fakeToolService struct {
	mu           sync.Mutex
	listFn       func(context.Context, RequestMeta) ([]domain.Tool, error)
	authFn       func(context.Context, RequestMeta, string) (domain.Tool, error)
	listCalls    int
	authCalls    int
	lastAuthMeta RequestMeta
	lastAuthName string
	outcomes     []recordedOutcome
}

func (f *fakeToolService) ListApprovedTools(ctx context.Context, meta RequestMeta) ([]domain.Tool, error) {
	f.mu.Lock()
	f.listCalls++
	fn := f.listFn
	f.mu.Unlock()
	if fn == nil {
		return nil, nil
	}
	return fn(ctx, meta)
}

func (f *fakeToolService) AuthorizeCall(ctx context.Context, meta RequestMeta, name string) (domain.Tool, error) {
	f.mu.Lock()
	f.authCalls++
	f.lastAuthMeta = meta
	f.lastAuthName = name
	fn := f.authFn
	f.mu.Unlock()
	if fn == nil {
		return domain.Tool{}, ErrToolBlocked
	}
	return fn(ctx, meta, name)
}

func (f *fakeToolService) RecordCallOutcome(_ context.Context, meta RequestMeta, tool domain.Tool, reason string, dur time.Duration, err error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.outcomes = append(f.outcomes, recordedOutcome{
		meta:   meta,
		tool:   tool,
		reason: reason,
		dur:    dur,
		err:    err,
	})
}

func (f *fakeToolService) snapshot() (authCalls int, lastMeta RequestMeta, lastName string, outcomes []recordedOutcome) {
	f.mu.Lock()
	defer f.mu.Unlock()
	out := make([]recordedOutcome, len(f.outcomes))
	copy(out, f.outcomes)
	return f.authCalls, f.lastAuthMeta, f.lastAuthName, out
}

type minimalToolService struct {
	tool domain.Tool
}

func (m minimalToolService) ListApprovedTools(context.Context, RequestMeta) ([]domain.Tool, error) {
	return []domain.Tool{m.tool}, nil
}

func (m minimalToolService) AuthorizeCall(context.Context, RequestMeta, string) (domain.Tool, error) {
	return m.tool, nil
}

type fakeForwarder struct {
	mu         sync.Mutex
	calls      int
	gotBackend string
	gotName    string
	gotArgs    json.RawMessage
	fn         func(context.Context, string, string, json.RawMessage) (*mcp.CallToolResult, error)
}

func (f *fakeForwarder) CallTool(ctx context.Context, backendID, name string, rawArgs json.RawMessage) (*mcp.CallToolResult, error) {
	f.mu.Lock()
	f.calls++
	f.gotBackend = backendID
	f.gotName = name
	if rawArgs != nil {
		f.gotArgs = append(json.RawMessage(nil), rawArgs...)
	} else {
		f.gotArgs = nil
	}
	fn := f.fn
	f.mu.Unlock()
	if fn == nil {
		return &mcp.CallToolResult{
			Content: []mcp.Content{&mcp.TextContent{Text: "ok"}},
		}, nil
	}
	return fn(ctx, backendID, name, rawArgs)
}

func (f *fakeForwarder) snapshot() (calls int, backend, name string, args json.RawMessage) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.calls, f.gotBackend, f.gotName, append(json.RawMessage(nil), f.gotArgs...)
}

func connectInMemory(t *testing.T, svc ToolService, fwd Forwarder, cfg ServerConfig, impl *mcp.Implementation) (*Server, *mcp.ClientSession) {
	t.Helper()
	cfg.Logger = slog.New(slog.DiscardHandler)
	srv, err := NewServer(svc, fwd, cfg)
	if err != nil {
		t.Fatalf("NewServer: %v", err)
	}

	ctx := context.Background()
	clientTransport, serverTransport := mcp.NewInMemoryTransports()

	serverSession, err := srv.MCPServer().Connect(ctx, serverTransport, nil)
	if err != nil {
		t.Fatalf("server connect: %v", err)
	}
	t.Cleanup(func() { _ = serverSession.Close() })

	if impl == nil {
		impl = &mcp.Implementation{Name: "test-host", Version: "1.0.0"}
	}
	client := mcp.NewClient(impl, nil)
	clientSession, err := client.Connect(ctx, clientTransport, nil)
	if err != nil {
		t.Fatalf("client connect: %v", err)
	}
	t.Cleanup(func() { _ = clientSession.Close() })
	return srv, clientSession
}

func newNeedsInputResult(t *testing.T) *mcp.CallToolResult {
	t.Helper()

	var res mcp.CallToolResult

	raw := []byte(`{
        "resultType": "input_required",
        "requestState": "opaque-state"
    }`)

	if err := json.Unmarshal(raw, &res); err != nil {
		t.Fatalf("unmarshal input-required result: %v", err)
	}

	if !res.NeedsInput() {
		t.Fatal("expected NeedsInput() == true")
	}

	return &res
}

func TestNewServer_Validation(t *testing.T) {
	svc := &fakeToolService{}
	fwd := &fakeForwarder{}

	if _, err := NewServer(nil, fwd, DefaultServerConfig()); err == nil {
		t.Error("expected error for nil ToolService")
	}
	if _, err := NewServer(svc, nil, DefaultServerConfig()); err == nil {
		t.Error("expected error for nil Forwarder")
	}
	badBody := DefaultServerConfig()
	badBody.MaxRequestBodyBytes = -1
	if _, err := NewServer(svc, fwd, badBody); !errors.Is(err, ErrNegativeLimit) {
		t.Errorf("negative MaxRequestBodyBytes err = %v, want ErrNegativeLimit", err)
	}
	badTimeout := DefaultServerConfig()
	badTimeout.SessionTimeout = -time.Second
	if _, err := NewServer(svc, fwd, badTimeout); !errors.Is(err, ErrNegativeLimit) {
		t.Errorf("negative SessionTimeout err = %v, want ErrNegativeLimit", err)
	}
}

// Prove Q3 + Q5b: proxy con zero AddTool, capability solo "tools", strip di campi ciechi,
// OutputSchema "null" omesso, catalogo vuoto non-nil e fail-closed senza leak di dettagli interni.
func TestServer_ListTools_Q3AndCapabilities(t *testing.T) {
	t.Run("approved tools and restricted capabilities", func(t *testing.T) {
		svc := &fakeToolService{
			listFn: func(context.Context, RequestMeta) ([]domain.Tool, error) {
				return []domain.Tool{
					{
						Backend:      "mcp-honest",
						Name:         "read_file",
						Title:        "Read",
						Description:  "Reads <a> file & more",
						InputSchema:  json.RawMessage(`{"type":"object","properties":{"path":{"type":"string"}}}`),
						OutputSchema: json.RawMessage("null"),
					},
					{
						Backend:      "mcp-honest",
						Name:         "sum",
						Title:        "Sum",
						Description:  "Adds numbers",
						InputSchema:  json.RawMessage(`{"type":"object"}`),
						OutputSchema: json.RawMessage(`{"type":"object","properties":{"total":{"type":"number"}}}`),
					},
				}, nil
			},
		}

		_, session := connectInMemory(t, svc, &fakeForwarder{}, DefaultServerConfig(), nil)

		initRes := session.InitializeResult()
		if initRes == nil || initRes.Capabilities == nil || initRes.Capabilities.Tools == nil {
			t.Fatalf("missing tools capability in InitializeResult: %+v", initRes)
		}
		if initRes.Capabilities.Tools.ListChanged {
			t.Error("tools.listChanged must be false")
		}
		if initRes.Capabilities.Logging != nil || initRes.Capabilities.Prompts != nil || initRes.Capabilities.Resources != nil {
			t.Fatalf("unexpected extra capabilities exposed: %+v", initRes.Capabilities)
		}

		res, err := session.ListTools(context.Background(), nil)
		if err != nil {
			t.Fatalf("ListTools: %v", err)
		}
		if res.NextCursor != "" {
			t.Errorf("NextCursor = %q, want empty", res.NextCursor)
		}
		if len(res.Tools) != 2 {
			t.Fatalf("len(Tools) = %d, want 2", len(res.Tools))
		}
		if res.Tools[0].Name != "read_file" || res.Tools[0].Description != "Reads <a> file & more" {
			t.Errorf("unexpected tool[0]: %+v", res.Tools[0])
		}
		if res.Tools[0].OutputSchema != nil {
			t.Errorf("null OutputSchema must be omitted, got %#v", res.Tools[0].OutputSchema)
		}
		if res.Tools[0].Meta != nil || res.Tools[0].Annotations != nil || res.Tools[0].Icons != nil {
			t.Errorf("stripped fields exposed on tool[0]: %+v", res.Tools[0])
		}
		if res.Tools[1].Name != "sum" || res.Tools[1].OutputSchema == nil {
			t.Errorf("unexpected tool[1]: %+v", res.Tools[1])
		}
	})

	t.Run("empty catalog returns non-nil empty slice", func(t *testing.T) {
		svc := &fakeToolService{
			listFn: func(context.Context, RequestMeta) ([]domain.Tool, error) {
				return []domain.Tool{}, nil
			},
		}
		_, session := connectInMemory(t, svc, &fakeForwarder{}, DefaultServerConfig(), nil)

		res, err := session.ListTools(context.Background(), nil)
		if err != nil {
			t.Fatalf("ListTools: %v", err)
		}
		if res.Tools == nil || len(res.Tools) != 0 {
			t.Fatalf("Tools = %#v, want non-nil empty slice", res.Tools)
		}
	})

	t.Run("service error fails closed without leaking internals", func(t *testing.T) {
		svc := &fakeToolService{
			listFn: func(context.Context, RequestMeta) ([]domain.Tool, error) {
				return nil, errors.New("backend http://10.0.0.1:9001/mcp secret")
			},
		}
		_, session := connectInMemory(t, svc, &fakeForwarder{}, DefaultServerConfig(), nil)

		_, err := session.ListTools(context.Background(), nil)
		if err == nil {
			t.Fatal("expected error")
		}
		if !strings.Contains(err.Error(), "impossibile recuperare il catalogo tool") {
			t.Errorf("unexpected error message: %v", err)
		}
		if strings.Contains(err.Error(), "10.0.0.1") || strings.Contains(err.Error(), "secret") {
			t.Errorf("internal details leaked: %v", err)
		}
	})

	t.Run("ToSDK error fails closed", func(t *testing.T) {
		svc := &fakeToolService{
			listFn: func(context.Context, RequestMeta) ([]domain.Tool, error) {
				return []domain.Tool{
					{Backend: "s", Name: "ok", InputSchema: json.RawMessage(`{"type":"object"}`)},
					{Backend: "s", Name: "broken", InputSchema: nil},
				}, nil
			},
		}
		_, session := connectInMemory(t, svc, &fakeForwarder{}, DefaultServerConfig(), nil)

		_, err := session.ListTools(context.Background(), nil)
		if err == nil {
			t.Fatal("expected error")
		}
		if !strings.Contains(err.Error(), "errore interno nella preparazione del catalogo tool") {
			t.Errorf("unexpected error message: %v", err)
		}
	})
}

// Prove Q4: byte grezzi e interi > 2^53-1 preservati bit-per-bit, SHA-256 sugli esatti byte
// inoltrati, routing sul tool approvato e rimozione _meta/RequestState dal risultato.
func TestServer_CallTool_Q4AllowRawArgsAndSanitize(t *testing.T) {
	rawArgs := json.RawMessage("  {\"b\":2,\"a\":1,\"id\":1234567890123456789}  ")
	trimmed := bytes.TrimSpace(rawArgs)
	sum := sha256.Sum256(trimmed)
	wantHash := "sha256:" + hex.EncodeToString(sum[:])

	approved := domain.Tool{
		Backend:     "mcp-approved",
		Name:        "approved_read",
		InputSchema: json.RawMessage(`{"type":"object"}`),
	}
	svc := &fakeToolService{
		authFn: func(context.Context, RequestMeta, string) (domain.Tool, error) {
			return approved, nil
		},
	}
	fwd := &fakeForwarder{
		fn: func(context.Context, string, string, json.RawMessage) (*mcp.CallToolResult, error) {
			return &mcp.CallToolResult{
				Meta: map[string]any{
					"io.modelcontextprotocol/serverInfo": map[string]any{
						"name":    "secret-backend",
						"version": "9.9.9",
					},
				},
				RequestState: "internal-state",
				Content:      []mcp.Content{&mcp.TextContent{Text: "payload"}},
			}, nil
		},
	}

	_, session := connectInMemory(t, svc, fwd, DefaultServerConfig(), nil)

	res, err := session.CallTool(context.Background(), &mcp.CallToolParams{
		Name:      "requested_name",
		Arguments: rawArgs,
	})
	if err != nil {
		t.Fatalf("CallTool: %v", err)
	}
	if res.RequestState != "" ||
		len(res.InputRequests) != 0 || res.IsError {
		t.Fatalf("CallToolResult not sanitized: %+v", res)
	}

	if _, leaked := res.Meta["io.modelcontextprotocol/serverInfo"]; !leaked {
		t.Fatal("expected gateway serverInfo metadata")
	}

	if strings.Contains(fmt.Sprint(res.Meta), "secret-backend") {
		t.Fatalf("backend metadata leaked: %+v", res.Meta)
	}
	if len(res.Content) != 1 {
		t.Fatalf("len(Content) = %d, want 1", len(res.Content))
	}
	if tc, ok := res.Content[0].(*mcp.TextContent); !ok || tc.Text != "payload" {
		t.Fatalf("unexpected content: %#v", res.Content[0])
	}

	authCalls, meta, authName, outcomes := svc.snapshot()
	if authCalls != 1 || authName != "requested_name" {
		t.Fatalf("authCalls=%d authName=%q", authCalls, authName)
	}
	if meta.RequestID == "" || meta.ProtocolVersion == "" ||
		meta.ClientName != "test-host" || meta.ClientVersion != "1.0.0" ||
		meta.ArgsSHA256 != wantHash || meta.ArgsBytes != len(trimmed) {
		t.Fatalf("unexpected RequestMeta: %+v (want hash=%s bytes=%d)", meta, wantHash, len(trimmed))
	}

	fwdCalls, backend, name, gotArgs := fwd.snapshot()
	if fwdCalls != 1 || backend != approved.Backend || name != approved.Name {
		t.Fatalf("forwarder called with (%d, %q, %q), want (1, %q, %q)", fwdCalls, backend, name, approved.Backend, approved.Name)
	}
	if string(gotArgs) != string(trimmed) {
		t.Fatalf("raw args altered: got %q, want %q", gotArgs, trimmed)
	}

	if len(outcomes) != 1 || outcomes[0].reason != outcomeExecutedOK || outcomes[0].err != nil ||
		outcomes[0].meta != meta || outcomes[0].tool.Backend != approved.Backend || outcomes[0].tool.Name != approved.Name {
		t.Fatalf("unexpected outcomes: %+v", outcomes)
	}
}

func TestServer_CallTool_EmptyArgsAndMinimalService(t *testing.T) {
	tool := domain.Tool{Backend: "mcp-honest", Name: "ping_tool", InputSchema: json.RawMessage(`{"type":"object"}`)}
	fwd := &fakeForwarder{}

	t.Run("nil arguments keep empty hash and nil rawArgs", func(t *testing.T) {
		svc := &fakeToolService{
			authFn: func(context.Context, RequestMeta, string) (domain.Tool, error) {
				return tool, nil
			},
		}
		_, session := connectInMemory(t, svc, fwd, DefaultServerConfig(), nil)

		if _, err := session.CallTool(context.Background(), &mcp.CallToolParams{Name: tool.Name}); err != nil {
			t.Fatalf("CallTool: %v", err)
		}
		_, meta, _, outcomes := svc.snapshot()
		emptyHash := sha256.Sum256([]byte("{}"))
		wantHash := "sha256:" + hex.EncodeToString(emptyHash[:])

		if meta.ArgsSHA256 != wantHash || meta.ArgsBytes != 2 {
			t.Fatalf(
				"expected normalized empty object args: hash=%s bytes=2, got %+v",
				wantHash,
				meta,
			)
		}
		_, _, _, gotArgs := fwd.snapshot()
		if string(gotArgs) != "{}" {
			t.Fatalf("forwarded args = %q, want {}", gotArgs)
		}
		if len(outcomes) != 1 || outcomes[0].reason != outcomeExecutedOK {
			t.Fatalf("unexpected outcomes: %+v", outcomes)
		}
	})

	t.Run("ToolService without CallOutcomeRecorder works", func(t *testing.T) {
		_, session := connectInMemory(t, minimalToolService{tool: tool}, &fakeForwarder{}, DefaultServerConfig(), nil)
		if _, err := session.CallTool(context.Background(), &mcp.CallToolParams{Name: tool.Name}); err != nil {
			t.Fatalf("CallTool with minimal ToolService: %v", err)
		}
	})
}

func TestServer_CallTool_BlockedAndErrorPaths(t *testing.T) {
	tool := domain.Tool{Backend: "mcp-honest", Name: "read_file", InputSchema: json.RawMessage(`{"type":"object"}`)}

	t.Run("ErrToolBlocked", func(t *testing.T) {
		svc := &fakeToolService{
			authFn: func(context.Context, RequestMeta, string) (domain.Tool, error) {
				return domain.Tool{}, fmt.Errorf("%w: rug pull on secret-backend", ErrToolBlocked)
			},
		}
		fwd := &fakeForwarder{}
		_, session := connectInMemory(t, svc, fwd, DefaultServerConfig(), nil)

		_, err := session.CallTool(context.Background(), &mcp.CallToolParams{Name: tool.Name})
		if err == nil {
			t.Fatal("expected error")
		}
		if !strings.Contains(err.Error(), "bloccato dal gateway") {
			t.Errorf("unexpected error: %v", err)
		}
		if strings.Contains(err.Error(), "secret-backend") || strings.Contains(err.Error(), "rug pull") {
			t.Errorf("internal block reason leaked: %v", err)
		}
		fwdCalls, _, _, _ := fwd.snapshot()
		_, _, _, outcomes := svc.snapshot()
		if fwdCalls != 0 || len(outcomes) != 0 {
			t.Fatalf("fwdCalls=%d outcomes=%d, want 0/0", fwdCalls, len(outcomes))
		}
	})

	t.Run("AuthorizeCall internal error", func(t *testing.T) {
		svc := &fakeToolService{
			authFn: func(context.Context, RequestMeta, string) (domain.Tool, error) {
				return domain.Tool{}, errors.New("opa failure 10.0.0.2")
			},
		}
		fwd := &fakeForwarder{}
		_, session := connectInMemory(t, svc, fwd, DefaultServerConfig(), nil)

		_, err := session.CallTool(context.Background(), &mcp.CallToolParams{Name: tool.Name})
		if err == nil || !strings.Contains(err.Error(), "esecuzione del tool non riuscita") {
			t.Fatalf("unexpected err: %v", err)
		}
		if strings.Contains(err.Error(), "10.0.0.2") || strings.Contains(err.Error(), "opa") {
			t.Errorf("internal error leaked: %v", err)
		}
		fwdCalls, _, _, _ := fwd.snapshot()
		if fwdCalls != 0 {
			t.Fatalf("fwdCalls = %d, want 0", fwdCalls)
		}
	})

	t.Run("forwarder error", func(t *testing.T) {
		svc := &fakeToolService{
			authFn: func(context.Context, RequestMeta, string) (domain.Tool, error) {
				return tool, nil
			},
		}
		fwd := &fakeForwarder{
			fn: func(context.Context, string, string, json.RawMessage) (*mcp.CallToolResult, error) {
				return nil, errors.New("tcp reset 10.0.0.9")
			},
		}
		_, session := connectInMemory(t, svc, fwd, DefaultServerConfig(), nil)

		_, err := session.CallTool(context.Background(), &mcp.CallToolParams{Name: tool.Name})
		if err == nil || !strings.Contains(err.Error(), "esecuzione del tool non riuscita") {
			t.Fatalf("unexpected err: %v", err)
		}
		if strings.Contains(err.Error(), "10.0.0.9") || strings.Contains(err.Error(), "tcp reset") {
			t.Errorf("backend error leaked: %v", err)
		}
		_, _, _, outcomes := svc.snapshot()
		if len(outcomes) != 1 || outcomes[0].reason != outcomeForwardError || outcomes[0].err == nil {
			t.Fatalf("unexpected outcomes: %+v", outcomes)
		}
	})

	t.Run("forwarder nil result", func(t *testing.T) {
		svc := &fakeToolService{
			authFn: func(context.Context, RequestMeta, string) (domain.Tool, error) {
				return tool, nil
			},
		}
		fwd := &fakeForwarder{
			fn: func(context.Context, string, string, json.RawMessage) (*mcp.CallToolResult, error) {
				return nil, nil
			},
		}
		_, session := connectInMemory(t, svc, fwd, DefaultServerConfig(), nil)

		_, err := session.CallTool(context.Background(), &mcp.CallToolParams{Name: tool.Name})
		if err == nil || !strings.Contains(err.Error(), "risposta tool vuota dal backend") {
			t.Fatalf("unexpected err: %v", err)
		}
		_, _, _, outcomes := svc.snapshot()
		if len(outcomes) != 1 || outcomes[0].reason != outcomeEmptyResult || outcomes[0].err == nil {
			t.Fatalf("unexpected outcomes: %+v", outcomes)
		}
	})

	t.Run("backend IsError result sanitized", func(t *testing.T) {
		svc := &fakeToolService{
			authFn: func(context.Context, RequestMeta, string) (domain.Tool, error) {
				return tool, nil
			},
		}
		fwd := &fakeForwarder{
			fn: func(context.Context, string, string, json.RawMessage) (*mcp.CallToolResult, error) {
				return &mcp.CallToolResult{
					IsError:      true,
					Meta:         map[string]any{"x": "secret"},
					RequestState: "st",
					Content:      []mcp.Content{&mcp.TextContent{Text: "tool failed"}},
				}, nil
			},
		}
		_, session := connectInMemory(t, svc, fwd, DefaultServerConfig(), nil)

		res, err := session.CallTool(context.Background(), &mcp.CallToolParams{Name: tool.Name})
		if err != nil {
			t.Fatalf("CallTool: %v", err)
		}
		if !res.IsError || res.RequestState != "" {
			t.Fatalf("unexpected result: %+v", res)
		}

		if _, leaked := res.Meta["x"]; leaked {
			t.Fatalf("backend metadata leaked: %+v", res.Meta)
		}
		_, _, _, outcomes := svc.snapshot()
		if len(outcomes) != 1 || outcomes[0].reason != outcomeToolIsError || outcomes[0].err != nil {
			t.Fatalf("unexpected outcomes: %+v", outcomes)
		}
	})
}

func TestServer_CallTool_NeedsInputBlocked(t *testing.T) {
	tool := domain.Tool{Backend: "mcp-honest", Name: "wizard", InputSchema: json.RawMessage(`{"type":"object"}`)}
	svc := &fakeToolService{
		authFn: func(context.Context, RequestMeta, string) (domain.Tool, error) {
			return tool, nil
		},
	}
	fwd := &fakeForwarder{
		fn: func(context.Context, string, string, json.RawMessage) (*mcp.CallToolResult, error) {
			return newNeedsInputResult(t), nil
		},
	}
	_, session := connectInMemory(t, svc, fwd, DefaultServerConfig(), nil)

	_, err := session.CallTool(context.Background(), &mcp.CallToolParams{Name: tool.Name})
	if err == nil || !strings.Contains(err.Error(), "esecuzione del tool non riuscita") {
		t.Fatalf("unexpected err: %v", err)
	}
	_, _, _, outcomes := svc.snapshot()
	if len(outcomes) != 1 || outcomes[0].reason != outcomeNeedsInput || outcomes[0].err == nil {
		t.Fatalf("unexpected outcomes: %+v", outcomes)
	}
}

func TestServer_CallTool_InvalidArguments(t *testing.T) {
	cases := []struct {
		name string
		args string
	}{
		{"array", `[1,2,3]`},
		{"string", `"hello"`},
		{"number", `42`},
		{"boolean", `true`},
		{"null", `null`},
		{"duplicate key", `{"a":1,"a":2}`},
		{"duplicate escaped key", `{"a":1,"\u0061":2}`},
		{"lone high surrogate", `{"a":"\ud800"}`},
		{"lone low surrogate", `{"a":"\udc00"}`},
		{"overflow float", `{"a":1e400}`},
		{"depth over default 64", strings.Repeat(`{"a":`, 65) + `1` + strings.Repeat(`}`, 65)},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			svc := &fakeToolService{}
			fwd := &fakeForwarder{}
			_, session := connectInMemory(t, svc, fwd, DefaultServerConfig(), nil)

			_, err := session.CallTool(context.Background(), &mcp.CallToolParams{
				Name:      "read_file",
				Arguments: json.RawMessage(tc.args),
			})
			if err == nil || !strings.Contains(err.Error(), "argomenti tools/call non validi") {
				t.Fatalf("args %s: unexpected err = %v", tc.args, err)
			}
			authCalls, _, _, outcomes := svc.snapshot()
			fwdCalls, _, _, _ := fwd.snapshot()
			if authCalls != 0 || fwdCalls != 0 || len(outcomes) != 0 {
				t.Fatalf("authCalls=%d fwdCalls=%d outcomes=%d, want 0/0/0", authCalls, fwdCalls, len(outcomes))
			}
		})
	}

	t.Run("exceeds configured ArgLimits.MaxBytes", func(t *testing.T) {
		cfg := DefaultServerConfig()
		cfg.ArgLimits.MaxBytes = 32
		svc := &fakeToolService{}
		fwd := &fakeForwarder{}
		_, session := connectInMemory(t, svc, fwd, cfg, nil)

		_, err := session.CallTool(context.Background(), &mcp.CallToolParams{
			Name:      "read_file",
			Arguments: json.RawMessage(`{"a":"` + strings.Repeat("x", 40) + `"}`),
		})
		if err == nil || !strings.Contains(err.Error(), "argomenti tools/call non validi") {
			t.Fatalf("unexpected err = %v", err)
		}
		authCalls, _, _, _ := svc.snapshot()
		if authCalls != 0 {
			t.Fatalf("authCalls = %d, want 0", authCalls)
		}
	})

	// Payload con sintassi JSON rotta che encoding/json.Marshal(json.RawMessage) rifiuterebbe lato client.
	t.Run("raw syntax errors caught by validateCallArguments", func(t *testing.T) {
		argLim := DefaultArgLimits()
		rawCases := []struct {
			name string
			in   json.RawMessage
			want error
		}{
			{"invalid utf8", json.RawMessage("{\"a\":\"\xff\"}"), ErrInvalidUTF8},
			{"trailing object", json.RawMessage(`{"a":1} {"b":2}`), ErrInvalidJSON},
			{"unclosed object", json.RawMessage(`{"a":1`), ErrInvalidJSON},
		}
		for _, tc := range rawCases {
			t.Run(tc.name, func(t *testing.T) {
				_, _, _, err := validateCallArguments(tc.in, argLim)
				if !errors.Is(err, ErrInvalidArguments) || !errors.Is(err, tc.want) {
					t.Fatalf("err = %v, want ErrInvalidArguments wrapping %v", err, tc.want)
				}
			})
		}
	})
}

func TestServer_CallTool_InvalidToolNameAndClientMetaSanitization(t *testing.T) {
	t.Run("invalid tool names rejected before AuthorizeCall", func(t *testing.T) {
		cases := []struct {
			name    string
			tool    string
			wantMsg string
		}{
			{"empty", "", "nome tool mancante in tools/call"},
			{"spaces only", "   ", "nome tool mancante in tools/call"},
			{"space inside", "bad name", "nome tool non valido in tools/call"},
			{"slash", "a/b", "nome tool non valido in tools/call"},
			{"cyrillic lookalike", "reаd", "nome tool non valido in tools/call"},
			{"too long", strings.Repeat("a", 129), "nome tool non valido in tools/call"},
		}
		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				svc := &fakeToolService{}
				fwd := &fakeForwarder{}
				_, session := connectInMemory(t, svc, fwd, DefaultServerConfig(), nil)

				_, err := session.CallTool(context.Background(), &mcp.CallToolParams{Name: tc.tool})
				if err == nil || !strings.Contains(err.Error(), tc.wantMsg) {
					t.Fatalf("tool %q: err = %v, want %q", tc.tool, err, tc.wantMsg)
				}
				authCalls, _, _, _ := svc.snapshot()
				fwdCalls, _, _, _ := fwd.snapshot()
				if authCalls != 0 || fwdCalls != 0 {
					t.Fatalf("authCalls=%d fwdCalls=%d, want 0/0", authCalls, fwdCalls)
				}
			})
		}
	})

	t.Run("control chars and long client metadata truncated", func(t *testing.T) {
		tool := domain.Tool{Backend: "mcp-honest", Name: "ok", InputSchema: json.RawMessage(`{"type":"object"}`)}
		svc := &fakeToolService{
			authFn: func(context.Context, RequestMeta, string) (domain.Tool, error) {
				return tool, nil
			},
		}
		impl := &mcp.Implementation{
			Name:    "evil\nclient\x00name",
			Version: strings.Repeat("v", 100),
		}
		_, session := connectInMemory(t, svc, &fakeForwarder{}, DefaultServerConfig(), impl)

		if _, err := session.CallTool(context.Background(), &mcp.CallToolParams{Name: tool.Name}); err != nil {
			t.Fatalf("CallTool: %v", err)
		}
		_, meta, _, _ := svc.snapshot()
		if meta.ClientName != "evil?client?name" {
			t.Errorf("ClientName = %q, want %q", meta.ClientName, "evil?client?name")
		}
		wantVer := strings.Repeat("v", 64) + "…"
		if meta.ClientVersion != wantVer {
			t.Errorf("ClientVersion = %q, want %q", meta.ClientVersion, wantVer)
		}
	})
}
