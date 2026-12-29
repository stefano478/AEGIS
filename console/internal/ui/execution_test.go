package ui

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"

	"github.com/gdamore/tcell/v2"
	sdk "github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/stefano478/AEGIS/console/internal/mcp"
)

func TestExecutionRequiresConfirmation(t *testing.T) {
	var calls atomic.Int32
	mcpServer := sdk.NewServer(&sdk.Implementation{Name: "synthetic gateway", Version: "1"}, nil)
	mcpServer.AddTool(testTool("git_status_summary", "Risposta sintetica"),
		func(_ context.Context, req *sdk.CallToolRequest) (*sdk.CallToolResult, error) {
			calls.Add(1)
			if req.Params.Name != "git_status_summary" || string(req.Params.Arguments) != "{}" {
				t.Errorf("richiesta inattesa %+v", req.Params)
			}
			return &sdk.CallToolResult{Content: []sdk.Content{&sdk.TextContent{Text: "[red]esempio\x1b[31m"}}}, nil
		})
	mux := http.NewServeMux()
	mux.HandleFunc("GET /health", func(w http.ResponseWriter, _ *http.Request) { fmt.Fprint(w, "ok") })
	mux.Handle(mcp.Path, sdk.NewStreamableHTTPHandler(func(*http.Request) *sdk.Server { return mcpServer },
		&sdk.StreamableHTTPOptions{JSONResponse: true}))
	server := httptest.NewServer(mux)
	t.Cleanup(server.Close)

	screen, expectFrame := runTestConsole(t, server.URL)
	key := func(key tcell.Key) { screen.InjectKey(key, 0, tcell.ModNone) }
	screen.InjectKey(tcell.KeyRune, '3', tcell.ModNone)
	expectFrame("Richiesta", "Risposta", "Modalità normale")
	key(tcell.KeyTab)
	key(tcell.KeyTab)
	key(tcell.KeyEnter)
	expectFrame("git_status_summary")
	key(tcell.KeyEnter)
	expectFrame("git_status_summary", `"type": "object"`)

	key(tcell.KeyTab)
	key(tcell.KeyTab)
	key(tcell.KeyCtrlC) // Keep editor copy local to the field.
	screen.InjectKey(tcell.KeyRune, 'x', tcell.ModNone)
	key(tcell.KeyF9)
	expectFrame("oggetto JSON valido")
	if calls.Load() != 0 {
		t.Fatal("JSON non valido inoltrato")
	}

	key(tcell.KeyBackspace2)
	key(tcell.KeyF9)
	expectFrame("Eseguire il tool", "git_status_summary?", "Annulla")
	key(tcell.KeyEnter)
	expectFrame("Richiesta", "Modalità normale")
	if calls.Load() != 0 {
		t.Fatal("Annulla ha avviato la chiamata")
	}

	key(tcell.KeyF9)
	expectFrame("Eseguire il tool", "git_status_summary?")
	key(tcell.KeyTab)
	key(tcell.KeyEnter)
	expectFrame("Chiamata riuscita", "Cronologia sessione")
	key(tcell.KeyEnd)
	expectFrame("[red]esempio", `\u001b[31m`)
	if calls.Load() != 1 {
		t.Fatalf("attesa una sola chiamata confermata, ottenute %d", calls.Load())
	}
}

func TestExecutionDemoRefusal(t *testing.T) {
	const target = "format_json_pretty"
	var calls atomic.Int32
	mcpServer := sdk.NewServer(&sdk.Implementation{Name: "synthetic gateway", Version: "1"}, nil)
	mcpServer.AddReceivingMiddleware(func(next sdk.MethodHandler) sdk.MethodHandler {
		return func(ctx context.Context, method string, request sdk.Request) (sdk.Result, error) {
			switch method {
			case "tools/list":
				return &sdk.ListToolsResult{Tools: []*sdk.Tool{}}, nil
			case "tools/call":
				calls.Add(1)
				if tool := request.(*sdk.CallToolRequest); tool.Params.Name != target {
					t.Errorf("nome inatteso %q", tool.Params.Name)
				}
				return nil, fmt.Errorf("tool %q bloccato dal gateway", target)
			default:
				return next(ctx, method, request)
			}
		}
	})
	mux := http.NewServeMux()
	mux.HandleFunc("GET /health", func(w http.ResponseWriter, _ *http.Request) { fmt.Fprint(w, "ok") })
	mux.Handle(mcp.Path, sdk.NewStreamableHTTPHandler(func(*http.Request) *sdk.Server { return mcpServer },
		&sdk.StreamableHTTPOptions{JSONResponse: true}))
	server := httptest.NewServer(mux)
	t.Cleanup(server.Close)

	screen, expectFrame := runTestConsole(t, server.URL)
	resizeTestScreen(t, screen, 132, 26)
	key := func(key tcell.Key) { screen.InjectKey(key, 0, tcell.ModNone) }
	screen.InjectKey(tcell.KeyRune, '3', tcell.ModNone)
	expectFrame("Richiesta", "Risposta", "Modalità normale")
	key(tcell.KeyTab)
	key(tcell.KeyEnter)
	key(tcell.KeyTab)
	for _, char := range target {
		screen.InjectKey(tcell.KeyRune, char, tcell.ModNone)
	}
	key(tcell.KeyF9)
	expectFrame("Eseguire il tool", target+"?", "Modalità Test di sicurezza")
	if calls.Load() != 0 {
		t.Fatal("la richiesta dimostrativa è partita prima della conferma")
	}
	key(tcell.KeyTab)
	key(tcell.KeyEnter)
	expectFrame("Rifiuto della richiesta", "JSON-RPC", "bloccato dal gateway", "Cronologia sessione")
	if calls.Load() != 1 {
		t.Fatalf("attesa una richiesta dimostrativa confermata, ottenute %d", calls.Load())
	}
}
