package ui

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/gdamore/tcell/v2"
	sdk "github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/stefano478/AEGIS/console/internal/gateway"
	"github.com/stefano478/AEGIS/console/internal/mcp"
)

func TestNavigateDuringProbe(t *testing.T) {
	respond := make(chan struct{})
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/health" {
			http.NotFound(w, r)
			return
		}
		select {
		case <-respond:
			fmt.Fprint(w, "ok")
		case <-r.Context().Done():
		}
	}))
	t.Cleanup(server.Close)

	screen, expectFrame := runTestConsole(t, server.URL)
	expectFrame(title, "Stato del Gateway", "Verifica in corso")
	screen.InjectKey(tcell.KeyRune, '7', tcell.ModNone)
	expectFrame("Topologia definita da Docker Compose", "Verifica in corso")

	screen.InjectMouse(5, 5, tcell.Button1, tcell.ModNone)
	screen.InjectMouse(5, 5, tcell.ButtonNone, tcell.ModNone)
	expectFrame("Discovery", "Cerca", "NOME DEL TOOL")

	resizeTestScreen(t, screen, 48, 14)
	expectFrame("Gateway · Verifica in corso", "/ Cerca · Tab Focus")

	close(respond)
	screen.InjectKey(tcell.KeyRune, '1', tcell.ModNone)
	expectFrame("Gateway · Pronto", "Stato del Gateway", "Raggiungibile e operativo", "HTTP 200")
}

func TestDiscoverySearchAndRefresh(t *testing.T) {
	respond := make(chan struct{})
	var lists atomic.Int32
	mcpServer := sdk.NewServer(&sdk.Implementation{Name: "test gateway", Version: "1"}, nil)
	mcpServer.AddReceivingMiddleware(func(next sdk.MethodHandler) sdk.MethodHandler {
		return func(ctx context.Context, method string, req sdk.Request) (sdk.Result, error) {
			if method == "tools/list" {
				switch lists.Add(1) {
				case 1:
					select {
					case <-respond:
					case <-ctx.Done():
						return nil, ctx.Err()
					}
				default:
					return &sdk.ListToolsResult{Tools: []*sdk.Tool{testTool("query_refreshed", "Aggiornato")}}, nil
				}
			}
			return next(ctx, method, req)
		}
	})

	handler := func(context.Context, *sdk.CallToolRequest) (*sdk.CallToolResult, error) {
		t.Error("Discovery ha invocato un tool")
		return nil, fmt.Errorf("invocazione inattesa")
	}
	mcpServer.AddTool(testTool("query_status", `[red]["id"]testo letterale`), handler)
	mcpServer.AddTool(testTool("read_summary", "Sommario"), handler)
	mux := http.NewServeMux()
	mux.HandleFunc("GET /health", func(w http.ResponseWriter, _ *http.Request) { fmt.Fprint(w, "ok") })
	mux.Handle(mcp.Path, sdk.NewStreamableHTTPHandler(func(*http.Request) *sdk.Server { return mcpServer },
		&sdk.StreamableHTTPOptions{JSONResponse: true}))
	server := httptest.NewServer(mux)
	t.Cleanup(server.Close)

	screen, expectFrame := runTestConsole(t, server.URL)
	screen.InjectKey(tcell.KeyRune, '2', tcell.ModNone)
	expectFrame("tools/list in corso")
	screen.InjectKey(tcell.KeyRune, '1', tcell.ModNone)
	expectFrame("Stato del Gateway", "Gateway · Pronto")
	screen.InjectKey(tcell.KeyRune, '2', tcell.ModNone)
	close(respond)
	expectFrame("2 tool", "query_status", "read_summary", `[red]["id"]testo letterale`, "JSON Schema")

	screen.InjectKey(tcell.KeyRune, '/', tcell.ModNone)
	for _, key := range "query" {
		screen.InjectKey(tcell.KeyRune, key, tcell.ModNone)
	}
	expectFrame("1/2 tool", "query_status")
	screen.InjectKey(tcell.KeyEnter, 0, tcell.ModNone)
	screen.InjectKey(tcell.KeyF5, 0, tcell.ModNone)
	expectFrame("query_refreshed", "Aggiornato")

	resizeTestScreen(t, screen, 48, 13)
	expectFrame("Gateway · Pronto", "query_refreshed")
	screen.InjectKey(tcell.KeyEnter, 0, tcell.ModNone)
	expectFrame("Aggiornato", "JSON Schema")
}

func testTool(name, description string) *sdk.Tool {
	return &sdk.Tool{Name: name, Description: description, InputSchema: map[string]any{"type": "object"}}
}

func runTestConsole(t *testing.T, address string, setup ...func(*Console)) (tcell.SimulationScreen, func(...string)) {
	t.Helper()
	base, err := url.Parse(address)
	if err != nil {
		t.Fatal(err)
	}
	console := New(gateway.New(*base), mcp.New(*base))
	for _, configure := range setup {
		configure(console)
	}
	screen := tcell.NewSimulationScreen("UTF-8")
	frames := make(chan string, 64)
	console.app.SetScreen(screen).SetAfterDrawFunc(func(screen tcell.Screen) {
		width, height := screen.Size()
		var frame strings.Builder
		for y := 0; y < height; y++ {
			for x := 0; x < width; x++ {
				char, _, _, _ := screen.GetContent(x, y)
				frame.WriteRune(char)
			}
			frame.WriteByte('\n')
		}
		select {
		case frames <- frame.String():
		default:
		}
	})
	screen.SetSize(100, 24)
	done := make(chan struct{})
	go func() {
		defer close(done)
		if err := console.Run(); err != nil {
			t.Error(err)
		}
	}()
	t.Cleanup(func() {
		screen.InjectKey(tcell.KeyEscape, 0, tcell.ModNone)
		screen.InjectKey(tcell.KeyEscape, 0, tcell.ModNone)
		screen.InjectKey(tcell.KeyCtrlC, 0, tcell.ModNone)
		select {
		case <-done:
		case <-time.After(2 * time.Second):
			t.Error("la console non si è chiusa")
		}
	})

	expectFrame := func(want ...string) {
		t.Helper()
		timer := time.NewTimer(2 * time.Second)
		defer timer.Stop()
		last := ""
		for {
			select {
			case frame := <-frames:
				last = frame
				matches := true
				for _, text := range want {
					matches = matches && strings.Contains(frame, text)
				}
				if matches {
					return
				}
			case <-timer.C:
				t.Fatalf("attesi %q, ultima schermata:\n%s", want, last)
			}
		}
	}
	return screen, expectFrame
}

func resizeTestScreen(t *testing.T, screen tcell.SimulationScreen, width, height int) {
	t.Helper()
	screen.SetSize(width, height)
	if err := screen.PostEvent(tcell.NewEventResize(width, height)); err != nil {
		t.Fatal(err)
	}
}
