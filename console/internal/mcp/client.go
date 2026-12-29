package mcp

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"time"

	sdk "github.com/modelcontextprotocol/go-sdk/mcp"
)

const (
	discoveryTimeout = 30 * time.Second
	maxResponseBytes = 8 << 20
	// The Gateway supports stateful Streamable HTTP using initialize.
	requestedProtocol = "2025-11-25"
)

type Client struct {
	endpoint    string
	http        *http.Client
	timeout     time.Duration
	callTimeout time.Duration
}

type Catalog struct {
	Tools    []Tool
	Protocol string
	Duration time.Duration
}

func New(base url.URL) *Client {
	base.Path = Path
	transport := http.DefaultTransport.(*http.Transport).Clone()
	transport.Proxy = nil
	return &Client{
		endpoint:    base.String(),
		timeout:     discoveryTimeout,
		callTimeout: invocationTimeout,
		http: &http.Client{
			Transport: responseLimit{transport},
			CheckRedirect: func(*http.Request, []*http.Request) error {
				return http.ErrUseLastResponse
			},
		},
	}
}

// Discover uses one MCP session to read all pages of a fresh catalog.
func (c *Client) Discover(ctx context.Context) (Catalog, error) {
	started := time.Now()
	ctx, cancel := context.WithTimeout(ctx, c.timeout)
	defer cancel()

	session, err := c.connect(ctx, c.http, clientVersion)
	if err != nil {
		return Catalog{}, explainError(ctx, "Inizializzazione MCP", err)
	}
	defer session.Close()

	var tools []Tool
	var cursor string
	seenCursors := make(map[string]struct{})
	for {
		page, err := session.ListTools(ctx, &sdk.ListToolsParams{Cursor: cursor})
		if err != nil {
			return Catalog{}, explainError(ctx, "tools/list", err)
		}
		for _, raw := range page.Tools {
			if err := ctx.Err(); err != nil {
				return Catalog{}, explainError(ctx, "tools/list", err)
			}
			tool, err := describe(raw)
			if err != nil {
				return Catalog{}, fmt.Errorf("tools/list: %w", err)
			}
			tools = append(tools, tool)
		}
		cursor = page.NextCursor
		if cursor == "" {
			break
		}
		if _, repeated := seenCursors[cursor]; repeated {
			return Catalog{}, errors.New("tools/list: il Gateway ha ripetuto un cursore")
		}
		seenCursors[cursor] = struct{}{}
	}
	if err := ctx.Err(); err != nil {
		return Catalog{}, explainError(ctx, "tools/list", err)
	}

	return Catalog{
		Tools: tools, Protocol: session.InitializeResult().ProtocolVersion, Duration: time.Since(started),
	}, nil
}

const clientVersion = "0.3.0"

func (c *Client) connect(ctx context.Context, httpClient *http.Client, version string) (*sdk.ClientSession, error) {
	client := sdk.NewClient(&sdk.Implementation{
		Name: "aegis-security-console", Version: version,
	}, &sdk.ClientOptions{
		Capabilities:   &sdk.ClientCapabilities{},
		MultiRoundTrip: &sdk.MultiRoundTripOptions{Disabled: true},
	})
	transport := &sdk.StreamableClientTransport{
		Endpoint:             c.endpoint,
		HTTPClient:           httpClient,
		DisableStandaloneSSE: true,
		MaxRetries:           -1,
		MaxEventSize:         maxResponseBytes,
	}
	return client.Connect(ctx, transport, &sdk.ClientSessionOptions{ProtocolVersion: requestedProtocol})
}

type discoveryError struct {
	message string
	cause   error
}

func (e discoveryError) Error() string { return e.message }
func (e discoveryError) Unwrap() error { return e.cause }

func explainError(ctx context.Context, phase string, err error) error {
	var networkError net.Error
	message := "richiesta rifiutata o risposta non valida"
	switch {
	case errors.Is(ctx.Err(), context.DeadlineExceeded), errors.Is(err, context.DeadlineExceeded):
		message = "tempo di risposta scaduto"
		err = errors.Join(context.DeadlineExceeded, err)
	case errors.Is(ctx.Err(), context.Canceled):
		message = "richiesta annullata"
	case errors.Is(err, sdk.ErrSessionMissing):
		message = "sessione scaduta o disconnessa"
	case errors.Is(err, sdk.ErrConnectionClosed), errors.Is(err, io.EOF), errors.As(err, &networkError):
		message = "connessione al Gateway interrotta o indisponibile"
	}
	return discoveryError{message: phase + ": " + message, cause: err}
}

type responseLimit struct{ *http.Transport }

func (t responseLimit) RoundTrip(req *http.Request) (*http.Response, error) {
	res, err := t.Transport.RoundTrip(req)
	if err == nil {
		res.Body = http.MaxBytesReader(nil, res.Body, maxResponseBytes)
	}
	return res, err
}
