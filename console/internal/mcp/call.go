package mcp

import (
	"context"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"sync/atomic"
	"time"

	"github.com/modelcontextprotocol/go-sdk/jsonrpc"
	sdk "github.com/modelcontextprotocol/go-sdk/mcp"
)

const (
	invocationTimeout = 30 * time.Second
	// The pinned SDK synthesizes this code when transport rejects a write.
	sdkTransportRejectedCode = -32005
)

type CallStatus uint8

const (
	CallSucceeded CallStatus = iota
	CallRefused
	CallToolError
	CallCommunicationError
	CallTimeout
	CallCancelled
	CallInvalid
)

type CallResult struct {
	Status             CallStatus
	Phase              string
	AuditClientVersion string
	Duration           time.Duration
	HTTPCode           int
	RPCCode            *int64
	Message            string
	JSON               string
}

// Call sends one confirmed invocation through the same endpoint as Discover.
func (c *Client) Call(ctx context.Context, name string, args json.RawMessage) CallResult {
	if !ValidToolName(name) {
		return CallResult{Status: CallInvalid, Message: "Nome del tool non valido per il Gateway."}
	}
	arguments, err := ParseArguments(string(args), "")
	if err != nil {
		return CallResult{Status: CallInvalid, Message: err.Error()}
	}

	ctx, cancel := context.WithTimeout(ctx, c.callTimeout)
	defer cancel()

	httpClient := *c.http
	wire := &singleCallTransport{base: httpClient.Transport}
	httpClient.Transport = wire

	started := time.Now()
	version := clientVersion + "+" + rand.Text()
	session, err := c.connect(ctx, &httpClient, version)
	if err != nil {
		return failedCall(ctx, "Inizializzazione MCP", time.Since(started), int(wire.initStatus.Load()), err)
	}
	defer session.Close()

	started = time.Now()
	body, err := session.CallTool(ctx, &sdk.CallToolParams{Name: name, Arguments: arguments})
	elapsed := time.Since(started)
	code := int(wire.callStatus.Load())
	if err != nil {
		result := failedCall(ctx, "tools/call", elapsed, code, err)
		result.AuditClientVersion = version
		return result
	}

	result := CallResult{Status: CallSucceeded, Phase: "tools/call", Duration: elapsed, HTTPCode: code, AuditClientVersion: version}
	switch {
	case body == nil:
		result.Status = CallCommunicationError
		result.Message = "Il Gateway ha restituito una risposta MCP vuota."
		return result
	case body.IsError:
		result.Status = CallToolError
	case body.NeedsInput():
		result.Status = CallRefused
		result.Message = "La risposta MCP richiede ulteriori input."
	}

	result.JSON, err = schemaText(body)
	if err != nil {
		result.Status = CallCommunicationError
		result.Message = "Impossibile rappresentare la risposta MCP in JSON."
	}
	return result
}

func failedCall(ctx context.Context, phase string, elapsed time.Duration, code int, err error) CallResult {
	result := CallResult{Phase: phase, Duration: elapsed, HTTPCode: code}
	var rpcError *jsonrpc.Error
	switch {
	case errors.Is(ctx.Err(), context.DeadlineExceeded), errors.Is(err, context.DeadlineExceeded),
		code == http.StatusRequestTimeout, code == http.StatusGatewayTimeout:
		result.Status = CallTimeout
		result.Message = "Tempo di risposta scaduto. L’esito remoto resta da verificare."
	case errors.Is(ctx.Err(), context.Canceled), errors.Is(err, context.Canceled):
		result.Status = CallCancelled
		result.Message = "Attesa annullata. L’esito remoto resta da verificare."
	case errors.Is(err, sdk.ErrSessionMissing):
		result.Status = CallCommunicationError
		result.Message = "La sessione MCP è scaduta o si è disconnessa."
	case code >= 200 && code < 500 && errors.As(err, &rpcError) && rpcError.Code != sdkTransportRejectedCode:
		result.Status = CallRefused
		result.RPCCode = &rpcError.Code
		result.Message = terminalText(rpcError.Message, false)
	case code >= 400 && code < 500:
		result.Status = CallRefused
		result.Message = "Il Gateway ha rifiutato la richiesta HTTP."
	default:
		result.Status = CallCommunicationError
		result.Message = "Il Gateway è indisponibile o la risposta MCP non è interpretabile."
	}
	return result
}

// The SDK may handle protocol recovery internally. Only one tools/call POST
// may reach the transport, even if a negotiated version offers retry paths.
type singleCallTransport struct {
	base       http.RoundTripper
	sent       atomic.Bool
	initStatus atomic.Int32
	callStatus atomic.Int32
}

func (t *singleCallTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	if req.Method != http.MethodPost {
		return t.base.RoundTrip(req)
	}
	if req.GetBody == nil {
		return nil, errors.New("richiesta MCP non ispezionabile")
	}
	body, err := req.GetBody()
	if err != nil {
		return nil, err
	}
	defer body.Close()

	var rpc struct{ Method string }
	if err := json.NewDecoder(body).Decode(&rpc); err != nil {
		return nil, fmt.Errorf("busta MCP non valida: %w", err)
	}
	if rpc.Method == "tools/call" && !t.sent.CompareAndSwap(false, true) {
		return nil, errors.New("ripetizione di tools/call impedita")
	}

	res, err := t.base.RoundTrip(req)
	if err == nil {
		switch rpc.Method {
		case "initialize", "notifications/initialized":
			t.initStatus.Store(int32(res.StatusCode))
		case "tools/call":
			t.callStatus.Store(int32(res.StatusCode))
		}
	}
	return res, err
}
