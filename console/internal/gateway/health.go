package gateway

import (
	"context"
	"errors"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/stefano478/AEGIS/console/internal/state"
)

const (
	probeTimeout = 3 * time.Second
	maxBodyBytes = 64
)

type Client struct {
	endpoint string
	http     *http.Client
}

func New(base url.URL) *Client {
	base.Path = "/health"
	return &Client{
		endpoint: base.String(),
		http: &http.Client{
			Timeout: probeTimeout,
			CheckRedirect: func(*http.Request, []*http.Request) error {
				return http.ErrUseLastResponse
			},
		},
	}
}

func (c *Client) Endpoint() string {
	return c.endpoint
}

func (c *Client) CheckHealth(ctx context.Context) state.Health {
	status, code := c.probe(ctx)
	return state.Health{Status: status, HTTPCode: code, CheckedAt: time.Now()}
}

func (c *Client) probe(ctx context.Context) (state.HealthStatus, int) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, c.endpoint, nil)
	if err != nil {
		return state.Unreachable, 0
	}

	res, err := c.http.Do(req)
	if errors.Is(err, context.DeadlineExceeded) {
		return state.TimedOut, 0
	}
	if err != nil {
		return state.Unreachable, 0
	}
	defer res.Body.Close()

	code := res.StatusCode
	if code == http.StatusOK || code == http.StatusServiceUnavailable {
		body, err := io.ReadAll(io.LimitReader(res.Body, maxBodyBytes+1))
		if errors.Is(err, context.DeadlineExceeded) {
			return state.TimedOut, code
		}
		if err == nil && len(body) <= maxBodyBytes {
			switch {
			case code == http.StatusOK && strings.TrimSpace(string(body)) == "ok":
				return state.Ready, code
			case code == http.StatusServiceUnavailable && strings.TrimSpace(string(body)) == "unavailable":
				return state.NotReady, code
			}
		}
	}
	return state.UnexpectedResponse, code
}
