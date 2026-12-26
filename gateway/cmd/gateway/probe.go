package main

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/url"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	mcpadapter "github.com/stefano478/AEGIS/gateway/internal/adapter/mcp"
)

// Da questa versione lo schema MCP rimuove il metodo ping.
const mcpPingRemovedVersion = "2026-07-28"

// ---------------------------------------------------------------------------
// Stato di salute dei backend
// ---------------------------------------------------------------------------

// backendHealth è l'unica fonte di verità su "quali backend sono caduti".
// Due rilevatori lo alimentano (chiusura sessione e sonda attiva); lui deduplica
// per ID, espone /health e consegna al supervisore un solo errore per backend.
type backendHealth struct {
	log     *slog.Logger
	mu      sync.Mutex
	down    map[string]struct{}
	downCh  chan error
	stopped atomic.Bool
}

func newBackendHealth(backends int, log *slog.Logger) *backendHealth {
	return &backendHealth{
		log:    log,
		down:   make(map[string]struct{}, backends),
		downCh: make(chan error, max(backends, 1)),
	}
}

// stop va chiamato appena inizia lo shutdown: da lì in poi le chiusure di sessione
// sono attese e non vanno segnalate come guasti.
func (h *backendHealth) stop() { h.stopped.Store(true) }

// Down emette un errore per ogni backend che passa a "down" (mai due volte).
func (h *backendHealth) Down() <-chan error { return h.downCh }

func (h *backendHealth) reportDown(id, cause string, err error) {
	if h.stopped.Load() {
		return
	}
	h.mu.Lock()
	_, already := h.down[id]
	if !already {
		h.down[id] = struct{}{}
	}
	h.mu.Unlock()
	if already {
		return
	}

	h.log.Error("backend MCP unavailable", "backend", id, "cause", cause, "err", err)
	downErr := fmt.Errorf("backend MCP %q disconnected (%s)", id, cause)
	if err != nil {
		downErr = fmt.Errorf("backend MCP %q disconnected (%s): %w", id, cause, err)
	}
	select {
	case h.downCh <- downErr:
	default:
	}
}

// Check implementa mcpadapter.ServerConfig.HealthCheck (GET /health).
func (h *backendHealth) Check(context.Context) error {
	h.mu.Lock()
	ids := make([]string, 0, len(h.down))
	for id := range h.down {
		ids = append(ids, id)
	}
	h.mu.Unlock()
	if len(ids) == 0 {
		return nil
	}
	slices.Sort(ids)
	return fmt.Errorf("backend MCP disconnected: %s", strings.Join(ids, ", "))
}

// ---------------------------------------------------------------------------
// Sonda di trasporto per un backend
// ---------------------------------------------------------------------------

type pinger interface {
	Ping(ctx context.Context) error
}

// transportProbe controlla se il TRASPORTO verso il backend è vivo, senza mai
// toccare il catalogo tool (un catalogo invalido non è un backend morto).
// Strategia: ping MCP se il protocollo lo prevede; altrimenti, o se il backend
// risponde "method not found", TCP dial verso host:porta dell'endpoint.
// La modalità è "appiccicosa": una volta passati a TCP non si torna al ping.
// probe() è chiamata da una sola goroutine, quindi useTCP non richiede lock.
type transportProbe struct {
	id       string
	client   pinger
	tcpAddr  string
	tcpErr   error
	protocol string
	useTCP   bool
	log      *slog.Logger
}

func newTransportProbe(id string, client pinger, backendURL, protocol string, log *slog.Logger) *transportProbe {
	addr, err := tcpTargetForURL(backendURL)
	p := &transportProbe{
		id: id, client: client, tcpAddr: addr, tcpErr: err,
		protocol: protocol, useTCP: isProtocolWithoutPing(protocol), log: log,
	}
	if p.useTCP {
		log.Info("backend MCP: ping non previsto dal protocollo, sonda TCP",
			"backend", id, "protocol_version", protocol, "tcp_addr", addr)
	}
	return p
}

// usable è false solo se serve il TCP ma l'URL non permette di ricavare l'indirizzo.
func (p *transportProbe) usable() bool { return !p.useTCP || p.tcpErr == nil }

func (p *transportProbe) probe(ctx context.Context) error {
	if p.useTCP {
		return dialBackendTCP(ctx, p.tcpAddr)
	}
	err := p.client.Ping(ctx)
	if errors.Is(err, mcpadapter.ErrPingUnsupported) && p.tcpErr == nil && ctx.Err() == nil {
		p.useTCP = true
		p.log.Info("backend MCP: ping non supportato, passo alla sonda TCP",
			"backend", p.id, "protocol_version", p.protocol, "tcp_addr", p.tcpAddr)
		return dialBackendTCP(ctx, p.tcpAddr)
	}
	return err
}

// ---------------------------------------------------------------------------
// Ciclo di sonda e avvio per tutti i backend
// ---------------------------------------------------------------------------

type probeConfig struct {
	Interval time.Duration // <= 0 disabilita
	Timeout  time.Duration
	Failures int
}

type probedBackend struct {
	ID       string
	URL      string
	Client   pinger
	Protocol string
}

// startBackendProbes avvia una goroutine per backend. Va chiamata DOPO che tutti i
// backend sono connessi: sondare il backend 1 mentre il 2 è ancora in retry di
// startup (fino a 30s) non serve e ritarderebbe solo l'uscita in caso di guasto.
func startBackendProbes(ctx context.Context, wg *sync.WaitGroup, cfg probeConfig, backends []probedBackend, health *backendHealth, log *slog.Logger) {
	if cfg.Interval <= 0 {
		return
	}
	for _, b := range backends {
		p := newTransportProbe(b.ID, b.Client, b.URL, b.Protocol, log)
		if !p.usable() {
			log.Warn("sonda attiva non disponibile per questo backend: ping assente e indirizzo TCP non ricavabile",
				"backend", b.ID, "protocol_version", b.Protocol, "err", p.tcpErr)
			continue
		}
		id := b.ID
		wg.Add(1)
		go func() {
			defer wg.Done()
			runBackendProbe(ctx, cfg.Interval, cfg.Timeout, cfg.Failures, p.probe, probeHooks{
				onFailure: func(n int, err error) {
					log.Warn("backend MCP health probe failed",
						"backend", id, "consecutive_failures", n, "threshold", cfg.Failures, "err", err)
				},
				onRecover: func(prev int) {
					log.Info("backend MCP health probe recovered", "backend", id, "previous_failures", prev)
				},
				onUnsupported: func(err error) {
					log.Warn("backend MCP active probe unsupported; probe disabled for this backend",
						"backend", id, "err", err)
				},
				onDown: func(err error) { health.reportDown(id, "health_probe", err) },
			})
		}()
	}
}

type probeHooks struct {
	onFailure     func(consecutive int, err error)
	onRecover     func(previousFailures int)
	onUnsupported func(err error)
	onDown        func(err error)
}

// runBackendProbe: vedi la versione già presente in main.go (invariata).
func runBackendProbe(
	ctx context.Context,
	interval, timeout time.Duration,
	failureThreshold int,
	probeFn func(context.Context) error,
	hooks probeHooks,
) {
	if interval <= 0 || timeout <= 0 || failureThreshold <= 0 || probeFn == nil {
		return
	}
	timer := time.NewTimer(interval)
	defer timer.Stop()

	consecutive := 0
	for {
		select {
		case <-ctx.Done():
			return
		case <-timer.C:
		}

		pctx, cancel := context.WithTimeout(ctx, timeout)
		err := probeFn(pctx)
		cancel()
		if ctx.Err() != nil {
			return
		}

		switch {
		case err == nil:
			if consecutive > 0 && hooks.onRecover != nil {
				hooks.onRecover(consecutive)
			}
			consecutive = 0
		case errors.Is(err, mcpadapter.ErrPingUnsupported):
			if hooks.onUnsupported != nil {
				hooks.onUnsupported(err)
			}
			return
		default:
			consecutive++
			if consecutive >= failureThreshold {
				if hooks.onDown != nil {
					hooks.onDown(err)
				}
				return
			}
			if hooks.onFailure != nil {
				hooks.onFailure(consecutive, err)
			}
		}
		timer.Reset(interval)
	}
}

func isProtocolWithoutPing(version string) bool {
	if _, err := time.Parse("2006-01-02", version); err != nil {
		return false
	}
	return version >= mcpPingRemovedVersion
}

func tcpTargetForURL(rawURL string) (string, error) {
	u, err := url.Parse(rawURL)
	if err != nil || u.Host == "" {
		return "", fmt.Errorf("invalid backend URL %q", rawURL)
	}
	if u.Port() != "" {
		return u.Host, nil
	}
	switch u.Scheme {
	case "http":
		return net.JoinHostPort(u.Hostname(), "80"), nil
	case "https":
		return net.JoinHostPort(u.Hostname(), "443"), nil
	default:
		return "", fmt.Errorf("unsupported backend scheme %q", u.Scheme)
	}
}

func dialBackendTCP(ctx context.Context, addr string) error {
	var d net.Dialer
	conn, err := d.DialContext(ctx, "tcp", addr)
	if err != nil {
		return err
	}
	return conn.Close()
}
