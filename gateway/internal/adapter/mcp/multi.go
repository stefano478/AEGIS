package mcpadapter

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"sync"

	"github.com/stefano478/AEGIS/gateway/internal/domain"
)

var (
	// ErrNoBackends viene restituito quando non è configurato alcun client backend.
	ErrNoBackends = errors.New("nessun backend MCP configurato")
	// ErrNilClient viene restituito se uno dei client passati a MultiBackend è nil.
	ErrNilClient = errors.New("client MCP nil")
	// ErrDuplicateBackend viene restituito se due client condividono lo stesso BackendID.
	ErrDuplicateBackend = errors.New("identificativo backend MCP duplicato")
)

// MultiBackend aggrega più *Client MCP esponendo un'unica sorgente catalogo.
// Soddisfa strutturalmente mediation.Backend senza introdurre un import verso
// internal/mediation (la verifica compile-time sta in cmd/gateway/main.go).
type MultiBackend struct {
	clients []*Client
}

// NewMultiBackend costruisce un MultiBackend preservando l'ordine dei client passati.
func NewMultiBackend(clients ...*Client) (*MultiBackend, error) {
	if len(clients) == 0 {
		return nil, ErrNoBackends
	}
	cp := make([]*Client, len(clients))
	seen := make(map[string]struct{}, len(clients))
	for i, c := range clients {
		if c == nil {
			return nil, fmt.Errorf("backend indice %d: %w", i, ErrNilClient)
		}
		id := c.BackendID()
		if strings.TrimSpace(id) == "" {
			return nil, fmt.Errorf("backend indice %d: %w", i, ErrEmptyBackend)
		}
		if _, dup := seen[id]; dup {
			return nil, fmt.Errorf("%w: %q", ErrDuplicateBackend, id)
		}
		seen[id] = struct{}{}
		cp[i] = c
	}
	return &MultiBackend{clients: cp}, nil
}

// ListTools interroga tutti i backend in parallelo e concatena i cataloghi
// nell'ordine stabile dei client configurati.
// Fail-closed: se anche un solo backend fallisce, l'intera discovery fallisce.
// Eventuali collisioni di nome tra backend diversi non vengono filtrate qui:
// restano nel risultato affinché mediation.Service.DiscoverTools neghi e tracci
// solo i tool in collisione.
func (m *MultiBackend) ListTools(ctx context.Context) ([]domain.Tool, error) {
	if m == nil || len(m.clients) == 0 {
		return nil, ErrNoBackends
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}

	type batch struct {
		tools []domain.Tool
	}
	results := make([]batch, len(m.clients))

	lctx, cancel := context.WithCancel(ctx)
	defer cancel()

	var (
		errOnce  sync.Once
		firstErr error
		wg       sync.WaitGroup
	)
	recordErr := func(err error) {
		errOnce.Do(func() {
			firstErr = err
		})
		cancel()
	}

	for i, c := range m.clients {
		wg.Go(func() {
			if c == nil {
				recordErr(fmt.Errorf("backend indice %d: %w", i, ErrNilClient))
				return
			}
			tools, err := c.ListTools(lctx)
			if err != nil {
				recordErr(err)
				return
			}
			results[i].tools = tools
		})
	}
	wg.Wait()

	if firstErr != nil {
		return nil, firstErr
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}

	total := 0
	for _, r := range results {
		total += len(r.tools)
	}
	out := make([]domain.Tool, 0, total)
	for _, r := range results {
		out = append(out, r.tools...)
	}
	return out, nil
}
