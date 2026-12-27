// Package auditadapter implementa mediation.AuditSink scrivendo eventi JSONL
// (una riga JSON per evento) in modalità append-only.
package auditadapter

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sync"

	"github.com/stefano478/AEGIS/gateway/internal/mediation"
)

type JSONLSink struct {
	mu          sync.Mutex
	file        *os.File
	syncOnWrite bool
}

var _ mediation.AuditSink = (*JSONLSink)(nil)

// OpenJSONL apre (o crea) il file JSONL in append-only con permessi 0600.
// Con syncOnWrite=true esegue fsync a ogni evento: garantisce persistenza anche
// in caso di crash del processo prima dell'inoltro al backend.
func OpenJSONL(path string, syncOnWrite bool) (*JSONLSink, error) {
	if path == "" {
		return nil, errors.New("audit: empty file path")
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return nil, fmt.Errorf("audit: mkdir: %w", err)
	}
	f, err := os.OpenFile(path, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600)
	if err != nil {
		return nil, fmt.Errorf("audit: open %q: %w", path, err)
	}
	return &JSONLSink{file: f, syncOnWrite: syncOnWrite}, nil
}

func (s *JSONLSink) Record(ctx context.Context, e mediation.AuditEvent) error {
	if err := ctx.Err(); err != nil {
		return fmt.Errorf("audit: context canceled: %w", err)
	}
	line, err := json.Marshal(e)
	if err != nil {
		return fmt.Errorf("audit: marshal event: %w", err)
	}
	line = append(line, '\n')

	s.mu.Lock()
	defer s.mu.Unlock()
	if s.file == nil {
		return errors.New("audit: sink closed")
	}
	if _, err := s.file.Write(line); err != nil {
		return fmt.Errorf("audit: write: %w", err)
	}
	if s.syncOnWrite {
		if err := s.file.Sync(); err != nil {
			return fmt.Errorf("audit: sync: %w", err)
		}
	}
	return nil
}

func (s *JSONLSink) Close() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.file == nil {
		return nil
	}
	err := s.file.Close()
	s.file = nil
	return err
}
