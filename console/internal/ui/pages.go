package ui

import (
	"strings"

	"github.com/stefano478/AEGIS/console/internal/navigation"
)

func (c *Console) pageText() string {
	switch c.page {
	case navigation.Overview:
		return c.overview()
	case navigation.Architecture:
		return architectureText(c.mainWidth)
	default:
		return ""
	}
}

func architectureText(width int) string {
	lines := []string{
		heading("Topologia definita da Docker Compose"),
		styled(muted, "Schema statico · stato live in Panoramica"),
		"",
	}
	lines = append(lines,
		"┌─ edge · accesso al Gateway ───────────┐",
		"│ Host → HTTP /health e MCP /mcp       │",
		"│ Agent-probe / Evaluation Harness     │",
		"└──────────────────┬───────────────────┘",
		"                   ▼",
		"            ┌───────────────┐",
		"            │ Gateway :8080 │",
		"            └───────┬───────┘",
	)
	if width >= 79 {
		lines = append(lines,
			"            ┌───────┴────────────────────┐",
			"            ▼                            ▼",
			"┌─ backend · interna ─────┐  ┌─ control · interna ───────────┐",
			"│ mcp-honest              │  │ Detection                   │",
			"│ mcp-poisoned            │  │ Evaluator ──▶ OPA            │",
			"└─────────────────────────┘  └─────────────────────────────┘",
		)
	} else {
		lines = append(lines,
			"      ├─▶ ┌─ backend · interna ───┐",
			"      │   │ mcp-honest / poisoned │",
			"      │   └───────────────────────┘",
			"      └─▶ ┌─ control · interna ───┐",
			"          │ Detection             │",
			"          │ Evaluator ──▶ OPA      │",
			"          └───────────────────────┘",
		)
	}
	lines = append(lines, "",
		heading("Modello e archivi"),
		"model_download: model-cache-init popola il volume hf_cache usato da Detection.",
		"Gateway scrive il proprio audit JSONL. Evaluator conserva audit JSONL e quarantena SQLite.",
	)
	return strings.Join(lines, "\n")
}
