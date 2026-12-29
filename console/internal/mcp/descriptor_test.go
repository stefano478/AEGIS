package mcp

import (
	"encoding/json"
	"strings"
	"testing"
	"unicode"

	sdk "github.com/modelcontextprotocol/go-sdk/mcp"
)

func TestDescribeUntrustedTool(t *testing.T) {
	data := "[red][\"region\"]\x1b]0;title\x07\u009b31m\u202e\U000e0001"
	raw := &sdk.Tool{
		Name:        "resource\nreader",
		Description: "prima riga\n" + data,
		InputSchema: map[string]any{"type": "object", "description": data},
	}
	tool, err := describe(raw)
	if err != nil {
		t.Fatal(err)
	}
	if tool.Name != `resource\u000areader` || !strings.HasPrefix(tool.Description, "prima riga\n[red]") {
		t.Fatalf("nome o descrizione non preservati come testo: %+v", tool)
	}
	for _, text := range []string{tool.Name, tool.Description, tool.InputSchema} {
		if strings.ContainsFunc(text, func(r rune) bool {
			return (unicode.IsControl(r) && r != '\n') || unicode.Is(unicode.Cf, r)
		}) {
			t.Fatalf("sequenza di controllo non neutralizzata in %q", text)
		}
	}
	var schema map[string]any
	if err := json.Unmarshal([]byte(tool.InputSchema), &schema); err != nil || schema["description"] != data {
		t.Fatalf("schema JSON alterato: %v (%v)", schema, err)
	}
}
