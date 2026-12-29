package mcp

import (
	"strings"
	"testing"
)

func TestParseArgumentsUsesLocalSchema(t *testing.T) {
	schema := `{
	  "type": "object",
	  "required": ["count"],
	  "properties": {"count": {"$ref": "#/$defs/count"}},
	  "$defs": {"count": {"type": "integer", "minimum": 1}}
	}`
	for _, test := range []struct{ input, errorContains string }{
		{`{"count":2}`, ""},
		{`{"count":"2"}`, "incompatibili"},
		{`{"count":0}`, "incompatibili"},
		{`{}`, "incompatibili"},
		{`{"count":`, "oggetto JSON"},
	} {
		_, err := ParseArguments(test.input, schema)
		if test.errorContains == "" && err != nil ||
			test.errorContains != "" && (err == nil || !strings.Contains(err.Error(), test.errorContains)) {
			t.Errorf("argomenti %q, errore atteso %q, ottenuto %v", test.input, test.errorContains, err)
		}
	}
	if _, err := ParseArguments("{}", `{"$ref":"https://schema.invalid/external"}`); err == nil ||
		!strings.Contains(err.Error(), "non risolvibile localmente") {
		t.Fatalf("riferimento esterno inatteso (%v)", err)
	}
}
