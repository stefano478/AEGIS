package mcp

import (
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"unicode"
	"unicode/utf16"

	sdk "github.com/modelcontextprotocol/go-sdk/mcp"
)

// Tool contains plain display text. A widget with markup enabled must escape it.
type Tool struct {
	Identifier   string
	Name         string
	Description  string
	InputSchema  string
	OutputSchema string
}

func describe(raw *sdk.Tool) (Tool, error) {
	if raw == nil || raw.Name == "" {
		return Tool{}, errors.New("descrittore senza nome")
	}
	input, err := schemaText(raw.InputSchema)
	if err != nil {
		return Tool{}, err
	}
	output, err := schemaText(raw.OutputSchema)
	if err != nil {
		return Tool{}, err
	}
	return Tool{
		Identifier: raw.Name,
		Name:       terminalText(raw.Name, false), Description: terminalText(raw.Description, true),
		InputSchema: input, OutputSchema: output,
	}, nil
}

func schemaText(schema any) (string, error) {
	if schema == nil {
		return "", nil
	}
	encoded, err := json.MarshalIndent(schema, "", "  ")
	if err != nil {
		return "", errors.New("schema JSON del tool non valido")
	}
	return terminalText(string(encoded), true), nil
}

// Preserve line breaks in prose and pretty-printed JSON; render control and
// format runes as visible escapes. Surrogate pairs keep escapes valid in JSON.
func terminalText(text string, multiline bool) string {
	var clean strings.Builder
	for _, r := range text {
		switch {
		case r == '\n' && multiline:
			clean.WriteRune(r)
		case !unicode.IsControl(r) && !unicode.Is(unicode.Cf, r) && r != '\u2028' && r != '\u2029':
			clean.WriteRune(r)
		case r <= 0xffff:
			fmt.Fprintf(&clean, "\\u%04x", r)
		default:
			first, second := utf16.EncodeRune(r)
			fmt.Fprintf(&clean, "\\u%04x\\u%04x", first, second)
		}
	}
	return clean.String()
}
