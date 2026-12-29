package mcp

import (
	_ "embed"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"slices"
	"strings"

	"github.com/google/jsonschema-go/jsonschema"
)

//go:embed demo-tools.txt
var demoToolNames string

var demoTools = strings.Fields(demoToolNames)

var gatewayToolName = regexp.MustCompile(`^[A-Za-z0-9_.-]{1,128}$`)

// ValidToolName checks the Gateway's tool identifier syntax.
func ValidToolName(name string) bool {
	return gatewayToolName.MatchString(name)
}

// IsDemoTool checks the identifiers in the AEGIS demonstration dataset v1.0.0.
func IsDemoTool(name string) bool {
	_, found := slices.BinarySearch(demoTools, name)
	return found
}

// ParseArguments validates a single JSON object and, when available, the tool's
// input schema. References are resolved within the supplied schema only.
func ParseArguments(text, inputSchema string) (json.RawMessage, error) {
	text = strings.TrimSpace(text)
	if len(text) == 0 || text[0] != '{' || !json.Valid([]byte(text)) {
		return nil, errors.New("Gli argomenti devono essere un oggetto JSON valido.")
	}
	args := json.RawMessage(text)
	if inputSchema == "" {
		return args, nil
	}

	var schema jsonschema.Schema
	if err := json.Unmarshal([]byte(inputSchema), &schema); err != nil {
		return nil, errors.New("Lo schema di input del tool non è valido.")
	}
	resolved, err := schema.Resolve(nil)
	if err != nil {
		return nil, fmt.Errorf("Schema di input non risolvibile localmente. %s", terminalText(err.Error(), false))
	}
	var instance any
	if err := json.Unmarshal(args, &instance); err != nil {
		return nil, errors.New("Impossibile leggere gli argomenti JSON.")
	}
	if err := resolved.Validate(instance); err != nil {
		return nil, fmt.Errorf("Argomenti incompatibili con lo schema. %s", terminalText(err.Error(), false))
	}
	return args, nil
}
