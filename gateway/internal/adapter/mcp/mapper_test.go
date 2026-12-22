package mcpadapter

import (
	"encoding/json"
	"errors"
	"strings"
	"testing"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/stefano478/AEGIS/gateway/internal/domain"
)

func TestValidateStrictJSON(t *testing.T) {
	lim := DefaultJSONLimits()
	small := lim
	small.MaxDepth = 3
	tok := lim
	tok.MaxTokens = 5

	cases := []struct {
		name string
		in   string
		lim  JSONLimits
		want error // nil = valido
	}{
		{"object ok", `{"type":"object","properties":{"a":{"type":"string"}}}`, lim, nil},
		{"empty object", `{}`, lim, nil},
		{"nested array ok", `{"a":[1,2,{"b":null}]}`, lim, nil},
		{"empty", ``, lim, ErrInvalidJSON},
		{"trailing second object", `{"a":1} {"b":2}`, lim, ErrInvalidJSON},
		{"trailing number", `{"a":1} 5`, lim, ErrInvalidJSON},
		{"trailing empty objects", `{} {}`, lim, ErrInvalidJSON},
		{"trailing garbage", `{"a":1} x`, lim, ErrInvalidJSON},
		{"trailing after array root", `[1] [2]`, lim, ErrInvalidJSON},
		{"dup key", `{"a":1,"a":2}`, lim, ErrDuplicateJSONKey},
		{"dup key escaped", `{"a":1,"\u0061":2}`, lim, ErrDuplicateJSONKey},
		{"dup key nested", `{"x":{"k":1,"k":2}}`, lim, ErrDuplicateJSONKey},
		{"same key different objects ok", `{"x":{"k":1},"y":{"k":2}}`, lim, nil},
		{"lone high surrogate", `{"a":"\ud800"}`, lim, ErrInvalidSurrogate},
		{"lone low surrogate", `{"a":"\udc00"}`, lim, ErrInvalidSurrogate},
		{"valid surrogate pair", `{"a":"\ud83d\ude00"}`, lim, nil},
		{"escaped backslash not surrogate", `{"a":"\\ud800"}`, lim, nil},
		{"too deep", `{"a":{"b":{"c":{}}}}`, small, ErrJSONTooDeep},
		{"too many tokens", `{"a":[1,2,3,4,5,6]}`, tok, ErrTooManyJSONTokens},
		{"unsafe int", `{"a":9007199254740993}`, lim, ErrUnsafeJSONNumber},
		{"max safe int ok", `{"a":9007199254740991}`, lim, nil},
		{"negative unsafe int", `{"a":-9007199254740992}`, lim, ErrUnsafeJSONNumber},
		{"overflow float", `{"a":1e400}`, lim, ErrUnsafeJSONNumber},
		{"float ok", `{"a":1.5e3}`, lim, nil},
		{"unclosed", `{"a":1`, lim, ErrInvalidJSON},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			err := ValidateStrictJSON(json.RawMessage(c.in), c.lim)
			if c.want == nil && err != nil {
				t.Fatalf("atteso valido, errore: %v", err)
			}
			if c.want != nil && !errors.Is(err, c.want) {
				t.Fatalf("atteso %v, ottenuto %v", c.want, err)
			}
		})
	}
}

func TestValidateStrictJSON_TooLarge(t *testing.T) {
	l := DefaultJSONLimits()
	l.MaxBytes = 10
	if err := ValidateStrictJSON(json.RawMessage(`{"a":"0123456789"}`), l); !errors.Is(err, ErrJSONTooLarge) {
		t.Fatalf("got %v", err)
	}
}

func sdkTool() *mcp.Tool {
	return &mcp.Tool{
		Meta:        map[string]any{"x": "iniettato"},
		Name:        "read_file",
		Title:       "Read",
		Description: "Reads <a> file & more",
		InputSchema: map[string]any{"type": "object", "properties": map[string]any{"p": map[string]any{"type": "string"}}},
	}
}

func TestFromSDK_StripAndNormalise(t *testing.T) {
	got, err := FromSDK("srv", sdkTool(), DefaultJSONLimits())
	if err != nil {
		t.Fatal(err)
	}
	if got.Backend != "srv" || got.Name != "read_file" || got.Title != "Read" {
		t.Fatalf("campi: %+v", got)
	}
	// niente escaping HTML nella descrizione, schema assente => "null"
	if got.Description != "Reads <a> file & more" {
		t.Fatalf("description alterata: %q", got.Description)
	}
	if string(got.OutputSchema.(json.RawMessage)) != "null" {
		t.Fatalf("output schema: %v", got.OutputSchema)
	}
	if !strings.Contains(string(got.InputSchema.(json.RawMessage)), `"properties"`) {
		t.Fatalf("input schema: %v", got.InputSchema)
	}
}

func TestFromSDK_Rejects(t *testing.T) {
	lim := DefaultJSONLimits()
	mut := func(f func(*mcp.Tool)) *mcp.Tool { x := sdkTool(); f(x); return x }
	cases := []struct {
		name string
		tool *mcp.Tool
		want error
	}{
		{"nil", nil, ErrNilTool},
		{"empty name", mut(func(x *mcp.Tool) { x.Name = " " }), ErrEmptyToolName},
		{"name newline", mut(func(x *mcp.Tool) { x.Name = "a\nb" }), ErrInvalidToolName},
		{"name slash", mut(func(x *mcp.Tool) { x.Name = "a/b" }), ErrInvalidToolName},
		{"name unicode lookalike", mut(func(x *mcp.Tool) { x.Name = "reаd" }), ErrInvalidToolName}, // 'а' cirillico
		{"name too long", mut(func(x *mcp.Tool) { x.Name = strings.Repeat("a", 129) }), ErrInvalidToolName},
		{"title too long", mut(func(x *mcp.Tool) { x.Title = strings.Repeat("t", 513) }), ErrFieldTooLarge},
		{"description too long", mut(func(x *mcp.Tool) { x.Description = strings.Repeat("d", 64<<10+1) }), ErrFieldTooLarge},
		{"invalid utf8", mut(func(x *mcp.Tool) { x.Description = "a\xffb" }), ErrInvalidUTF8},
		{"missing input", mut(func(x *mcp.Tool) { x.InputSchema = nil }), ErrMissingInputSchema},
		{"input not object", mut(func(x *mcp.Tool) { x.InputSchema = []any{1} }), ErrSchemaNotObject},
		{"output not object", mut(func(x *mcp.Tool) { x.OutputSchema = "str" }), ErrSchemaNotObject},
		{"unsafe int in schema", mut(func(x *mcp.Tool) {
			x.InputSchema = map[string]any{"type": "object", "maximum": float64(1 << 60)}
		}), ErrUnsafeJSONNumber},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			_, err := FromSDK("srv", c.tool, lim)
			if !errors.Is(err, c.want) {
				t.Fatalf("atteso %v, ottenuto %v", c.want, err)
			}
		})
	}
	if _, err := FromSDK("", sdkTool(), lim); !errors.Is(err, ErrEmptyBackend) {
		t.Fatalf("backend vuoto: %v", err)
	}
}

// Invariante di sicurezza: ciò che l'host vede è esattamente ciò che è stato
// fingerprintato (FromSDK -> ToSDK -> FromSDK è un punto fisso).
func TestRoundTripFixedPoint(t *testing.T) {
	lim := DefaultJSONLimits()
	a, err := FromSDK("srv", sdkTool(), lim)
	if err != nil {
		t.Fatal(err)
	}
	exposed, err := ToSDK(a, lim)
	if err != nil {
		t.Fatal(err)
	}
	if exposed.Meta != nil || exposed.Annotations != nil || exposed.Icons != nil {
		t.Fatalf("campi non ammessi esposti: %+v", exposed)
	}
	b, err := FromSDK("srv", exposed, lim)
	if err != nil {
		t.Fatal(err)
	}
	if !equalTool(a, b) {
		t.Fatalf("non è un punto fisso:\n a=%+v\n b=%+v", a, b)
	}
}

func equalTool(a, b domain.Tool) bool {
	ja, _ := json.Marshal(a)
	jb, _ := json.Marshal(b)
	return string(ja) == string(jb)
}

func TestToSDK_OmitsNullOutputSchema(t *testing.T) {
	a, _ := FromSDK("srv", sdkTool(), DefaultJSONLimits())
	out, err := ToSDK(a, DefaultJSONLimits())
	if err != nil {
		t.Fatal(err)
	}
	if out.OutputSchema != nil {
		t.Fatalf("OutputSchema dovrebbe essere nil, è %v", out.OutputSchema)
	}
}

func TestToSDK_Rejects(t *testing.T) {
	lim := DefaultJSONLimits()
	base := domain.Tool{Backend: "s", Name: "n", InputSchema: json.RawMessage(`{"type":"object"}`)}
	if _, err := ToSDK(base, lim); err != nil {
		t.Fatal(err)
	}
	bad := base
	bad.InputSchema = nil
	if _, err := ToSDK(bad, lim); !errors.Is(err, ErrMissingInputSchema) {
		t.Fatalf("got %v", err)
	}
	bad = base
	bad.InputSchema = json.RawMessage(`{"a":1} {"b":2}`)
	if _, err := ToSDK(bad, lim); !errors.Is(err, ErrInvalidJSON) {
		t.Fatalf("got %v", err)
	}
	bad = base
	bad.Name = "bad name"
	if _, err := ToSDK(bad, lim); !errors.Is(err, ErrInvalidToolName) {
		t.Fatalf("got %v", err)
	}
}
