// Package mcpadapter implementa gli adapter di trasporto MCP (lato client e
// lato server) per il gateway AEGIS su github.com/modelcontextprotocol/go-sdk v1.9.1.
//
// Principio architetturale (Clean Architecture):
// questo package conosce i tipi dell'SDK MCP e le particolarità di serializzazione
// JSON/HTTP, ma non contiene logica di detection né regole OPA/Rego. Le regole di
// sicurezza vengono applicate nei layer applicativi; qui si garantiscono invece
// confini di fiducia netti (strip dei campi ciechi, validazione strict, sanitizzazione
// metadati, fail-closed e preservazione dei byte grezzi).
package mcpadapter

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"slices"
	"strconv"
	"strings"
	"unicode/utf8"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/stefano478/AEGIS/gateway/internal/domain"
)

const (
	// maxSafeJSONInt è il massimo intero esatto rappresentabile in IEEE-754 float64
	// (2^53 - 1). Oltre questa soglia, parser che decodificano i numeri in double
	// (come encoding/json verso map[string]any o implementazioni JCS basate su float)
	// arrotondano silenziosamente le cifre meno significative, rompendo la parità
	// dell'hash SHA-256 tra Go e Python.
	maxSafeJSONInt int64 = (1 << 53) - 1

	// defaultMaxJSONBytes limita la dimensione di un singolo schema JSON (input o output)
	// prima del parsing/canonicalizzazione e dell'invio ai moduli Python.
	defaultMaxJSONBytes = 256 << 10 // 256 KiB

	// defaultMaxJSONDepth protegge parser ricorsivi (JCS, detector, Rego) da stack
	// exhaustion o DoS tramite annidamento profondo (es. "{{{{...}}}}").
	defaultMaxJSONDepth = 32

	// defaultMaxJSONTokens limita il numero totale di token JSON elaborabili per
	// singolo schema, arginando array o oggetti estremamente ampi.
	defaultMaxJSONTokens = 10_000

	// Limiti dedicati agli argomenti di tools/call: non attraversano JCS/detector/OPA,
	// quindi ammettono annidamento e token più ampi mantenendo però la protezione
	// anti-DoS e tutti i controlli di integrità sintattica (UTF-8, surrogati, chiavi
	// duplicate, overflow IEEE-754). MaxBytes è allineato a defaultMaxRequestBodyBytes.
	defaultMaxArgDepth  = 64
	defaultMaxArgTokens = 100_000

	// Limiti sui campi testuali. Il nome segue la raccomandazione della specifica MCP
	// recente (1..128 caratteri in [A-Za-z0-9_.-]); descrizione e titolo sono limitati
	// per evitare che un backend ostile gonfi le richieste verso il detector.
	defaultMaxNameBytes        = 128
	defaultMaxTitleBytes       = 512
	defaultMaxDescriptionBytes = 64 << 10 // 64 KiB
)

var (
	// nullJSON evita allocazioni ripetute quando si normalizza un OutputSchema assente.
	nullJSON = json.RawMessage("null")

	// Sentinel errors per consentire ai layer superiori di distinguere un errore
	// di validazione/integrità del payload (blocco di sicurezza) da un errore I/O.
	ErrNilTool            = errors.New("tool SDK nil")
	ErrEmptyBackend       = errors.New("identificativo backend vuoto")
	ErrEmptyToolName      = errors.New("nome tool vuoto")
	ErrInvalidUTF8        = errors.New("stringa o payload non UTF-8 valido")
	ErrMissingInputSchema = errors.New("inputSchema mancante")
	ErrSchemaNotObject    = errors.New("lo schema JSON deve essere un oggetto")
	ErrInvalidJSON        = errors.New("payload JSON sintatticamente non valido")
	ErrJSONTooLarge       = errors.New("payload JSON oltre il limite consentito")
	ErrJSONTooDeep        = errors.New("profondità di annidamento JSON eccessiva")
	ErrTooManyJSONTokens  = errors.New("numero di token JSON oltre il limite consentito")
	ErrDuplicateJSONKey   = errors.New("chiave duplicata rilevata nell'oggetto JSON")
	ErrInvalidSurrogate   = errors.New("sequenza UTF-16 surrogate spaiata o non valida")
	ErrUnsafeJSONNumber   = errors.New("numero JSON fuori dal range sicuro RFC 8785 / IEEE-754")
	ErrInvalidToolName    = errors.New("nome tool non conforme (charset o lunghezza)")
	ErrFieldTooLarge      = errors.New("campo testuale del tool oltre il limite consentito")
)

// JSONLimits parametrizza i controlli anti-DoS e di interoperabilità JSON applicati
// prima del fingerprinting e della propagazione verso i moduli Python.
type JSONLimits struct {
	MaxBytes  int
	MaxDepth  int
	MaxTokens int
	// StrictIJSONNumbers, se true, rifiuta interi oltre ±(2^53-1) oltre agli overflow
	// IEEE-754 (es. 1e400), in linea con RFC 8785 §3.2.2.3 e I-JSON (RFC 7493).
	StrictIJSONNumbers bool

	// Limiti sui campi testuali del tool (anti-DoS verso detector/ML e anti-spoofing).
	MaxNameBytes        int
	MaxTitleBytes       int
	MaxDescriptionBytes int
}

// DefaultJSONLimits restituisce soglie conservative adatte agli schemi MCP reali.
func DefaultJSONLimits() JSONLimits {
	return JSONLimits{
		MaxBytes:           defaultMaxJSONBytes,
		MaxDepth:           defaultMaxJSONDepth,
		MaxTokens:          defaultMaxJSONTokens,
		StrictIJSONNumbers: true,

		MaxNameBytes:        defaultMaxNameBytes,
		MaxTitleBytes:       defaultMaxTitleBytes,
		MaxDescriptionBytes: defaultMaxDescriptionBytes,
	}
}

// DefaultArgLimits restituisce soglie dedicate agli argomenti grezzi di tools/call:
// gli interi oltre ±(2^53-1) sono ammessi (StrictIJSONNumbers: false) poiché gli
// argomenti non vengono sottoposti a fingerprinting JCS né inviati a detector/OPA,
// profondità e token sono più ampi e MaxBytes coincide con defaultMaxRequestBodyBytes.
// UTF-8 invalido, surrogati spaiati, chiavi duplicate e overflow IEEE-754 restano vietati.
func DefaultArgLimits() JSONLimits {
	return JSONLimits{
		MaxBytes:           int(defaultMaxRequestBodyBytes),
		MaxDepth:           defaultMaxArgDepth,
		MaxTokens:          defaultMaxArgTokens,
		StrictIJSONNumbers: false,

		MaxNameBytes:        defaultMaxNameBytes,
		MaxTitleBytes:       defaultMaxTitleBytes,
		MaxDescriptionBytes: defaultMaxDescriptionBytes,
	}
}

func (l JSONLimits) withDefaults() JSONLimits {
	if l.MaxBytes <= 0 {
		l.MaxBytes = defaultMaxJSONBytes
	}
	if l.MaxDepth <= 0 {
		l.MaxDepth = defaultMaxJSONDepth
	}
	if l.MaxTokens <= 0 {
		l.MaxTokens = defaultMaxJSONTokens
	}
	if l.MaxNameBytes <= 0 {
		l.MaxNameBytes = defaultMaxNameBytes
	}
	if l.MaxTitleBytes <= 0 {
		l.MaxTitleBytes = defaultMaxTitleBytes
	}
	if l.MaxDescriptionBytes <= 0 {
		l.MaxDescriptionBytes = defaultMaxDescriptionBytes
	}
	return l
}

func (l JSONLimits) withArgDefaults(maxBodyBytes int64) JSONLimits {
	if l.MaxBytes <= 0 {
		if maxBodyBytes > 0 && maxBodyBytes <= int64(math.MaxInt) {
			l.MaxBytes = int(maxBodyBytes)
		} else {
			l.MaxBytes = int(defaultMaxRequestBodyBytes)
		}
	}
	if l.MaxDepth <= 0 {
		l.MaxDepth = defaultMaxArgDepth
	}
	if l.MaxTokens <= 0 {
		l.MaxTokens = defaultMaxArgTokens
	}
	if l.MaxNameBytes <= 0 {
		l.MaxNameBytes = defaultMaxNameBytes
	}
	if l.MaxTitleBytes <= 0 {
		l.MaxTitleBytes = defaultMaxTitleBytes
	}
	if l.MaxDescriptionBytes <= 0 {
		l.MaxDescriptionBytes = defaultMaxDescriptionBytes
	}
	return l
}

// FromSDK converte un *mcp.Tool ricevuto dal backend in un Tool di dominio pulito,
// applicando la strategia Strip e la validazione strict sugli schemi.
//
// LIMITE STRUTTURALE DELL'SDK DA TENERE DOCUMENTATO (confermato da `go doc mcp.Tool`):
// lato client, mcp.Tool.InputSchema e mcp.Tool.OutputSchema arrivano già decodificati
// da encoding/json dentro map[string]any. Di conseguenza, PRIMA che questa funzione
// venga eseguita, il decoder Go di default potrebbe aver già:
//  1. collassato silenziosamente eventuali chiavi JSON duplicate (ultima chiave vince);
//  2. convertito numeri interi grandi (> 2^53) in float64 con perdita di precisione
//     e perso la distinzione sintattica tra 1 e 1.0;
//  3. sostituito byte UTF-8 invalidi o surrogati UTF-16 spaiati con U+FFFD.
//
// Per l'MVP rimarshalliamo a json.RawMessage e validiamo rigorosamente il risultato
// (utile anche quando ValidateStrictJSON viene riusata sui raw Arguments di
// tools/call o su payload grezzi futuri). Una difesa assoluta contro backend ostili
// che inviano chiavi duplicate in tools/list richiederebbe l'ispezione del body HTTP
// grezzo prima del parsing dell'SDK (a livello di RoundTripper).
func FromSDK(backend string, raw *mcp.Tool, limits JSONLimits) (domain.Tool, error) {
	if strings.TrimSpace(backend) == "" {
		return domain.Tool{}, ErrEmptyBackend
	}
	if raw == nil {
		return domain.Tool{}, ErrNilTool
	}
	if strings.TrimSpace(raw.Name) == "" {
		return domain.Tool{}, ErrEmptyToolName
	}
	if !utf8.ValidString(backend) || !utf8.ValidString(raw.Name) ||
		!utf8.ValidString(raw.Title) || !utf8.ValidString(raw.Description) {
		return domain.Tool{}, ErrInvalidUTF8
	}
	if raw.InputSchema == nil {
		return domain.Tool{}, ErrMissingInputSchema
	}

	limits = limits.withDefaults()
	if err := validateToolText(raw.Name, raw.Title, raw.Description, limits); err != nil {
		return domain.Tool{}, fmt.Errorf("tool %q: %w", truncateForLog(raw.Name), err)
	}

	inputRaw, err := marshalSchema(raw.InputSchema)
	if err != nil {
		return domain.Tool{}, fmt.Errorf("inputSchema del tool %q: %w", raw.Name, err)
	}
	if err := ValidateStrictJSON(inputRaw, limits); err != nil {
		return domain.Tool{}, fmt.Errorf("inputSchema del tool %q: %w", raw.Name, err)
	}
	if firstNonSpaceByte(inputRaw) != '{' {
		return domain.Tool{}, fmt.Errorf("inputSchema del tool %q: %w", raw.Name, ErrSchemaNotObject)
	}

	// OutputSchema è opzionale in MCP (tag omitempty). Normalizziamo l'assenza a
	// "null" esplicito così che la rappresentazione di dominio e il fingerprint siano
	// sempre deterministici (mai un json.RawMessage vuoto che rompe json.Marshal).
	var outputRaw json.RawMessage
	if raw.OutputSchema == nil {
		outputRaw = slices.Clone(nullJSON)
	} else {
		outputRaw, err = marshalSchema(raw.OutputSchema)
		if err != nil {
			return domain.Tool{}, fmt.Errorf("outputSchema del tool %q: %w", raw.Name, err)
		}
		if err := ValidateStrictJSON(outputRaw, limits); err != nil {
			return domain.Tool{}, fmt.Errorf("outputSchema del tool %q: %w", raw.Name, err)
		}
		if !bytes.Equal(bytes.TrimSpace(outputRaw), nullJSON) && firstNonSpaceByte(outputRaw) != '{' {
			return domain.Tool{}, fmt.Errorf("outputSchema del tool %q: %w", raw.Name, ErrSchemaNotObject)
		}
	}

	// Restituiamo solo i 5 campi SDK ammessi + Backend; Meta, Annotations e Icons
	// vengono scartati definitivamente in questo punto.
	return domain.Tool{
		Backend:      backend,
		Name:         raw.Name,
		Title:        raw.Title,
		Description:  raw.Description,
		InputSchema:  inputRaw,
		OutputSchema: outputRaw,
	}, nil
}

// ToSDK ricostruisce un *mcp.Tool pronto per essere esposto dal proxy verso l'host.
//
// Dettagli tecnici importanti:
//   - lato server, la doc di mcp.Tool (v1.9.1) conferma che InputSchema e OutputSchema
//     accettano direttamente json.RawMessage, evitando una decodifica/ricodifica superflua;
//   - cloniamo le slice RawMessage (slices.Clone) per impedire aliasing mutabile;
//   - se OutputSchema è vuoto o "null", lasciamo nil sul campo SDK così il tag
//     omitempty lo omette dal JSON in uscita (alcuni client MCP rifiutano
//     "outputSchema": null);
//   - Meta, Annotations e Icons restano deliberatamente nil.
func ToSDK(t domain.Tool, limits JSONLimits) (*mcp.Tool, error) {
	if strings.TrimSpace(t.Name) == "" {
		return nil, ErrEmptyToolName
	}
	limits = limits.withDefaults()
	if err := validateToolText(t.Name, t.Title, t.Description, limits); err != nil {
		return nil, fmt.Errorf("tool %q: %w", truncateForLog(t.Name), err)
	}

	input, err := schemaBytes(t.InputSchema)
	if err != nil {
		return nil, fmt.Errorf("inputSchema del tool %q: %w", t.Name, err)
	}
	if len(bytes.TrimSpace(input)) == 0 {
		return nil, ErrMissingInputSchema
	}
	if err := ValidateStrictJSON(input, limits); err != nil {
		return nil, fmt.Errorf("inputSchema del tool %q: %w", t.Name, err)
	}
	if firstNonSpaceByte(input) != '{' {
		return nil, fmt.Errorf("inputSchema del tool %q: %w", t.Name, ErrSchemaNotObject)
	}

	out := &mcp.Tool{
		Name:        t.Name,
		Title:       t.Title,
		Description: t.Description,
		InputSchema: json.RawMessage(input),
	}

	output, err := schemaBytes(t.OutputSchema)
	if err != nil {
		return nil, fmt.Errorf("outputSchema del tool %q: %w", t.Name, err)
	}
	if trimmed := bytes.TrimSpace(output); len(trimmed) > 0 && !bytes.Equal(trimmed, nullJSON) {
		if err := ValidateStrictJSON(output, limits); err != nil {
			return nil, fmt.Errorf("outputSchema del tool %q: %w", t.Name, err)
		}
		if firstNonSpaceByte(output) != '{' {
			return nil, fmt.Errorf("outputSchema del tool %q: %w", t.Name, ErrSchemaNotObject)
		}
		out.OutputSchema = json.RawMessage(output)
	}
	return out, nil
}

// schemaBytes estrae i byte JSON di uno schema da domain.Tool (campo `any`).
// FromSDK vi mette sempre un json.RawMessage; per robustezza accetta anche []byte
// e qualsiasi valore marshalabile. nil => nessun byte (assente).
func schemaBytes(v any) (json.RawMessage, error) {
	switch x := v.(type) {
	case nil:
		return nil, nil
	case json.RawMessage:
		return slices.Clone(x), nil
	case []byte:
		return slices.Clone(x), nil
	default:
		return marshalSchema(v)
	}
}

// validateToolText applica i limiti sui campi testuali e il charset del nome.
func validateToolText(name, title, description string, l JSONLimits) error {
	if len(name) > l.MaxNameBytes {
		return fmt.Errorf("%w: nome %d > %d byte", ErrInvalidToolName, len(name), l.MaxNameBytes)
	}
	for i := 0; i < len(name); i++ {
		c := name[i]
		ok := c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' ||
			c == '_' || c == '-' || c == '.'
		if !ok {
			return fmt.Errorf("%w: carattere non ammesso all'offset %d", ErrInvalidToolName, i)
		}
	}
	if len(title) > l.MaxTitleBytes {
		return fmt.Errorf("%w: title %d > %d byte", ErrFieldTooLarge, len(title), l.MaxTitleBytes)
	}
	if len(description) > l.MaxDescriptionBytes {
		return fmt.Errorf("%w: description %d > %d byte", ErrFieldTooLarge, len(description), l.MaxDescriptionBytes)
	}
	return nil
}

// truncateForLog evita di riversare nei log nomi enormi o con caratteri di controllo.
func truncateForLog(s string) string {
	const max = 64
	if len(s) > max {
		s = s[:max] + "…"
	}
	return strings.Map(func(r rune) rune {
		if r < 0x20 || r == 0x7f {
			return '?'
		}
		return r
	}, s)
}

// ValidateStrictJSON verifica un documento JSON secondo vincoli più severi rispetto
// al solo json.Unmarshal di Go (ispirati a RFC 8259, I-JSON RFC 7493 e RFC 8785):
//   - dimensione in byte, profondità massima e numero totale di token;
//   - UTF-8 valido e assenza di UTF-16 lone surrogate (\uD800..\uDFFF spaiati),
//     scansionati sui byte grezzi prima che encoding/json li converta in U+FFFD;
//   - assenza di chiavi duplicate a ogni livello di annidamento (incluse varianti
//     escaped come "\u0061" vs "a", poiché il token restituito dal Decoder è già unescaped);
//   - controllo dei numeri (overflow IEEE-754 sempre rifiutato; interi oltre ±(2^53-1)
//     rifiutati se StrictIJSONNumbers è true);
//   - esattamente un solo valore JSON radice (nessun trailing garbage dopo la chiusura).
func ValidateStrictJSON(raw json.RawMessage, limits JSONLimits) error {
	limits = limits.withDefaults()

	if len(raw) > limits.MaxBytes {
		return fmt.Errorf("%w: %d > %d byte", ErrJSONTooLarge, len(raw), limits.MaxBytes)
	}
	if len(bytes.TrimSpace(raw)) == 0 {
		return fmt.Errorf("%w: input vuoto", ErrInvalidJSON)
	}
	if !utf8.Valid(raw) {
		return ErrInvalidUTF8
	}
	if err := validateNoLoneSurrogates(raw); err != nil {
		return err
	}

	type frame struct {
		isObject  bool
		expectKey bool
		keys      map[string]struct{}
	}

	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()

	// checkTrailing: dopo la chiusura del valore radice non deve esserci NULLA
	// (encoding/json.Decoder accetterebbe più valori top-level concatenati).
	checkTrailing := func() error {
		extra, err := dec.Token()
		if errors.Is(err, io.EOF) {
			return nil
		}
		if err != nil {
			return fmt.Errorf("%w: token finale non valido: %v", ErrInvalidJSON, err)
		}
		return fmt.Errorf("%w: dati residui dopo la radice JSON (%T)", ErrInvalidJSON, extra)
	}

	var stack []frame
	tokens := 0

	for {
		tok, err := dec.Token()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return fmt.Errorf("%w: %v", ErrInvalidJSON, err)
		}

		tokens++
		if tokens > limits.MaxTokens {
			return fmt.Errorf("%w: limite %d", ErrTooManyJSONTokens, limits.MaxTokens)
		}

		// Se ci troviamo dentro un oggetto in attesa di una chiave, solo una stringa
		// (oppure '}' per chiudere l'oggetto) è valida; verifichiamo univocità.
		if len(stack) > 0 {
			top := &stack[len(stack)-1]
			if top.isObject && top.expectKey {
				if d, ok := tok.(json.Delim); ok && d == '}' {
					stack = stack[:len(stack)-1]
					if len(stack) == 0 {
						return checkTrailing()
					}
					continue
				}
				key, ok := tok.(string)
				if !ok {
					return fmt.Errorf("%w: attesa chiave stringa, trovato %T", ErrInvalidJSON, tok)
				}
				if _, dup := top.keys[key]; dup {
					return fmt.Errorf("%w: %q", ErrDuplicateJSONKey, key)
				}
				top.keys[key] = struct{}{}
				top.expectKey = false
				continue
			}
		}

		// Gestione del valore (radice, elemento di array o valore associato a una chiave).
		switch v := tok.(type) {
		case json.Delim:
			switch v {
			case '{':
				if len(stack) > 0 && stack[len(stack)-1].isObject {
					stack[len(stack)-1].expectKey = true
				}
				if len(stack)+1 > limits.MaxDepth {
					return fmt.Errorf("%w: limite %d", ErrJSONTooDeep, limits.MaxDepth)
				}
				stack = append(stack, frame{
					isObject:  true,
					expectKey: true,
					keys:      make(map[string]struct{}),
				})
			case '[':
				if len(stack) > 0 && stack[len(stack)-1].isObject {
					stack[len(stack)-1].expectKey = true
				}
				if len(stack)+1 > limits.MaxDepth {
					return fmt.Errorf("%w: limite %d", ErrJSONTooDeep, limits.MaxDepth)
				}
				stack = append(stack, frame{isObject: false})
			case '}', ']':
				if len(stack) == 0 {
					return fmt.Errorf("%w: delimitatore %q inatteso", ErrInvalidJSON, v)
				}
				stack = stack[:len(stack)-1]
			default:
				return fmt.Errorf("%w: delimitatore sconosciuto %q", ErrInvalidJSON, v)
			}

		case json.Number:
			if err := validateJSONNumber(v, limits.StrictIJSONNumbers); err != nil {
				return err
			}
			if len(stack) > 0 && stack[len(stack)-1].isObject {
				stack[len(stack)-1].expectKey = true
			}

		default:
			// string, bool o nil (JSON null).
			if len(stack) > 0 && stack[len(stack)-1].isObject {
				stack[len(stack)-1].expectKey = true
			}
		}

		// Dopo aver consumato un valore radice completo, non devono esserci altri token.
		if len(stack) == 0 {
			return checkTrailing()
		}
	}

	if len(stack) != 0 {
		return fmt.Errorf("%w: contenitori JSON non chiusi", ErrInvalidJSON)
	}
	return nil
}

// validateNoLoneSurrogates scansiona i byte grezzi delle sole stringhe JSON per
// intercettare sequenze \uD800..\uDFFF spaiate prima che encoding/json le sostituisca
// silenziosamente con U+FFFD (RFC 8785 vieta i surrogati non accoppiati).
func validateNoLoneSurrogates(raw []byte) error {
	for i := 0; i < len(raw); i++ {
		if raw[i] != '"' {
			continue
		}
		i++ // entra nella stringa JSON
		closed := false
		for i < len(raw) {
			c := raw[i]
			if c == '"' {
				closed = true
				break
			}
			if c != '\\' {
				i++
				continue
			}
			if i+1 >= len(raw) {
				return fmt.Errorf("%w: sequenza di escape troncata all'offset %d", ErrInvalidJSON, i)
			}
			// Avanzare di 2 byte gestisce correttamente \\, \", \n, ecc., evitando
			// falsi positivi come "\\uD800" (barra rovesciata escaped + testo).
			if raw[i+1] != 'u' {
				i += 2
				continue
			}
			if i+6 > len(raw) {
				return fmt.Errorf("%w: escape \\u troncato all'offset %d", ErrInvalidJSON, i)
			}
			u1, ok := parseHex4(raw[i+2 : i+6])
			if !ok {
				return fmt.Errorf("%w: cifra esadecimale \\u non valida all'offset %d", ErrInvalidJSON, i)
			}
			switch {
			case u1 >= 0xD800 && u1 <= 0xDBFF:
				// High surrogate: valido solo se seguito subito da un low surrogate \uDC00..\uDFFF.
				if i+12 > len(raw) || raw[i+6] != '\\' || raw[i+7] != 'u' {
					return fmt.Errorf("%w: high surrogate spaiato \\u%04X all'offset %d", ErrInvalidSurrogate, u1, i)
				}
				u2, ok := parseHex4(raw[i+8 : i+12])
				if !ok || u2 < 0xDC00 || u2 > 0xDFFF {
					return fmt.Errorf("%w: low surrogate mancante/non valido dopo \\u%04X all'offset %d", ErrInvalidSurrogate, u1, i)
				}
				i += 12
			case u1 >= 0xDC00 && u1 <= 0xDFFF:
				// Low surrogate senza high surrogate precedente.
				return fmt.Errorf("%w: low surrogate spaiato \\u%04X all'offset %d", ErrInvalidSurrogate, u1, i)
			default:
				i += 6
			}
		}
		if !closed {
			return fmt.Errorf("%w: stringa JSON non terminata", ErrInvalidJSON)
		}
	}
	return nil
}

func validateJSONNumber(num json.Number, strictIJSON bool) error {
	s := string(num)
	f, err := strconv.ParseFloat(s, 64)
	if err != nil {
		if errors.Is(err, strconv.ErrRange) && math.IsInf(f, 0) {
			return fmt.Errorf("%w: overflow IEEE-754 (%q)", ErrUnsafeJSONNumber, s)
		}
		if !errors.Is(err, strconv.ErrRange) {
			return fmt.Errorf("%w: numero non interpretabile (%q): %v", ErrUnsafeJSONNumber, s, err)
		}
		// Underflow a zero su numeri estremamente piccoli: tollerato da IEEE-754/JCS.
	}
	if math.IsInf(f, 0) || math.IsNaN(f) {
		return fmt.Errorf("%w: valore non finito (%q)", ErrUnsafeJSONNumber, s)
	}
	if strictIJSON && !strings.ContainsAny(s, ".eE") {
		n, err := strconv.ParseInt(s, 10, 64)
		if err != nil || n > maxSafeJSONInt || n < -maxSafeJSONInt {
			return fmt.Errorf("%w: intero fuori dal range sicuro IEEE-754 ±(2^53-1) (%q)", ErrUnsafeJSONNumber, s)
		}
	}
	return nil
}

func marshalSchema(v any) (json.RawMessage, error) {
	if raw, ok := v.(json.RawMessage); ok {
		return json.RawMessage(slices.Clone(raw)), nil
	}
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(v); err != nil {
		return nil, fmt.Errorf("marshal schema: %w", err)
	}
	return json.RawMessage(bytes.TrimSuffix(buf.Bytes(), []byte{'\n'})), nil
}

func parseHex4(b []byte) (uint16, bool) {
	if len(b) != 4 {
		return 0, false
	}
	var val uint16
	for _, c := range b {
		val <<= 4
		switch {
		case c >= '0' && c <= '9':
			val |= uint16(c - '0')
		case c >= 'a' && c <= 'f':
			val |= uint16(c-'a') + 10
		case c >= 'A' && c <= 'F':
			val |= uint16(c-'A') + 10
		default:
			return 0, false
		}
	}
	return val, true
}

func firstNonSpaceByte(b []byte) byte {
	for _, c := range b {
		if c != ' ' && c != '\t' && c != '\r' && c != '\n' {
			return c
		}
	}
	return 0
}
