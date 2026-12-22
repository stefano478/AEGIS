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
	"crypto/sha256"
	"encoding/hex"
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
	ErrNilCanonicalizer   = errors.New("canonicalizzatore RFC 8785 (JCS) nil")
)

// Tool è la rappresentazione ridotta e fidata dello schema di un tool MCP
// (corrisponde a domain.Tool): contiene esclusivamente i 5 campi SDK ammessi
// dalla decisione di Strip su Q1, più Backend come namespace di provenienza.
//
// NOTA ARCHITETTURALE:
// quando si collega al modulo principale, sostituisci questo tipo con il tuo
// internal/domain.Tool (oppure esegui il mapping diretto 1-a-1).
//
// Perché _meta, annotations e icons NON sono presenti:
//   - _meta: campo libero non ispezionato dal detector né coperto dal fingerprint
//     (vettore diretto di prompt injection cieca o esfiltrazione metadati).
//   - annotations: secondo la doc di mcp.Tool (v1.9.1), l'ordine di precedenza del
//     nome mostrato è title -> annotations.title -> name. Se un backend omette title,
//     può iniettare testo arbitrario dentro annotations.title; inoltre lo spike Q1 ha
//     confermato la presenza dei hint booleani di default (idempotentHint/readOnlyHint).
//   - icons: mcp.Icon.Source accetta URL HTTP/HTTPS (tracking/SSRF lato host) oppure
//     data URI base64 inclusi SVG scalabili (payload opachi e ingombranti).
type Tool struct {
	Backend      string
	Name         string
	Title        string
	Description  string
	InputSchema  json.RawMessage
	OutputSchema json.RawMessage
}

// fingerprintInput definisce il payload esatto su cui si calcola il digest SHA-256
// dopo canonicalizzazione RFC 8785 (JCS).
//
// Scelte di contratto critiche (da verificare contro il test vector di Rinaldi):
//   - chiavi rigorosamente in snake_case;
//   - ASSENZA intenzionale di omitempty: campi presenti in modo deterministico
//     (es. output_schema: null invece di chiave assente) per evitare ambiguità
//     di serializzazione tra Go e Python;
//   - verifica con Rinaldi se il campo "backend" partecipa o meno al test vector
//     ufficiale e se title/description assenti devono essere "" oppure null.
type fingerprintInput struct {
	Backend      string          `json:"backend"`
	Name         string          `json:"name"`
	Title        string          `json:"title"`
	Description  string          `json:"description"`
	InputSchema  json.RawMessage `json:"input_schema"`
	OutputSchema json.RawMessage `json:"output_schema"`
}

// Canonicalizer astrae l'adapter esterno conforme a RFC 8785 (JSON Canonicalization
// Scheme, JCS). Mantenere un'interfaccia evita di vincolare il mapper a una specifica
// libreria terza e permette test deterministici con mock/test vector.
type Canonicalizer interface {
	Canonicalize(raw json.RawMessage) ([]byte, error)
}

// JSONLimits parametrizza i controlli anti-DoS e di interoperabilità JSON applicati
// prima del fingerprinting e della propagazione verso i moduli Python.
type JSONLimits struct {
	MaxBytes  int
	MaxDepth  int
	MaxTokens int
	// StrictIJSONNumbers, se true, rifiuta interi oltre ±(2^53-1) oltre agli overflow
	// IEEE-754 (es. 1e400), in linea con RFC 8785 §3.2.2.3 e I-JSON (RFC 7493).
	StrictIJSONNumbers bool
}

// DefaultJSONLimits restituisce soglie conservative adatte agli schemi MCP reali.
func DefaultJSONLimits() JSONLimits {
	return JSONLimits{
		MaxBytes:           defaultMaxJSONBytes,
		MaxDepth:           defaultMaxJSONDepth,
		MaxTokens:          defaultMaxJSONTokens,
		StrictIJSONNumbers: true,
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
func FromSDK(backend string, raw *mcp.Tool, limits JSONLimits) (Tool, error) {
	if strings.TrimSpace(backend) == "" {
		return Tool{}, ErrEmptyBackend
	}
	if raw == nil {
		return Tool{}, ErrNilTool
	}
	if strings.TrimSpace(raw.Name) == "" {
		return Tool{}, ErrEmptyToolName
	}
	if !utf8.ValidString(backend) || !utf8.ValidString(raw.Name) ||
		!utf8.ValidString(raw.Title) || !utf8.ValidString(raw.Description) {
		return Tool{}, ErrInvalidUTF8
	}
	if raw.InputSchema == nil {
		return Tool{}, ErrMissingInputSchema
	}

	limits = limits.withDefaults()

	inputRaw, err := marshalSchema(raw.InputSchema)
	if err != nil {
		return Tool{}, fmt.Errorf("inputSchema del tool %q: %w", raw.Name, err)
	}
	if err := ValidateStrictJSON(inputRaw, limits); err != nil {
		return Tool{}, fmt.Errorf("inputSchema del tool %q: %w", raw.Name, err)
	}
	if firstNonSpaceByte(inputRaw) != '{' {
		return Tool{}, fmt.Errorf("inputSchema del tool %q: %w", raw.Name, ErrSchemaNotObject)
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
			return Tool{}, fmt.Errorf("outputSchema del tool %q: %w", raw.Name, err)
		}
		if err := ValidateStrictJSON(outputRaw, limits); err != nil {
			return Tool{}, fmt.Errorf("outputSchema del tool %q: %w", raw.Name, err)
		}
		if !bytes.Equal(bytes.TrimSpace(outputRaw), nullJSON) && firstNonSpaceByte(outputRaw) != '{' {
			return Tool{}, fmt.Errorf("outputSchema del tool %q: %w", raw.Name, ErrSchemaNotObject)
		}
	}

	// Restituiamo solo i 5 campi SDK ammessi + Backend; Meta, Annotations e Icons
	// vengono scartati definitivamente in questo punto.
	return Tool{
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
func ToSDK(t Tool, limits JSONLimits) (*mcp.Tool, error) {
	if strings.TrimSpace(t.Name) == "" {
		return nil, ErrEmptyToolName
	}
	if len(bytes.TrimSpace(t.InputSchema)) == 0 {
		return nil, ErrMissingInputSchema
	}

	limits = limits.withDefaults()
	if err := ValidateStrictJSON(t.InputSchema, limits); err != nil {
		return nil, fmt.Errorf("inputSchema del tool %q: %w", t.Name, err)
	}
	if firstNonSpaceByte(t.InputSchema) != '{' {
		return nil, fmt.Errorf("inputSchema del tool %q: %w", t.Name, ErrSchemaNotObject)
	}

	out := &mcp.Tool{
		Name:        t.Name,
		Title:       t.Title,
		Description: t.Description,
		InputSchema: json.RawMessage(slices.Clone(t.InputSchema)),
	}

	trimmedOutput := bytes.TrimSpace(t.OutputSchema)
	if len(trimmedOutput) > 0 && !bytes.Equal(trimmedOutput, nullJSON) {
		if err := ValidateStrictJSON(t.OutputSchema, limits); err != nil {
			return nil, fmt.Errorf("outputSchema del tool %q: %w", t.Name, err)
		}
		if firstNonSpaceByte(t.OutputSchema) != '{' {
			return nil, fmt.Errorf("outputSchema del tool %q: %w", t.Name, ErrSchemaNotObject)
		}
		out.OutputSchema = json.RawMessage(slices.Clone(t.OutputSchema))
	}

	return out, nil
}

// ComputeFingerprint genera il fingerprint canonico nel formato "sha256:<hex>"
// applicando validazione strict, encoding senza HTML-escaping e canonicalizzazione
// esterna RFC 8785 (JCS).
//
// Nota tecnica sull'escaping HTML:
// json.Marshal di Go sostituisce di default '<', '>' e '&' con \u003c, \u003e e
// \u0026. Anche se un canonicalizzatore JCS conforme ri-norma tali sequenze, usare
// json.Encoder con SetEscapeHTML(false) garantisce coerenza immediata con gli
// output prodotti da Python (json.dumps) anche nei test di debug.
func ComputeFingerprint(t Tool, c Canonicalizer, limits JSONLimits) (string, error) {
	if c == nil {
		return "", ErrNilCanonicalizer
	}
	if strings.TrimSpace(t.Backend) == "" {
		return "", ErrEmptyBackend
	}
	if strings.TrimSpace(t.Name) == "" {
		return "", ErrEmptyToolName
	}

	limits = limits.withDefaults()

	inputSchema := t.InputSchema
	if len(bytes.TrimSpace(inputSchema)) == 0 {
		return "", ErrMissingInputSchema
	}
	outputSchema := t.OutputSchema
	if len(bytes.TrimSpace(outputSchema)) == 0 {
		outputSchema = nullJSON
	}

	payload := fingerprintInput{
		Backend:      t.Backend,
		Name:         t.Name,
		Title:        t.Title,
		Description:  t.Description,
		InputSchema:  inputSchema,
		OutputSchema: outputSchema,
	}

	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(payload); err != nil {
		return "", fmt.Errorf("serializzazione fingerprintInput: %w", err)
	}
	raw := bytes.TrimSuffix(buf.Bytes(), []byte{'\n'})

	// Applichiamo i limiti anche sul documento composito prima di passarlo all'adapter JCS.
	if err := ValidateStrictJSON(raw, limits); err != nil {
		return "", fmt.Errorf("validazione payload fingerprint: %w", err)
	}

	canonical, err := c.Canonicalize(raw)
	if err != nil {
		return "", fmt.Errorf("canonicalizzazione RFC 8785 fallita: %w", err)
	}

	sum := sha256.Sum256(canonical)
	return "sha256:" + hex.EncodeToString(sum[:]), nil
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
			if extra, err := dec.Token(); !errors.Is(err, io.EOF) {
				if err != nil {
					return fmt.Errorf("%w: token finale non valido: %v", ErrInvalidJSON, err)
				}
				return fmt.Errorf("%w: dati residui dopo la radice JSON (%T)", ErrInvalidJSON, extra)
			}
			break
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
