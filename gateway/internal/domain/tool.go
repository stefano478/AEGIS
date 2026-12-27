package domain

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math/big"
	"strings"
	"unicode/utf8"

	"github.com/gowebpki/jcs"
)

// Con questo Fingerprint posso andare a determinare un tool in modo deterministico
type Fingerprint string

var ErrFingerprint = errors.New("domain: Fingerprint not computable")

// Tool è il descrittore di un tool, con i vari campi che il modello può leggere, post creazione
// non può essere modificato
type Tool struct {
	Backend      string // backend di provenienza
	Name         string
	Title        string
	Description  string
	InputSchema  any //TODO: Questo diventerà un tipo concreto dopo aver capito cosa arriva dall'SDK
	OutputSchema any
}

// wireTool usa i nomi del contratto §2.1. JCS ordina le chiavi, l'ordine qui è irrilevante.
type wireTool struct {
	ServerID     string `json:"server_id"`
	ToolID       string `json:"tool_id"`
	Title        string `json:"title"`
	Description  string `json:"description"`
	InputSchema  any    `json:"input_schema"`
	OutputSchema any    `json:"output_schema"`
}

// 2^53 - 1: oltre questo limite JCS non è affidabile e il Python rifiuta.
var maxSafeInt = big.NewInt(1<<53 - 1)

func (t Tool) Fingerprint() (Fingerprint, error) {
	for _, s := range []string{t.Backend, t.Name, t.Title, t.Description} {
		if !utf8.ValidString(s) { // Marshal sostituirebbe in silenzio con U+FFFD
			return "", fmt.Errorf("%w: invalid UTF-8", ErrFingerprint)
		}
	}
	raw, err := json.Marshal(wireTool{
		ServerID: t.Backend, ToolID: t.Name, Title: t.Title, Description: t.Description,
		InputSchema: t.InputSchema, OutputSchema: t.OutputSchema,
	})
	if err != nil {
		return "", fmt.Errorf("%w: marshal: %v", ErrFingerprint, err)
	}
	if err := checkSafeIntegers(raw); err != nil {
		return "", fmt.Errorf("%w: %v", ErrFingerprint, err)
	}
	// Transform riscrive il JSON in forma canonica RFC 8785 (anche < > & non escapati).
	canon, err := jcs.Transform(raw)
	if err != nil {
		return "", fmt.Errorf("%w: jcs: %v", ErrFingerprint, err)
	}
	sum := sha256.Sum256(canon)
	return Fingerprint("sha256:" + hex.EncodeToString(sum[:])), nil
}

// checkSafeIntegers rifiuta i letterali interi con |n| > 2^53-1.
func checkSafeIntegers(raw []byte) error {
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	for {
		tok, err := dec.Token()
		if err == io.EOF {
			return nil
		}
		if err != nil {
			return err
		}
		n, ok := tok.(json.Number)
		if !ok || strings.ContainsAny(string(n), ".eE") {
			continue
		}
		v, ok := new(big.Int).SetString(string(n), 10)
		if !ok || new(big.Int).Abs(v).Cmp(maxSafeInt) > 0 {
			return fmt.Errorf("integer %s outside safe range", n)
		}
	}
}
