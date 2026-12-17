package domain

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
)

// Con questo Fingerprint posso andare a determinare un tool in modo deterministico
type Fingerprint string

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

type canonicalTool struct {
	Backend      string `json:"backend"`
	Name         string `json:"name"`
	Title        string `json:"title"`
	Description  string `json:"description"`
	InputSchema  any    `json:"inputSchema"`
	OutputSchema any    `json:"outputSchema"`
}

// Il metodo seguente va a calcolare l'impronta canonica del tool, deve essere DETERMINISTICA
// deve essere sensibile a ogni campo ispezionato
// NOTE: Ricorda che questo tipo di sintassi (t Tool) in questo caso è il receiver, ovvero il tipo su cui può essere richiamato questo metodo
// In questo caso calcoliamo l'impronta SHA-256
func (t Tool) Fingerprint() Fingerprint {
	payload := canonicalTool{
		Backend:      t.Backend,
		Name:         t.Name,
		Title:        t.Title,
		Description:  t.Description,
		InputSchema:  t.InputSchema,
		OutputSchema: t.OutputSchema,
	}
	// In questo caso ci serviamo di json.Marshal serializza con framing esplicito dei campi
	raw, err := json.Marshal(payload)
	if err != nil {
		raw = []byte(fmt.Appendf(nil, "%s\x00%s\x00%s\x00%s\x00%#v\x00%#v",
			t.Backend, t.Name, t.Title, t.Description, t.InputSchema, t.OutputSchema))
	}
	sum := sha256.Sum256(raw)
	return Fingerprint(hex.EncodeToString(sum[:]))
}
