// Package wire contiene i tipi del formato sul filo (contratto v1 §2) condivisi dagli
// adapter HTTP. Descrive solo la forma dei dati: non dipende da net/http.
package wire

import "github.com/stefano478/AEGIS/gateway/internal/domain"

// SchemaVersion è la versione del contratto parlata da questo gateway. Compare in ogni
// richiesta e viene pretesa in ogni risposta.
const SchemaVersion = 1

// Descriptor è il descrittore del contratto §2.1.
//
// Nessun campo ha "omitempty": le sei chiavi devono comparire SEMPRE. Il Detection usa
// extra="forbid" e campi obbligatori, quindi una chiave mancante o in più produce un 400.
// Un valore nil in InputSchema/OutputSchema viene serializzato come null, come prevede il
// contratto per lo schema assente.
type Descriptor struct {
	ServerID     string `json:"server_id"`
	ToolID       string `json:"tool_id"`
	Title        string `json:"title"`
	Description  string `json:"description"`
	InputSchema  any    `json:"input_schema"`
	OutputSchema any    `json:"output_schema"`
}

// DescriptorFromTool applica la mappatura del contratto §11:
// Tool.Backend -> server_id e Tool.Name -> tool_id. È l'unico punto in cui il vocabolario
// del dominio (Backend/Name) si traduce in quello del filo (server_id/tool_id).
func DescriptorFromTool(t domain.Tool) Descriptor {
	return Descriptor{
		ServerID:     t.Backend,
		ToolID:       t.Name,
		Title:        t.Title,
		Description:  t.Description,
		InputSchema:  t.InputSchema,
		OutputSchema: t.OutputSchema,
	}
}
