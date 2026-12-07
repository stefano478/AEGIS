package domain

// VERDICT: è l'esito del detector, NON È UNA DECISIONE
type Verdict struct {
	Label           Label
	Score           float64
	Reasons         []string
	DetectorVersion string //entra nella chiave di version
}

type Label int

const (
	LabelUnknown Label = iota // questo valore indica non classificato
	LabelBenign
	LabelSuspiscious
	LabelMaliscious
)

// DECISION: questa è l'effettiva decisione della policy, qual è il destino del tool
type Decision int

const (
	Deny Decision = iota
	Quarantine
	Allow
)

// Questa funzione garantisce che un tool contrassegnato con una decisione può effettivamente passare
func (d Decision) Exposable() bool {
	return d == Allow
}
