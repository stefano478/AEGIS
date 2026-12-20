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

// PolicyOutcome è ciò che la policy restituisce al gateway: decisione + dati di tracciabilità
// Il gateway non interpreta le approvazioni: ApprovalID e AuditEventID servono solo a collegare i propri log
// all'audit di di Python
type PolicyOutcome struct {
	Decision       Decision // lo zero value è Deny: un outcome vuoto non autorizza nulla
	PolicyID       string
	PolicyVersion  string
	Fingerprint    Fingerprint // quello calcolato dall'evaluator
	ApprovalID     string      // vuoto se assente
	ApprovalStatus string      // "pending", "active" o vuoto
	AuditEventID   string
}

// String rende leggibili i log (altrimenti slog stampa un intero).
func (d Decision) String() string {
	switch d {
	case Allow:
		return "ALLOW"
	case Quarantine:
		return "QUARANTINE"
	default:
		return "DENY"
	}
}

// UnknownVerdict è il verdetto che il gateway fabbrica quando non riesce a ottenerne uno
// dal detector: label sconosciuta, score 0, nessuna versione (sul filo diventa null).
func UnknownVerdict(reason string) Verdict {
	return Verdict{Label: LabelUnknown, Score: 0, Reasons: []string{reason}}
}

// Questa funzione garantisce che un tool contrassegnato con una decisione può effettivamente passare
func (d Decision) Exposable() bool {
	return d == Allow
}
