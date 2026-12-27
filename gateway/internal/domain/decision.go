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
	LabelSuspicious
	LabelMalicious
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

// String restituisce il nome usato dal contratto v1 (§2.3)
func (l Label) String() string {
	switch l {
	case LabelBenign:
		return "BENIGN"
	case LabelSuspicious:
		return "SUSPICIOUS"
	case LabelMalicious:
		return "MALICIOUS"
	default:
		return "UNKNOWN"
	}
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

// ParseLabel converte l'etichetta del contratto. Il confronto è esatto: il dato arriva
// da un servizio esterno, quindi niente trim né normalizzazione delle maiuscole.
// Se la stringa non è riconosciuta restituisce (LabelUnknown, false): il default è sicuro
// anche quando il chiamante ignora il secondo valore.
func ParseLabel(s string) (Label, bool) {
	switch s {
	case "BENIGN":
		return LabelBenign, true
	case "SUSPICIOUS":
		return LabelSuspicious, true
	case "MALICIOUS":
		return LabelMalicious, true
	case "UNKNOWN":
		return LabelUnknown, true
	default:
		return LabelUnknown, false
	}
}

// ParseDecision converte la decisione del contratto. Una stringa non riconosciuta
// restituisce (Deny, false): ciò che non si capisce non si autorizza.
func ParseDecision(s string) (Decision, bool) {
	switch s {
	case "ALLOW":
		return Allow, true
	case "QUARANTINE":
		return Quarantine, true
	case "DENY":
		return Deny, true
	default:
		return Deny, false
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
