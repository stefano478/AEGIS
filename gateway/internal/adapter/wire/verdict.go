package wire

import "github.com/stefano478/AEGIS/gateway/internal/domain"

// Verdict è il verdetto del contratto §2.3 nella direzione gateway -> evaluator
// (corpo di POST /v1/evaluate).
type Verdict struct {
	Label string  `json:"label"`
	Score float64 `json:"score"`
	// Sempre un array, mai null: il Rego richiede is_array.
	ReasonCodes []string `json:"reason_codes"`
	// Puntatore perché il contratto vuole null (non "") per il verdetto sintetico
	// del gateway (§4.3), che non ha una versione del detector.
	DetectorVersion *string `json:"detector_version"`
}

// VerdictFromDomain traduce un domain.Verdict nel formato del filo.
func VerdictFromDomain(v domain.Verdict) Verdict {
	codes := make([]string, len(v.Reasons)) // make(..., 0) e non nil: si serializza come []
	copy(codes, v.Reasons)

	var version *string
	if v.DetectorVersion != "" {
		s := v.DetectorVersion
		version = &s
	}
	return Verdict{
		Label:           v.Label.String(),
		Score:           v.Score,
		ReasonCodes:     codes,
		DetectorVersion: version,
	}
}
