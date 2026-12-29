package admin

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"
	"unicode"
)

const Gateway = "Gateway"
const Evaluator = "Evaluator"

type Verdict struct {
	Label   string   `json:"label"`
	Score   *float64 `json:"score"`
	Reasons []string `json:"reason_codes"`
}

type Event struct {
	Source              string    `json:"-"`
	Time                time.Time `json:"timestamp"`
	Type                string    `json:"event_type"`
	ID                  string    `json:"event_id"`
	Request             string    `json:"request_id"`
	PolicyEvent         string    `json:"policy_audit_event_id"`
	PolicyID            string    `json:"policy_id"`
	PolicyVersion       string    `json:"policy_version"`
	Fingerprint         string    `json:"fingerprint"`
	ExpectedFingerprint string    `json:"expected_fingerprint"`
	ObservedFingerprint string    `json:"observed_fingerprint"`
	ErrorCode           string    `json:"error_code"`
	Error               string    `json:"error"`
	ApprovalID          string    `json:"approval_id"`
	GatewayTool         string    `json:"tool"`
	EvaluatorTool       string    `json:"tool_id"`
	Backend             string    `json:"backend"`
	Server              string    `json:"server_id"`
	Decision            string    `json:"decision"`
	Reason              string    `json:"reason"`
	Client              string    `json:"client_name"`
	ClientVersion       string    `json:"client_version"`
	Verdict             *Verdict  `json:"verdict"`
	Detail              string    `json:"-"`
}

func (e Event) Tool() string {
	if e.Source == Gateway {
		return e.GatewayTool
	}
	return e.EvaluatorTool
}

func (e Event) Key() string {
	if e.ID != "" {
		return e.ID
	}
	return e.Request
}

func Events(a Archive, source string) ([]Event, error) {
	switch {
	case a.Error != "":
		return nil, errors.New(a.Error)
	case a.Data == nil:
		return nil, errors.New("archivio mancante")
	case len(a.Data) > maxLog:
		return nil, errors.New("archivio oltre il limite")
	case len(a.Data) > 0 && a.Data[len(a.Data)-1] != '\n':
		return nil, errors.New("ultima riga incompleta")
	}
	var events []Event
	for i, line := range bytes.Split(bytes.TrimSuffix(a.Data, []byte("\n")), []byte("\n")) {
		if len(a.Data) == 0 {
			break
		}
		var event Event
		payload := line
		if source == Evaluator {
			var envelope struct {
				Version  int             `json:"format_version"`
				Sequence int             `json:"sequence"`
				Event    json.RawMessage `json:"event"`
			}
			if err := json.Unmarshal(line, &envelope); err != nil || envelope.Version != 1 || envelope.Sequence < 1 {
				return nil, fmt.Errorf("record Evaluator non valido alla riga %d", i+1)
			}
			payload = envelope.Event
		}
		if err := json.Unmarshal(payload, &event); err != nil || event.Time.IsZero() || event.Type == "" ||
			(source == Evaluator && event.ID == "") {
			return nil, fmt.Errorf("evento non valido alla riga %d", i+1)
		}
		var jsonText bytes.Buffer
		if err := json.Indent(&jsonText, line, "", "  "); err != nil {
			return nil, err
		}
		event.Source = source
		event.Detail = Text(jsonText.String())
		events = append(events, event)
	}
	return events, nil
}

func SortEvents(events []Event) {
	slices.SortStableFunc(events, func(a, b Event) int { return b.Time.Compare(a.Time) })
}

type Approval struct{ ID, Status, Server, Tool, Fingerprint, Detail string }

func Approvals(a Archive) ([]Approval, error) {
	if a.Error != "" {
		return nil, errors.New(a.Error)
	}
	if a.Data == nil {
		return nil, errors.New("quarantena mancante")
	}
	var payload struct {
		Listing string            `json:"listing"`
		Details map[string]string `json:"details"`
	}
	if err := json.Unmarshal(a.Data, &payload); err != nil {
		return nil, err
	}
	if strings.TrimSpace(payload.Listing) == "no approval requests" {
		return nil, nil
	}
	var rows []Approval
	for _, line := range strings.Split(strings.TrimSuffix(payload.Listing, "\n"), "\n") {
		fields := strings.Split(line, "\t")
		if len(fields) != 5 || !identifier.MatchString(fields[0]) || payload.Details[fields[0]] == "" ||
			(fields[1] != "pending" && fields[1] != "active") {
			return nil, errors.New("output quarantine-admin incompleto o non valido")
		}
		rows = append(rows, Approval{fields[0], fields[1], fields[2], fields[3], fields[4], Text(payload.Details[fields[0]])})
	}
	return rows, nil
}

// Text replaces terminal controls and Unicode format characters in plain text.
func Text(value string) string {
	var out strings.Builder
	for _, r := range value {
		if r != '\n' && (unicode.IsControl(r) || unicode.Is(unicode.Cf, r) || r == '\u2028' || r == '\u2029') {
			fmt.Fprintf(&out, "\\u{%04x}", r)
		} else {
			out.WriteRune(r)
		}
	}
	return out.String()
}

func Cell(value string) string {
	return strings.ReplaceAll(Text(value), "\n", `\n`)
}
