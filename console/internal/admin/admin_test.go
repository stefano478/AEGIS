package admin

import (
	"context"
	"errors"
	"strings"
	"testing"
)

func TestAuditReadDoesNotInventMissingData(t *testing.T) {
	good := []byte("{\"timestamp\":\"2026-01-03T00:00:00Z\",\"event_type\":\"call_denied\",\"tool\":\"demo\",\"decision\":\"DENY\"}\n")
	events, err := Events(Archive{Data: good}, Gateway)
	if err != nil || len(events) != 1 || events[0].Decision != "DENY" || events[0].ID != "" || events[0].Verdict != nil {
		t.Fatalf("esito inatteso %v %v", events, err)
	}
	for _, data := range [][]byte{nil, good[:len(good)-1], []byte("{invalid}\n")} {
		if got, err := Events(Archive{Data: data}, Gateway); err == nil || len(got) > 0 {
			t.Fatalf("archivio incompleto accettato: %v %v", got, err)
		}
	}
	evaluator := []byte(`{"format_version":1,"sequence":1,"event":{"timestamp":"2026-01-03T00:00:00Z","event_id":"ev","event_type":"tool.decision","tool_id":"demo","decision":"DENY","verdict":{"label":"UNKNOWN","score":0,"reason_codes":["DETECTOR_DOWN"]}}}` + "\n")
	events, err = Events(Archive{Data: evaluator}, Evaluator)
	if err != nil || len(events) != 1 || events[0].Verdict.Label != "UNKNOWN" || *events[0].Verdict.Score != 0 {
		t.Fatalf("verdetto inatteso: %v %v", events, err)
	}
}

func TestQuarantineEmptyAndInvalidCLIOutput(t *testing.T) {
	data := []byte(`{"listing":"no approval requests\n","details":{}}`)
	rows, err := Approvals(Archive{Data: data})
	if len(rows) != 0 || err != nil {
		t.Fatalf("elenco inatteso: %v %v", rows, err)
	}
	for _, data := range [][]byte{nil, []byte(`{"listing":"incompleto"}`)} {
		if _, err := Approvals(Archive{Data: data}); err == nil {
			t.Fatal("output incompleto accettato")
		}
	}
}

func TestAdminApprovalRequiresModeActorAndConfirmation(t *testing.T) {
	id := strings.Repeat("a", 64)
	for _, test := range []struct {
		actor     string
		confirmed bool
		calls     int
	}{
		{"", true, 0}, {"reader", false, 0}, {"reviewer", true, 2},
	} {
		a, err := New("validation", "", test.actor)
		if err != nil {
			t.Fatal(err)
		}
		calls := 0
		a.run = func(_ context.Context, _ []byte, program string, args ...string) ([]byte, error) {
			calls++
			if program != "docker" {
				t.Fatalf("programma inatteso %q", program)
			}
			if args[0] == "ps" {
				return []byte(id + "\n"), nil
			}
			if strings.Join(args, " ") != "exec "+id+" quarantine-admin --database /data/quarantine.db --audit-log /data/audit.jsonl approve approval-1 --actor=reviewer" {
				t.Fatalf("comando inatteso %v", args)
			}
			return nil, errors.New("errore CLI simulato")
		}
		_, err = a.Approve(t.Context(), "approval-1", test.confirmed)
		if err == nil || calls != test.calls {
			t.Fatalf("err=%v chiamate=%d", err, calls)
		}
	}
}

func TestVerifyUsesOriginalCLIOnExactBytes(t *testing.T) {
	a, err := New("validation", "", "")
	if err != nil {
		t.Fatal(err)
	}
	id := strings.Repeat("a", 64)
	payload := []byte("dati originali\n")
	a.run = func(_ context.Context, input []byte, _ string, args ...string) ([]byte, error) {
		if args[0] == "ps" {
			return []byte(id), nil
		}
		if string(input) != string(payload) || args[len(args)-1] != "verify" {
			t.Fatalf("verificatore o byte inattesi: %q", input)
		}
		return nil, errors.New("invalid: event_hash mismatch")
	}
	if _, err := a.Verify(t.Context(), Archive{Data: payload}); err == nil {
		t.Fatal("errore del verificatore ignorato")
	}
}

func TestSafeTerminalData(t *testing.T) {
	input := "tool\x1b[31m\u009b\u202e[red]\nnext"
	clean := Cell(input)
	if !strings.Contains(clean, "[red]") || strings.ContainsAny(clean, "\x1b\u009b\u202e\n") {
		t.Fatalf("testo non neutralizzato %q", clean)
	}
}
