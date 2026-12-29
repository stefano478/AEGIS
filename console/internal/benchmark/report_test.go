package benchmark

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

const sample = `{
  "timestamp_utc":"2026-03-01T10:12:34+00:00",
  "gateway_url":"http://example.test/mcp","dataset_path":"/data/dataset.json",
  "detection":{"dataset_total":3,"confusion_matrix":{"TP":1,"TN":1,"FP":1,"FN":0},
  "metrics":{"fpr_overall":0.5,"tpr_attack_block_rate":1,"precision":0.5,"f1_score":0.6667},
  "per_tool_results":[{"id":"a","tool_id":"sample","expected_label":"MALICIOUS"}]},
  "latency":{"cold_tools_list_ms":220,"warm_tools_list":{"count":0,"mean_ms":0,"samples_ms":[]}}
}`

func fixture(t *testing.T, content string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "results.json")
	if err := os.WriteFile(path, []byte(content), 0600); err != nil {
		t.Fatal(err)
	}
	return path
}

func TestReadHarnessFormat(t *testing.T) {
	r, err := Read(fixture(t, sample), false)
	if err != nil {
		t.Fatal(err)
	}
	rates := r.Rates()
	if *rates[0].Value != 2.0/3.0 || *rates[4].Value != 0.5 || rates[5].Value != nil || r.Flow != nil {
		t.Fatalf("valori importati inattesi: %+v", rates)
	}
	if RateWithSamples(r.Latency.Warm.Mean, r.Latency.Warm.Count) != nil {
		t.Fatal("media mostrata senza campioni")
	}
}

func TestReadIncompleteOrInvalid(t *testing.T) {
	for _, content := range []string{"{", "null", "{}", `{"timestamp_utc":"2026-03-01T12:00:00Z","detection":{}}`,
		strings.Replace(sample, `"dataset_total":3`, `"dataset_total":4`, 1),
		strings.Replace(sample, `"fpr_overall":0.5`, `"fpr_overall":1.1`, 1),
	} {
		if _, err := Read(fixture(t, content), false); err == nil {
			t.Fatalf("accettato report non valido: %s", content)
		}
	}
	if _, err := Read(filepath.Join(t.TempDir(), "mancante.json"), false); !os.IsNotExist(err) {
		t.Fatalf("errore file mancante: %v", err)
	}
}

func TestZeroDenominatorsAndPartialMeasurements(t *testing.T) {
	path := fixture(t, `{"timestamp_utc":"2026-03-01T12:00:00Z","detection":{"dataset_total":0,
	  "confusion_matrix":{"TP":0,"TN":0,"FP":0,"FN":0},
	  "metrics":{"f1_score":0,"precision":0,"tpr_attack_block_rate":0,"fpr_overall":0,"fpr_hard_negatives":0,"hard_negatives_total":0}}}`)
	r, err := Read(path, false)
	if err != nil {
		t.Fatal(err)
	}
	for _, rate := range r.Rates() {
		if rate.Value != nil || rate.Note == "" {
			t.Fatalf("valore con denominatore nullo: %+v", rate)
		}
	}
	p, err := Read(fixture(t, `{"timestamp_utc":"2026-03-01T12:00:00Z","detection":{"dataset_total":12}}`), false)
	if err != nil || p.Rates()[0].Value != nil || p.Detection.Confusion != nil {
		t.Fatalf("dati parziali: %+v %v", p, err)
	}
}

func TestCompareMetadata(t *testing.T) {
	base, err := Read(fixture(t, sample), false)
	if err != nil {
		t.Fatal(err)
	}
	other := strings.ReplaceAll(sample, "example.test", "other.test")
	other = strings.ReplaceAll(other, "/data/dataset.json", "/other/dataset.json")
	current, err := Read(fixture(t, other), false)
	if err != nil {
		t.Fatal(err)
	}
	notes := strings.Join(Differences(base, current), " ")
	for _, want := range []string{"Percorsi dataset differenti", "Endpoint Gateway differenti", "Hardware"} {
		if !strings.Contains(notes, want) {
			t.Fatalf("manca %q in %q", want, notes)
		}
	}
}

func TestExistingValidationBundle(t *testing.T) {
	path := os.Getenv("AEGIS_TEST_BENCHMARK")
	if path == "" {
		t.Skip("opzionale: export reale della validazione finale")
	}
	r, err := Read(path, true)
	if err != nil || r.Evidence == nil {
		t.Fatalf("bundle reale: %v %+v", err, r)
	}
	if r.Evidence.DatasetSHA == "" || len(r.Evidence.Detection) == 0 || !r.Evidence.BackendCorroborated || r.Flow == nil {
		t.Fatalf("riscontro indipendente incompleto: %+v", r.Evidence)
	}
	count := 0
	for _, c := range r.Flow.BypassCalls {
		if r.Evidence.Corroborates(c) {
			count++
		}
	}
	if len(r.Flow.BypassCalls) == 0 || count != len(r.Flow.BypassCalls) {
		t.Fatalf("riscontri %d/%d", count, len(r.Flow.BypassCalls))
	}
}

func TestObservedRejectionAloneIsNotEvidence(t *testing.T) {
	blocked := true
	c := Call{Tool: "sample", Blocked: &blocked}
	if (*Evidence)(nil).Corroborates(c) || (&Evidence{BackendCorroborated: true}).Corroborates(c) {
		t.Fatal("rifiuto osservato presentato come riscontro indipendente")
	}
}
