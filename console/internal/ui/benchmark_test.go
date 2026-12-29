package ui

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/gdamore/tcell/v2"
	"github.com/stefano478/AEGIS/console/internal/benchmark"
)

func TestBenchmarkComparisonDeltas(t *testing.T) {
	value := func(v float64) *float64 { return &v }
	base := &benchmark.Report{Detection: &benchmark.Detection{Metrics: &benchmark.Metrics{Precision: value(0.5)}}}
	newer := &benchmark.Report{Detection: &benchmark.Detection{Metrics: &benchmark.Metrics{Precision: value(0.75)}}}
	_, rows := comparisonRows(newer, base)
	if got := rows[1].cells[3]; got != "+25.00 pp" {
		t.Fatalf("delta %q", got)
	}
	if got := rows[0].cells[3]; got != noData {
		t.Fatalf("accuracy inventata: %q", got)
	}
}

func TestBenchmarkRenderingAndResize(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "results.json")
	data := []byte(`{"timestamp_utc":"2026-03-01T12:00:00Z","dataset_path":"/fixture/dataset.json",
	"detection":{"dataset_total":2,"confusion_matrix":{"TP":1,"TN":1,"FP":0,"FN":0},
	"metrics":{"tpr_attack_block_rate":1,"precision":1,"fpr_overall":0,"f1_score":1}}}`)
	if err := os.WriteFile(path, data, 0600); err != nil {
		t.Fatal(err)
	}
	baseline := filepath.Join(dir, "baseline", "results.json")
	if err := os.Mkdir(filepath.Dir(baseline), 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(baseline, data, 0600); err != nil {
		t.Fatal(err)
	}
	screen, expect := runTestConsole(t, "http://127.0.0.1:1", func(c *Console) { c.SetBenchmark(dir, path, "", false) })
	expect("Ultimo benchmark importato", "Accuracy 100.00%")
	screen.InjectKey(tcell.KeyRune, '6', tcell.ModNone)
	expect("Metrica Flow A", "100.00%", "██████████")
	key := func(key tcell.Key) { screen.InjectKey(key, 0, tcell.ModNone) }
	key(tcell.KeyTab)
	key(tcell.KeyTab)
	key(tcell.KeyEnter)
	expect("baseline/results.json")
	key(tcell.KeyDown)
	key(tcell.KeyEnter)
	expect("baseline/results.json", "Metrica Flow A")
	key(tcell.KeyTab)
	key(tcell.KeyTab)
	for range 6 {
		screen.InjectKey(tcell.KeyRune, ']', tcell.ModNone)
	}
	expect("Confronto", "+0.00 pp")
	resizeTestScreen(t, screen, 48, 14)
	expect("Confronto", "Baseline", "F5 Aggiorna")
	if err := os.WriteFile(path, []byte("{"), 0600); err != nil {
		t.Fatal(err)
	}
	screen.InjectKey(tcell.KeyF5, 0, tcell.ModNone)
	expect("JSON non valido")
	resizeTestScreen(t, screen, 100, 24)
	screen.InjectKey(tcell.KeyRune, '1', tcell.ModNone)
	expect("Stato del Gateway", "Ultimo benchmark importato", "Accuracy 100.00%")
}

func TestConfusionGridOrientation(t *testing.T) {
	tp, tn, fp, fn := 11, 12, 3, 4
	lines := strings.Split(confusionGrid(&benchmark.Confusion{TP: &tp, TN: &tn, FP: &fp, FN: &fn}), "\n")
	if !strings.Contains(lines[3], "TP 11") || !strings.Contains(lines[3], "FN 4") ||
		!strings.Contains(lines[5], "FP 3") || !strings.Contains(lines[5], "TN 12") {
		t.Fatalf("celle della matrice inattese: %v", lines)
	}
}
