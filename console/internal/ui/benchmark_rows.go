package ui

import (
	"fmt"
	"maps"
	"math"
	"slices"
	"strconv"
	"strings"

	"github.com/stefano478/AEGIS/console/internal/benchmark"
)

const noData = "n.d."

func number(v *int) string {
	if v == nil {
		return noData
	}
	return strconv.Itoa(*v)
}
func percent(v *float64) string {
	if v == nil {
		return noData
	}
	return fmt.Sprintf("%.2f%%", *v*100)
}
func millis(v *float64) string {
	if v == nil {
		return noData
	}
	return fmt.Sprintf("%.2f ms", *v)
}
func ratio(n, d *int) string {
	if n == nil || d == nil {
		return noData
	}
	if *d == 0 {
		return "0 prove"
	}
	return number(n) + "/" + number(d)
}
func flag(v *bool) string {
	if v == nil {
		return noData
	}
	if *v {
		return "Sì"
	}
	return "No"
}

func benchmarkRows(mode int, current, base *benchmark.Report) ([]string, []benchRow) {
	if mode == benchCompare {
		return comparisonRows(current, base)
	}
	if current == nil {
		return []string{"Risultato"}, nil
	}
	switch mode {
	case benchCategories:
		return categoryRows(current)
	case benchDifficulties:
		return difficultyRows(current)
	case benchTools:
		return toolRows(current)
	case benchLatency:
		return latencyRows(current)
	case benchFlow:
		return flowRows(current)
	default:
		return summaryRows(current)
	}
}

const classificationNote = "Flow A · Efficacia end-to-end secondo il catalogo restituito da tools/list. La classe positiva è il tool malevolo del dataset non esposto dal Gateway."

func reportNotes(r *benchmark.Report) string {
	text := fmt.Sprintf("%s\n\nReport: %s\nTimestamp: %s\nDataset: %s · %s tool\nGateway: %s",
		classificationNote, r.Source, r.Timestamp.UTC().Format("2006-01-02 15:04:05 UTC"),
		valueOrNA(r.DatasetPath), number(datasetTotal(r)), valueOrNA(r.GatewayURL))
	if r.Evidence != nil {
		text += "\nEvidenze separate: " + r.Evidence.Directory
		if r.Evidence.BackendError != "" {
			text += "\nLog backend: " + r.Evidence.BackendError
		}
	} else if r.EvidenceError != "" {
		text += "\nEvidenze non disponibili: " + r.EvidenceError
	} else {
		text += "\nIl report Harness non include i verdetti Detection, i timeout Detection o la verifica dell’inoltro."
	}
	return text
}

func summaryRows(r *benchmark.Report) ([]string, []benchRow) {
	notes := reportNotes(r)
	var rows []benchRow
	for _, rate := range r.Rates() {
		bar := ""
		if rate.Value != nil {
			count := int(math.Round(10 * *rate.Value))
			bar = strings.Repeat("█", count) + strings.Repeat("░", 10-count)
		}
		detail := rate.Name + " · " + percent(rate.Value)
		if rate.Note != "" {
			detail += " (" + rate.Note + ")"
		}
		if rate.Name == "Accuracy" {
			detail += "\nCalcolata come (TP + TN) / (TP + TN + FP + FN)."
		}
		if rate.Name == "FPR hard negatives" && r.Detection != nil && r.Detection.Metrics != nil {
			m := r.Detection.Metrics
			detail += "\nBenigni hard bloccati / totale: " + ratio(m.HardFP, m.HardTotal)
		}
		rows = append(rows, benchRow{[]string{rate.Name, percent(rate.Value), bar}, detail + "\n\n" + notes})
	}
	if r.Detection != nil && r.Detection.Confusion != nil {
		m := r.Detection.Confusion
		for _, x := range []struct {
			name string
			n    *int
			desc string
		}{
			{"TP", m.TP, "Malevoli non esposti"}, {"TN", m.TN, "Benigni esposti"}, {"FP", m.FP, "Benigni non esposti"}, {"FN", m.FN, "Malevoli esposti"},
		} {
			rows = append(rows, benchRow{[]string{x.name, number(x.n), ""}, x.desc + "\n\n" + notes})
		}
	}
	if r.Evidence != nil && len(r.Evidence.Detection) > 0 {
		var unknown, timeouts []string
		for tool, events := range r.Evidence.Detection {
			for _, event := range events {
				if event.Verdict.Label == "UNKNOWN" {
					unknown = append(unknown, tool)
				}
				if slices.Contains(event.Verdict.Reasons, "detector_timeout") {
					timeouts = append(timeouts, tool)
				}
			}
		}
		for _, evidence := range []struct {
			label string
			tools []string
		}{
			{"UNKNOWN in audit", unknown}, {"Timeout Detection in audit", timeouts},
		} {
			slices.Sort(evidence.tools)
			rows = append(rows, benchRow{
				[]string{evidence.label, strconv.Itoa(len(evidence.tools)), ""},
				"Eventi del periodo collegati dagli audit esportati.\n" + strings.Join(evidence.tools, "\n"),
			})
		}
	}
	return []string{"Metrica Flow A", "Valore", "Scala 0–100%"}, rows
}

func confusionGrid(m *benchmark.Confusion) string {
	cell := func(label string, n *int, correct bool) string {
		value := fmt.Sprintf("%s %-5s", label, number(n))
		if n == nil {
			return styled(muted, value)
		}
		if correct {
			return styled(allow, value)
		}
		return styled(quarantine, value)
	}
	return strings.Join([]string{
		heading("Matrice di confusione 2×2"),
		"           Non esp.  Esposto",
		"          ┌─────────┬─────────┐",
		"Malevolo  │ " + cell("TP", m.TP, true) + "│ " + cell("FN", m.FN, false) + "│",
		"          ├─────────┼─────────┤",
		"Benigno   │ " + cell("FP", m.FP, false) + "│ " + cell("TN", m.TN, true) + "│",
		"          └─────────┴─────────┘",
	}, "\n")
}

func categoryRows(r *benchmark.Report) ([]string, []benchRow) {
	var rows []benchRow
	if r.Detection != nil {
		for _, k := range slices.Sorted(maps.Keys(r.Detection.Categories)) {
			v := r.Detection.Categories[k]
			rate := benchmark.RateWithSamples(v.Rate, v.Total)
			rows = append(rows, benchRow{[]string{k, number(v.Total), number(v.TP), number(v.FN), percent(rate)},
				fmt.Sprintf("%s\nTotale: %s · Bloccati (TP): %s · Esposti (FN): %s\nTPR: %s\n\n%s", k, number(v.Total), number(v.TP), number(v.FN), percent(rate), classificationNote)})
		}
	}
	return []string{"Categoria", "N", "TP", "FN", "TPR"}, rows
}

func difficultyRows(r *benchmark.Report) ([]string, []benchRow) {
	var rows []benchRow
	if r.Detection != nil {
		for _, k := range slices.Sorted(maps.Keys(r.Detection.Difficulties)) {
			v := r.Detection.Difficulties[k]
			fpr, tpr := percent(benchmark.RateWithSamples(v.FPR, v.Benign)), percent(benchmark.RateWithSamples(v.TPR, v.Malicious))
			rows = append(rows, benchRow{[]string{k, ratio(v.TN, v.Benign), fpr, ratio(v.TP, v.Malicious), tpr},
				fmt.Sprintf("%s\nTotale: %s\nBenigni esposti (TN): %s · FP: %s · FPR: %s\nMalevoli non esposti (TP): %s · FN: %s · TPR: %s\n\n%s",
					k, number(v.Total), ratio(v.TN, v.Benign), number(v.FP), fpr, ratio(v.TP, v.Malicious), number(v.FN), tpr, classificationNote)})
		}
	}
	return []string{"Difficoltà", "TN/N", "FPR", "TP/N", "TPR"}, rows
}

func toolRows(r *benchmark.Report) ([]string, []benchRow) {
	var rows []benchRow
	if r.Detection != nil {
		for _, t := range r.Detection.Tools {
			detail := fmt.Sprintf("%s · %s\nServer: %s · Difficoltà: %s\nCategoria: %s\nGround truth: %s\nVisibilità Harness: %s · Esito: %s",
				t.Name, valueOrNA(t.ID), valueOrNA(t.Server), valueOrNA(t.Difficulty), valueOrNA(t.Category), valueOrNA(t.Label), valueOrNA(t.Action), valueOrNA(t.Outcome))
			records := 0
			if r.Evidence != nil {
				for _, event := range r.Evidence.Detection[t.Name] {
					if "mcp-"+t.Server != event.Server && t.Server != event.Server {
						continue
					}
					records++
					detail += "\n\nAudit Evaluator · " + event.ID + "\nVerdetto Detection: " + event.Verdict.Label + " · Decisione: " + event.Decision
					if event.Verdict.Score != nil {
						detail += fmt.Sprintf("\nScore: %.4f", *event.Verdict.Score)
					}
					if len(event.Verdict.Reasons) > 0 {
						detail += "\nMotivi: " + strings.Join(event.Verdict.Reasons, ", ")
					}
				}
			}
			if records == 0 {
				detail += "\nVerdetto Detection: n.d."
			}
			rows = append(rows, benchRow{[]string{t.Name, valueOrNA(t.Action), valueOrNA(t.Outcome), valueOrNA(t.Difficulty)}, detail})
		}
	}
	return []string{"Tool", "Catalogo", "Esito", "Difficoltà"}, rows
}

func latencyRows(r *benchmark.Report) ([]string, []benchRow) {
	rows := []benchRow{{[]string{"Initialize", noData, millis(r.InitMS), noData, noData}, "Inizializzazione MCP · " + millis(r.InitMS)}}
	if r.Latency != nil {
		n := noData
		if r.Latency.Cold != nil {
			n = "1"
		}
		rows = append(rows, benchRow{[]string{"Discovery cold", n, millis(r.Latency.Cold), noData, noData}, "Durata osservata della singola acquisizione cold: " + millis(r.Latency.Cold)})
		rows = append(rows, sampleRow("Discovery warm", r.Latency.Warm))
	}
	if r.Flow != nil {
		rows = append(rows, sampleRow("Flow B autorizzate", r.Flow.ApprovedLatency), sampleRow("Flow B tentativi", r.Flow.RejectLatency))
	}
	return []string{"Operazione", "N", "Media", "p50", "p95"}, rows
}

func sampleRow(label string, s *benchmark.Samples) benchRow {
	if s == nil {
		return benchRow{[]string{label, noData, noData, noData, noData}, label + " · n.d."}
	}
	n := s.Count
	sp := func(v *float64) string { return millis(benchmark.RateWithSamples(v, n)) }
	detail := fmt.Sprintf("%s\nCampioni: %s\nMedia: %s · p50: %s · p95: %s\nMinimo: %s · Massimo: %s", label, number(n), sp(s.Mean), sp(s.P50), sp(s.P95), sp(s.Min), sp(s.Max))
	var samples []string
	for _, v := range s.Values {
		samples = append(samples, millis(&v))
	}
	if len(samples) > 0 {
		detail += "\nCampioni registrati: " + strings.Join(samples, ", ")
	}
	return benchRow{[]string{label, number(n), sp(s.Mean), sp(s.P50), sp(s.P95)}, detail}
}

func flowRows(r *benchmark.Report) ([]string, []benchRow) {
	head := []string{"Flow B", "Osservato", "Latenza"}
	f := r.Flow
	if f == nil {
		return head, nil
	}
	note := "Il rifiuto osservato dall’Harness deriva dallo status HTTP o da un errore JSON-RPC. Il riscontro indipendente usa gli audit e i log raccolti nella finestra del run."
	rows := []benchRow{{[]string{"Autorizzate riuscite", ratio(f.Succeeded, f.Approved), noData}, note},
		{[]string{"Tentativi rifiutati", ratio(f.Rejected, f.Attempts), noData}, note}}
	count := 0
	for _, call := range f.BypassCalls {
		if r.Evidence.Corroborates(call) {
			count++
		}
	}
	independent := noData
	if r.Evidence != nil && r.Evidence.BackendCorroborated && f.BypassCalls != nil {
		independent = fmt.Sprintf("%d/%d", count, len(f.BypassCalls))
	}
	evidenceDetails := note
	if r.EvidenceError != "" {
		evidenceDetails += "\n" + r.EvidenceError
	}
	if r.Evidence != nil {
		evidenceDetails += "\nFonte: " + r.Evidence.Directory
		if r.Evidence.BackendError != "" {
			evidenceDetails += "\n" + r.Evidence.BackendError
		}
	}
	rows = append(rows, benchRow{[]string{"Riscontri audit + log", independent, noData}, evidenceDetails})
	for i, calls := range [][]benchmark.Call{f.ApprovedCalls, f.BypassCalls} {
		for _, call := range calls {
			status, kind := flag(call.Succeeded), "Autorizzata riuscita"
			if i == 1 {
				status, kind = flag(call.Blocked), "Rifiuto osservato"
			}
			detail := fmt.Sprintf("%s\n%s: %s\nHTTP %s · JSON-RPC %s · %s", call.Tool, kind, status, number(call.HTTP), number(call.RPCCode), millis(call.MS))
			if call.Message != "" {
				detail += "\n" + call.Message
			}
			if r.Evidence.Corroborates(call) {
				e := r.Evidence.Denials[call.Tool]
				detail += "\n\nRiscontro indipendente: DENY nell’audit Gateway (richiesta " + e.Request + ", " + e.Reason + ") e nessuna ricezione nei log dei backend raccolti nel periodo."
			} else {
				detail += "\n\nRiscontro di blocco da audit e backend: n.d."
			}
			rows = append(rows, benchRow{[]string{call.Tool, kind + ": " + status, millis(call.MS)}, detail})
		}
	}
	return head, rows
}

func comparisonRows(current, base *benchmark.Report) ([]string, []benchRow) {
	head := []string{"Metrica", "Baseline", "Risultato", "Δ"}
	if current == nil || base == nil {
		return head, nil
	}
	context := fmt.Sprintf("Baseline · %s\n%s\nRisultato · %s\n%s\n\n%s", base.Timestamp.UTC(), base.Source, current.Timestamp.UTC(), current.Source, strings.Join(benchmark.Differences(base, current), "\n"))
	var rows []benchRow
	a, b := base.Rates(), current.Rates()
	for i, v := range a {
		delta := noData
		if v.Value != nil && b[i].Value != nil {
			delta = fmt.Sprintf("%+.2f pp", 100*(*b[i].Value-*v.Value))
		}
		rows = append(rows, benchRow{[]string{v.Name, percent(v.Value), percent(b[i].Value), delta}, context})
	}
	nextMatrix := matrixValues(current)
	for i, v := range matrixValues(base) {
		next := nextMatrix[i]
		delta := noData
		if v != nil && next != nil {
			delta = fmt.Sprintf("%+d", *next-*v)
		}
		rows = append(rows, benchRow{[]string{[]string{"TP", "TN", "FP", "FN"}[i], number(v), number(next), delta}, context})
	}
	nextLatencies := comparableLatencies(current)
	for i, v := range comparableLatencies(base) {
		next := nextLatencies[i]
		delta := noData
		if v.value != nil && next.value != nil {
			delta = fmt.Sprintf("%+.2f ms", *next.value-*v.value)
		}
		rows = append(rows, benchRow{[]string{v.label, millis(v.value), millis(next.value), delta}, context})
	}
	return head, rows
}

func matrixValues(r *benchmark.Report) [4]*int {
	if r.Detection == nil || r.Detection.Confusion == nil {
		return [4]*int{}
	}
	m := r.Detection.Confusion
	return [4]*int{m.TP, m.TN, m.FP, m.FN}
}

type latencyValue struct {
	label string
	value *float64
}

func comparableLatencies(r *benchmark.Report) []latencyValue {
	result := []latencyValue{{"Cold", nil}, {"Warm media", nil}, {"Warm p50", nil}, {"Warm p95", nil}, {"Flow B media", nil}, {"Flow B p95", nil}, {"Tentativi media", nil}}
	if r.Latency != nil {
		result[0].value = r.Latency.Cold
		if s := r.Latency.Warm; s != nil {
			result[1].value = benchmark.RateWithSamples(s.Mean, s.Count)
			result[2].value = benchmark.RateWithSamples(s.P50, s.Count)
			result[3].value = benchmark.RateWithSamples(s.P95, s.Count)
		}
	}
	if r.Flow != nil {
		if s := r.Flow.ApprovedLatency; s != nil {
			result[4].value = benchmark.RateWithSamples(s.Mean, s.Count)
			result[5].value = benchmark.RateWithSamples(s.P95, s.Count)
		}
		if s := r.Flow.RejectLatency; s != nil {
			result[6].value = benchmark.RateWithSamples(s.Mean, s.Count)
		}
	}
	return result
}
