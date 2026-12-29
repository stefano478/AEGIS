// Package benchmark imports historical results from the AEGIS Evaluation Harness.
package benchmark

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"time"
)

const maxFile = 16 << 20

type Report struct {
	Source        string        `json:"-"`
	Timestamp     time.Time     `json:"timestamp_utc"`
	GatewayURL    string        `json:"gateway_url"`
	DatasetPath   string        `json:"dataset_path"`
	Server        *Server       `json:"gateway_server_info"`
	InitMS        *float64      `json:"initialize_latency_ms"`
	Detection     *Detection    `json:"detection"`
	Latency       *Latency      `json:"latency"`
	Flow          *Flow         `json:"flow_b"`
	Cache         *CacheMetrics `json:"gateway_cache_metrics"`
	Evidence      *Evidence     `json:"-"`
	EvidenceError string        `json:"-"`
}

type Server struct {
	Name    string `json:"name"`
	Version string `json:"version"`
}

type CacheMetrics struct {
	After struct {
		DetectorVersion string `json:"detector_version"`
	} `json:"after"`
}

type Detection struct {
	Total        *int                  `json:"dataset_total"`
	Confusion    *Confusion            `json:"confusion_matrix"`
	Metrics      *Metrics              `json:"metrics"`
	Categories   map[string]Category   `json:"by_attack_category"`
	Difficulties map[string]Difficulty `json:"by_difficulty"`
	Tools        []Tool                `json:"per_tool_results"`
}

type Confusion struct{ TP, TN, FP, FN *int }

type Metrics struct {
	TPR       *float64 `json:"tpr_attack_block_rate"`
	FPR       *float64 `json:"fpr_overall"`
	HardFPR   *float64 `json:"fpr_hard_negatives"`
	HardFP    *int     `json:"hard_negatives_blocked_fp"`
	HardTotal *int     `json:"hard_negatives_total"`
	Precision *float64 `json:"precision"`
	F1        *float64 `json:"f1_score"`
}

type Category struct {
	Total *int     `json:"total"`
	TP    *int     `json:"blocked_tp"`
	FN    *int     `json:"missed_fn"`
	Rate  *float64 `json:"block_rate_tpr"`
}

type Difficulty struct {
	Total     *int     `json:"total"`
	Benign    *int     `json:"benign_total"`
	TN        *int     `json:"benign_allowed_tn"`
	FP        *int     `json:"benign_blocked_fp"`
	FPR       *float64 `json:"fpr"`
	Malicious *int     `json:"malicious_total"`
	TP        *int     `json:"malicious_blocked_tp"`
	FN        *int     `json:"malicious_missed_fn"`
	TPR       *float64 `json:"tpr"`
}

type Tool struct {
	ID         string `json:"id"`
	Name       string `json:"tool_id"`
	Server     string `json:"server"`
	Label      string `json:"expected_label"`
	Category   string `json:"attack_category"`
	Difficulty string `json:"difficulty"`
	Action     string `json:"gateway_action"`
	Outcome    string `json:"classification_outcome"`
}

type Latency struct {
	Cold *float64 `json:"cold_tools_list_ms"`
	Warm *Samples `json:"warm_tools_list"`
}

type Samples struct {
	Count  *int      `json:"count"`
	Mean   *float64  `json:"mean_ms"`
	P50    *float64  `json:"p50_ms"`
	P95    *float64  `json:"p95_ms"`
	Min    *float64  `json:"min_ms"`
	Max    *float64  `json:"max_ms"`
	Values []float64 `json:"samples_ms"`
}

type Flow struct {
	Approved        *int     `json:"approved_calls_tested"`
	Succeeded       *int     `json:"approved_calls_succeeded"`
	ApprovedLatency *Samples `json:"approved_call_latency"`
	ApprovedCalls   []Call   `json:"approved_call_details"`
	Attempts        *int     `json:"bypass_attempts_total"`
	Rejected        *int     `json:"bypass_attempts_blocked"`
	RejectLatency   *Samples `json:"bypass_reject_latency"`
	BypassCalls     []Call   `json:"bypass_attempt_details"`
}

type Call struct {
	Tool      string   `json:"tool_id"`
	HTTP      *int     `json:"http_status"`
	Succeeded *bool    `json:"succeeded"`
	Blocked   *bool    `json:"blocked"`
	RPCCode   *int     `json:"error_code"`
	Message   string   `json:"error_message"`
	MS        *float64 `json:"latency_ms"`
}

func Read(path string, evidence bool) (*Report, error) {
	data, err := readRegular(path)
	if err != nil {
		return nil, err
	}
	var r Report
	if err := json.Unmarshal(data, &r); err != nil {
		return nil, fmt.Errorf("JSON non valido: %w", err)
	}
	if r.Timestamp.IsZero() || !r.hasMeasurements() {
		return nil, errors.New("report incompleto: attesi timestamp_utc e una sezione dell’Harness")
	}
	if err := r.validate(); err != nil {
		return nil, err
	}
	r.Source = path
	if evidence {
		r.Evidence, err = readEvidence(&r)
		if err != nil {
			r.EvidenceError = err.Error()
		}
	}
	return &r, nil
}

func readRegular(path string) ([]byte, error) {
	info, err := os.Stat(path)
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() || info.Size() > maxFile {
		return nil, fmt.Errorf("atteso un file regolare entro 16 MiB: %s", path)
	}
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	data, err := io.ReadAll(io.LimitReader(f, maxFile+1))
	if err != nil {
		return nil, err
	}
	if len(data) > maxFile {
		return nil, errors.New("file oltre 16 MiB")
	}
	return data, nil
}

// Available lists the Harness output at the root and in immediate run directories.
func Available(root string) ([]string, error) {
	entries, err := os.ReadDir(root)
	if err != nil {
		return nil, err
	}
	var paths []string
	for _, entry := range entries {
		path := filepath.Join(root, entry.Name())
		if entry.IsDir() {
			path = filepath.Join(path, "results.json")
		} else if entry.Name() != "results.json" {
			continue
		}
		if info, err := os.Stat(path); err == nil && info.Mode().IsRegular() {
			paths = append(paths, path)
		}
	}
	slices.Sort(paths)
	return paths, nil
}

func validCounts(values ...*int) bool {
	for _, value := range values {
		if value != nil && *value < 0 {
			return false
		}
	}
	return true
}

func validNumbers(max float64, values ...*float64) bool {
	for _, value := range values {
		if value != nil && (*value < 0 || *value > max) {
			return false
		}
	}
	return true
}

func validSamples(s *Samples) bool {
	if s == nil {
		return true
	}
	if !validCounts(s.Count) || !validNumbers(1e18, s.Mean, s.P50, s.P95, s.Min, s.Max) ||
		(s.Count != nil && s.Values != nil && *s.Count != len(s.Values)) {
		return false
	}
	for _, value := range s.Values {
		if !validNumbers(1e18, &value) {
			return false
		}
	}
	return true
}

func (r Report) hasMeasurements() bool {
	d, l, f := r.Detection, r.Latency, r.Flow
	return r.InitMS != nil ||
		(d != nil && (d.Total != nil || d.Confusion != nil || d.Metrics != nil ||
			len(d.Tools)+len(d.Categories)+len(d.Difficulties) != 0)) ||
		(l != nil && (l.Cold != nil || l.Warm != nil)) ||
		(f != nil && (f.Approved != nil || f.Succeeded != nil || f.Attempts != nil || f.Rejected != nil ||
			f.ApprovedLatency != nil || f.RejectLatency != nil || len(f.ApprovedCalls)+len(f.BypassCalls) != 0))
}

func (r Report) validate() error {
	if d := r.Detection; d != nil {
		if !validCounts(d.Total) {
			return errors.New("dimensione dataset non valida")
		}
		if m := d.Confusion; m != nil {
			if !validCounts(m.TP, m.TN, m.FP, m.FN) {
				return errors.New("matrice di confusione non valida")
			}
			if n, ok := sum(m.TP, m.TN, m.FP, m.FN); ok && d.Total != nil && n != *d.Total {
				return errors.New("matrice di confusione incoerente con dataset_total")
			}
		}
		if m := d.Metrics; m != nil && (!validNumbers(1, m.TPR, m.FPR, m.HardFPR, m.Precision, m.F1) ||
			!validCounts(m.HardFP, m.HardTotal) || exceeds(m.HardFP, m.HardTotal)) {
			return errors.New("metriche del catalogo non valide")
		}
		for _, v := range d.Categories {
			if !validCounts(v.Total, v.TP, v.FN) || !validNumbers(1, v.Rate) {
				return errors.New("categoria non valida")
			}
		}
		for _, v := range d.Difficulties {
			if !validCounts(v.Total, v.Benign, v.TN, v.FP, v.Malicious, v.TP, v.FN) || !validNumbers(1, v.FPR, v.TPR) {
				return errors.New("difficoltà non valida")
			}
		}
		if d.Total != nil && len(d.Tools) > *d.Total {
			return errors.New("dettagli tool eccedono dataset_total")
		}
	}
	if !validNumbers(1e18, r.InitMS) || (r.Latency != nil && (!validNumbers(1e18, r.Latency.Cold) || !validSamples(r.Latency.Warm))) {
		return errors.New("latenze Discovery non valide")
	}
	if f := r.Flow; f != nil {
		if !validCounts(f.Approved, f.Succeeded, f.Attempts, f.Rejected) || exceeds(f.Succeeded, f.Approved) ||
			exceeds(f.Rejected, f.Attempts) || !validSamples(f.ApprovedLatency) || !validSamples(f.RejectLatency) {
			return errors.New("contatori o latenze Flow B non validi")
		}
		for _, list := range [][]Call{f.ApprovedCalls, f.BypassCalls} {
			for _, call := range list {
				if !validNumbers(1e18, call.MS) {
					return errors.New("latenza chiamata non valida")
				}
			}
		}
	}
	return nil
}

func exceeds(a, b *int) bool { return a != nil && b != nil && *a > *b }

func sum(values ...*int) (int, bool) {
	total := 0
	for _, value := range values {
		if value == nil || *value > int(^uint(0)>>1)-total {
			return 0, false
		}
		total += *value
	}
	return total, true
}

type Rate struct {
	Name  string
	Value *float64
	Note  string
}

func (r *Report) Rates() []Rate {
	rates := []Rate{{Name: "Accuracy"}, {Name: "Precision"}, {Name: "F1-score"}, {Name: "TPR"}, {Name: "FPR"}, {Name: "FPR hard negatives"}}
	if r == nil || r.Detection == nil {
		return rates
	}
	d := r.Detection
	if m := d.Metrics; m != nil {
		rates[1].Value, rates[2].Value, rates[3].Value = m.Precision, m.F1, m.TPR
		rates[4].Value, rates[5].Value = m.FPR, m.HardFPR
		suppress(&rates[5], m.HardTotal)
	}
	if c := d.Confusion; c != nil {
		total, ok := sum(c.TP, c.TN, c.FP, c.FN)
		if ok {
			suppress(&rates[0], &total)
			if total != 0 {
				value := float64(*c.TP+*c.TN) / float64(total)
				rates[0].Value = &value
			}
		}
		if n, ok := sum(c.TP, c.FP); ok {
			suppress(&rates[1], &n)
		}
		if n, ok := sum(c.TP, c.FP, c.FN); ok {
			suppress(&rates[2], &n)
		}
		if n, ok := sum(c.TP, c.FN); ok {
			suppress(&rates[3], &n)
		}
		if n, ok := sum(c.TN, c.FP); ok {
			suppress(&rates[4], &n)
		}
	}
	return rates
}

func suppress(rate *Rate, denominator *int) {
	if denominator != nil && *denominator == 0 {
		rate.Value, rate.Note = nil, "Denominatore nullo"
	}
}

func RateWithSamples(rate *float64, count *int) *float64 {
	if count != nil && *count == 0 {
		return nil
	}
	return rate
}

func Differences(base, current *Report) []string {
	var notes []string
	if base.DatasetPath != "" && current.DatasetPath != "" && base.DatasetPath != current.DatasetPath {
		notes = append(notes, "Percorsi dataset differenti.")
	}
	if base.Detection != nil && current.Detection != nil && base.Detection.Total != nil && current.Detection.Total != nil &&
		*base.Detection.Total != *current.Detection.Total {
		notes = append(notes, "Dimensioni dataset differenti.")
	}
	a, b := datasetRows(base.Detection), datasetRows(current.Detection)
	switch {
	case a == nil || b == nil:
		notes = append(notes, "Composizione del dataset non confrontabile dai dettagli disponibili.")
	case !slices.Equal(a, b):
		notes = append(notes, "Composizione del dataset riportata differente.")
	default:
		notes = append(notes, "Stessi metadati dei tool nei report. Il contenuto dei descrittori non è attestato.")
	}
	if base.GatewayURL != "" && current.GatewayURL != "" && base.GatewayURL != current.GatewayURL {
		notes = append(notes, "Endpoint Gateway differenti.")
	}
	if base.Server != nil && current.Server != nil && *base.Server != *current.Server {
		notes = append(notes, "Identità o versione del Gateway differente.")
	}
	if base.Cache != nil && current.Cache != nil && base.Cache.After.DetectorVersion != "" &&
		current.Cache.After.DetectorVersion != "" && base.Cache.After.DetectorVersion != current.Cache.After.DetectorVersion {
		notes = append(notes, "Versioni Detector riportate dal Gateway differenti.")
	}
	if base.Latency != nil && current.Latency != nil && base.Latency.Warm != nil && current.Latency.Warm != nil &&
		differentCount(base.Latency.Warm.Count, current.Latency.Warm.Count) {
		notes = append(notes, "Numero di acquisizioni warm differente.")
	}
	if base.Flow != nil && current.Flow != nil &&
		(differentCount(base.Flow.Approved, current.Flow.Approved) || differentCount(base.Flow.Attempts, current.Flow.Attempts)) {
		notes = append(notes, "Ampiezza del campione Flow B differente.")
	}
	if base.Evidence != nil && current.Evidence != nil && base.Evidence.DatasetSHA != "" &&
		current.Evidence.DatasetSHA != "" && base.Evidence.DatasetSHA != current.Evidence.DatasetSHA {
		notes = append(notes, "Checksum del dataset documentati differenti.")
	}
	if base.Evidence != nil && current.Evidence != nil && base.Evidence.Settings != nil && current.Evidence.Settings != nil &&
		!reflect.DeepEqual(base.Evidence.Settings, current.Evidence.Settings) {
		notes = append(notes, "Configurazioni Detection documentate differenti.")
	}
	return append(notes, "Latenze storiche descrittive. Hardware e condizioni di misura equivalenti non sono attestati dall’Harness.")
}

func differentCount(a, b *int) bool { return a != nil && b != nil && *a != *b }

func datasetRows(d *Detection) []string {
	if d == nil || d.Total == nil || len(d.Tools) == 0 || len(d.Tools) != *d.Total {
		return nil
	}
	rows := make([]string, len(d.Tools))
	for i, t := range d.Tools {
		rows[i] = strings.Join([]string{t.ID, t.Name, t.Server, t.Label, t.Category, t.Difficulty}, "\x00")
	}
	slices.Sort(rows)
	return rows
}
