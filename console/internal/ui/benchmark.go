package ui

import (
	"fmt"
	"path/filepath"
	"slices"
	"strings"

	"github.com/gdamore/tcell/v2"
	"github.com/rivo/tview"

	"github.com/stefano478/AEGIS/console/internal/admin"
	"github.com/stefano478/AEGIS/console/internal/benchmark"
	"github.com/stefano478/AEGIS/console/internal/navigation"
)

const (
	benchSummary = iota
	benchCategories
	benchDifficulties
	benchTools
	benchLatency
	benchFlow
	benchCompare
)

var benchModes = []string{"Sintesi", "Categorie", "Difficoltà", "Tool", "Latenze", "Flow B", "Confronto"}

type benchmarkView struct {
	root, controls, body              *tview.Flex
	primary, baseline, mode           *tview.DropDown
	status, detail                    *tview.TextView
	table                             *tview.Table
	dir, path, basePath               string
	scanError, reportError, baseError string
	evidence, loading, loaded         bool
	activeMode                        int
	report, base, last                *benchmark.Report
	rows                              []benchRow
}

type benchRow struct {
	cells  []string
	detail string
}

func newBenchmarkView() *benchmarkView {
	b := &benchmarkView{
		primary: themedPicker("Risultato"), baseline: themedPicker("Baseline"), mode: themedPicker("Vista"),
		status: statusView(), detail: inspector("Dettagli").SetDynamicColors(true), table: themedTable("Benchmark"),
		dir: "../infra/eval/results",
	}
	b.table.SetSelectionChangedFunc(func(row, _ int) { b.selectRow(row) })
	b.mode.SetOptions(benchModes, func(_ string, i int) {
		if i >= 0 {
			b.activeMode = i
			b.renderStatus()
			b.renderRows()
		}
	}).SetCurrentOption(0)
	b.controls = newFlex().SetDirection(tview.FlexRow).
		AddItem(b.primary, 1, 0, true).AddItem(nil, 0, 0, false).AddItem(b.baseline, 1, 0, false).AddItem(nil, 0, 0, false).AddItem(b.mode, 1, 0, false)
	b.body = splitPane(b.table, b.detail)
	b.root = newFlex().SetDirection(tview.FlexRow).
		AddItem(b.status, 3, 0, false).AddItem(b.controls, 3, 0, false).AddItem(b.body, 0, 1, true)
	b.renderStatus()
	return b
}

func (c *Console) SetBenchmark(dir, path, baseline string, evidence bool) *Console {
	b := c.benchmark
	b.dir, b.path, b.basePath, b.evidence = dir, cleanPath(path), cleanPath(baseline), evidence
	return c
}

func cleanPath(path string) string {
	if path == "" {
		return ""
	}
	abs, err := filepath.Abs(path)
	if err == nil {
		return abs
	}
	return filepath.Clean(path)
}

func (c *Console) refreshBenchmark() {
	b := c.benchmark
	if b.loading {
		return
	}
	b.loading = true
	b.primary.SetDisabled(true)
	b.baseline.SetDisabled(true)
	b.renderStatus()

	ctx := c.benchmarkTask.start(c.ctx, func() {
		b.loading = false
		b.primary.SetDisabled(false)
		b.baseline.SetDisabled(false)
		b.renderStatus()
	})
	dir, path, base, evidence, loaded := b.dir, b.path, b.basePath, b.evidence, b.loaded
	go func() {
		available, scanErr := benchmark.Available(dir)
		for i := range available {
			available[i] = cleanPath(available[i])
		}
		if path == "" && len(available) == 1 && !loaded {
			path = available[0]
		}
		report, reportErr := readBenchmark(path, evidence)
		var baseline *benchmark.Report
		var baseErr error
		if base != "" && base == path {
			baseline, baseErr = report, reportErr
		} else {
			baseline, baseErr = readBenchmark(base, evidence)
		}
		if ctx.Err() != nil {
			return
		}
		c.app.QueueUpdateDraw(func() {
			if !c.benchmarkTask.finish(ctx) {
				return
			}
			b.path, b.basePath = path, base
			b.report, b.base = report, baseline
			b.loaded, b.loading = true, false
			b.scanError, b.reportError, b.baseError = benchError(scanErr), benchError(reportErr), benchError(baseErr)
			if report != nil {
				b.last = report
			}
			c.configureBenchmarkPickers(available)
			b.renderStatus()
			b.renderRows()
			if c.page == navigation.Overview {
				c.renderHealth()
			}
		})
	}()
}

func readBenchmark(path string, evidence bool) (*benchmark.Report, error) {
	if path == "" {
		return nil, nil
	}
	return benchmark.Read(path, evidence)
}

func benchError(err error) string {
	if err == nil {
		return ""
	}
	return admin.Cell(err.Error())
}

func (c *Console) configureBenchmarkPickers(available []string) {
	b := c.benchmark
	for _, path := range []string{b.path, b.basePath} {
		if path != "" && !slices.Contains(available, path) {
			available = append(available, path)
		}
	}
	slices.Sort(available)
	paths := append([]string{""}, available...)
	labels := []string{"Nessuno"}
	for _, path := range available {
		rel, err := filepath.Rel(cleanPath(b.dir), path)
		if err != nil || rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
			rel = filepath.Base(filepath.Dir(path)) + "/" + filepath.Base(path)
		}
		labels = append(labels, admin.Cell(rel))
	}
	for i, picker := range []*tview.DropDown{b.primary, b.baseline} {
		selected := b.path
		if i == 1 {
			selected = b.basePath
		}
		picker.SetOptions(labels, nil).SetCurrentOption(slices.Index(paths, selected)).
			SetSelectedFunc(func(_ string, index int) {
				if index < 0 || index >= len(paths) {
					return
				}
				target := &b.path
				if i == 1 {
					target = &b.basePath
				}
				if *target != paths[index] {
					*target = paths[index]
					c.refreshBenchmark()
				}
			})
		picker.SetDisabled(false)
	}
}

func (b *benchmarkView) renderStatus() {
	lines := []string{"Risultati storici · seleziona un output dell’Evaluation Harness"}
	if b.report != nil {
		r := b.report
		lines = []string{
			fmt.Sprintf("Risultato · %s · Dataset %s tool", r.Timestamp.UTC().Format("2006-01-02 15:04:05 UTC"), number(datasetTotal(r))),
			"File: " + admin.Cell(r.Source),
			"Gateway del run: " + valueOrNA(r.GatewayURL) + " · Dataset: " + valueOrNA(r.DatasetPath),
		}
		if r.Detection == nil || r.Latency == nil || r.Flow == nil {
			lines[0] += " · report parziale"
		}
	}
	if b.loading {
		lines = append([]string{"Importazione in corso…"}, lines...)
	}
	if b.reportError != "" {
		lines = append([]string{"Risultato: " + b.reportError}, lines...)
	}
	if b.baseError != "" {
		lines = append([]string{"Baseline: " + b.baseError}, lines...)
	}
	if b.activeMode == benchCompare && b.report != nil && b.base != nil {
		lines = append([]string{"Δ storici · condizioni prestazionali non controllate"}, lines...)
	}
	if b.scanError != "" && b.report == nil {
		lines = append(lines, "Directory report: "+b.scanError)
	}
	b.status.SetText(strings.Join(lines, "\n")).ScrollToBeginning()
}

func valueOrNA(v string) string {
	if v == "" {
		return "n.d."
	}
	return admin.Cell(v)
}

func datasetTotal(r *benchmark.Report) *int {
	if r == nil || r.Detection == nil {
		return nil
	}
	return r.Detection.Total
}

func (b *benchmarkView) renderRows() {
	heads, rows := benchmarkRows(b.activeMode, b.report, b.base)
	b.rows = rows
	b.table.Clear().SetOffset(0, 0)
	tableRow(b.table, 0, heads...)
	for i, row := range rows {
		tableRow(b.table, i+1, row.cells...)
		if b.activeMode == benchSummary && i < 6 && len(row.cells) == 3 && row.cells[2] != "" {
			color := cyan
			if i == 4 || i == 5 {
				color = quarantine
			}
			solid, empty := "", row.cells[2]
			for len(empty) > 0 && strings.HasPrefix(empty, "█") {
				solid += "█"
				empty = strings.TrimPrefix(empty, "█")
			}
			b.table.GetCell(i+1, 2).SetText(styled(color, solid) + styled(muted, empty))
		}
	}
	if len(rows) == 0 {
		b.table.Select(0, 0)
	} else {
		b.table.Select(1, 0)
	}
}

func (b *benchmarkView) selectRow(row int) {
	detail := "Dati della vista non disponibili. F5 rilegge i file selezionati."
	if b.activeMode == benchCompare && (b.report == nil || b.base == nil) {
		detail = "Seleziona due report nei campi Risultato e Baseline."
	}
	if row > 0 && row <= len(b.rows) {
		detail = b.rows[row-1].detail
	}
	safe := tview.Escape(admin.Text(detail))
	if b.activeMode == benchSummary && b.report != nil && b.report.Detection != nil && b.report.Detection.Confusion != nil {
		safe = confusionGrid(b.report.Detection.Confusion) + "\n\n" + safe
	}
	b.detail.SetText(safe).ScrollToBeginning()
}

func (b *benchmarkView) focusTargets() []tview.Primitive {
	return []tview.Primitive{b.primary, b.baseline, b.mode, b.table, b.detail, b.status}
}

func (b *benchmarkView) layout(width, height int) {
	b.controls.SetDirection(tview.FlexRow).ResizeItem(nil, 0, 0)
	controlsHeight, statusHeight := 3, 3
	for _, p := range []*tview.DropDown{b.primary, b.baseline, b.mode} {
		b.controls.ResizeItem(p, 1, 0)
	}
	if width >= 97 {
		controlsHeight = 1
		b.controls.SetDirection(tview.FlexColumn).ResizeItem(nil, 2*inset, 0)
		b.controls.ResizeItem(b.primary, 0, 3).ResizeItem(b.baseline, 0, 3).ResizeItem(b.mode, 0, 2)
	}
	if height < 13 {
		statusHeight = 2
	}
	b.root.ResizeItem(b.controls, controlsHeight, 0).ResizeItem(b.status, statusHeight, 0)
	arrangeSplit(b.body, b.table, b.detail, width, height-statusHeight-controlsHeight, 78, 23)
	framed(b.table.Box, b.table.HasFocus(), height >= 10)
	framed(b.detail.Box, b.detail.HasFocus(), height >= 10)
}

func (b *benchmarkView) overview() []string {
	if b.last == nil {
		return []string{styled(muted, "Nessun risultato importato. Apri Benchmark con 6.")}
	}
	r := b.last
	lines := []string{
		styled(muted, fmt.Sprintf("%s · %s tool", r.Timestamp.UTC().Format("2006-01-02 15:04 UTC"), number(datasetTotal(r)))),
		styled(muted, "Report: "+admin.Cell(filepath.Base(r.Source))),
	}
	rates := r.Rates()
	lines = append(lines, styled(textColor, "Accuracy "+percent(rates[0].Value)+" · TPR "+percent(rates[3].Value)+" · FPR "+percent(rates[4].Value)))
	return lines
}

func (b *benchmarkView) pickerFocused() bool {
	return b.primary.HasFocus() || b.baseline.HasFocus() || b.mode.HasFocus()
}

func (c *Console) closeBenchmarkPicker() bool {
	b := c.benchmark
	for _, picker := range []*tview.DropDown{b.primary, b.baseline, b.mode} {
		if picker.IsOpen() {
			picker.InputHandler()(tcell.NewEventKey(tcell.KeyEscape, 0, tcell.ModNone), func(p tview.Primitive) { c.app.SetFocus(p) })
			return true
		}
	}
	return false
}
