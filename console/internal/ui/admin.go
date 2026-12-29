package ui

import (
	"fmt"
	"github.com/gdamore/tcell/v2"
	"strings"

	"github.com/rivo/tview"

	"github.com/stefano478/AEGIS/console/internal/admin"
	"github.com/stefano478/AEGIS/console/internal/navigation"
)

type adminPane struct {
	root, body, controls *tview.Flex
	status, detail       *tview.TextView
	table                *tview.Table
	search               *tview.InputField
	filter, action       *tview.Button
}

func newAdminPane(name, action string) *adminPane {
	p := &adminPane{
		status: statusView(),
		detail: inspector("Dettagli"),
		table:  themedTable(name),
		search: themedInput("Cerca", "Tool o identificativo"),
		filter: actionButton("Tutti"),
		action: actionButton(action),
	}
	p.controls = newFlex().AddItem(p.search, 0, 1, true).
		AddItem(p.filter, 14, 0, false).AddItem(p.action, 16, 0, false)
	p.body = splitPane(p.table, p.detail)
	p.root = newFlex().SetDirection(tview.FlexRow).
		AddItem(p.status, 4, 0, false).AddItem(p.controls, 1, 0, false).
		AddItem(p.body, 0, 1, true)
	return p
}

func (p *adminPane) layout(width, height int) {
	statusHeight := 4
	if width < 78 && height >= 18 {
		statusHeight = 6
	}
	p.root.ResizeItem(p.status, statusHeight, 0)
	arrangeSplit(p.body, p.table, p.detail, width, height-statusHeight-1, 78, 23)
	filterWidth, actionWidth := 14, 16
	if width < 48 {
		filterWidth, actionWidth = 12, 12
	}
	p.controls.ResizeItem(p.filter, filterWidth, 0).ResizeItem(p.action, actionWidth, 0)
	framed(p.table.Box, p.table.HasFocus(), height >= 10)
	framed(p.detail.Box, p.detail.HasFocus(), height >= 10)
}

type adminViews struct {
	audit, quarantine               *adminPane
	snapshot                        admin.Snapshot
	events                          []admin.Event
	approvals                       []admin.Approval
	evIndex                         map[string]admin.Event
	gwByPolicy                      map[string][]admin.Event
	callIndex                       map[string][]admin.Event
	discoveryIndex                  map[string]admin.Event
	auditRows                       []admin.Event
	approvalRows                    []admin.Approval
	decision, status                int
	busy, loaded, auditJSON         bool
	integrityColor                  tcell.Color
	mode, integrity, operation      string
	archiveStatus, quarantineStatus string
	auditAvailable                  bool
}

var auditFilters = [...]string{"Tutti", "ALLOW", "DENY", "QUARANTINE"}
var quarantineFilters = [...]string{"Tutti", "pending", "active"}

func (c *Console) setupAdmin() {
	a := &adminViews{audit: newAdminPane("Audit log", "Verifica · V"), quarantine: newAdminPane("Quarantena", "Approva · F9")}
	c.adminUI = a
	a.audit.status.SetDynamicColors(true)
	a.quarantine.status.SetDynamicColors(true)
	a.quarantine.action.SetDisabled(true).SetLabel("Sola lettura").SetDisabledStyle(tcell.StyleDefault.Foreground(muted).Background(panel))
	a.audit.search.SetChangedFunc(func(string) { a.renderAudit() })
	a.quarantine.search.SetChangedFunc(func(string) { a.renderQuarantine() })
	a.audit.table.SetSelectionChangedFunc(func(row, _ int) { a.showEvent(row) })
	a.quarantine.table.SetSelectionChangedFunc(func(row, _ int) { a.showApproval(row) })
	a.audit.filter.SetSelectedFunc(func() { a.decision = (a.decision + 1) % len(auditFilters); a.renderAudit() })
	a.quarantine.filter.SetSelectedFunc(func() { a.status = (a.status + 1) % len(quarantineFilters); a.renderQuarantine() })
	a.audit.action.SetSelectedFunc(c.verifyAudit)
	a.quarantine.action.SetSelectedFunc(c.confirmApproval)
	c.pages.AddPage("audit", a.audit.root, true, false).
		AddPage("quarantine", a.quarantine.root, true, false)
	a.renderAudit()
	a.renderQuarantine()
}

func (c *Console) SetAdmin(adapter *admin.Adapter) *Console {
	c.admin = adapter
	c.adminUI.mode = "Sola lettura"
	c.adminUI.quarantine.action.SetDisabled(true).SetLabel("Sola lettura")
	if actor := adapter.Actor(); actor != "" {
		c.adminUI.mode = "Amministratore · " + admin.Cell(actor)
		c.adminUI.quarantine.action.SetDisabled(false).SetLabel("Approva · F9")
	}
	c.adminUI.renderStatus()
	return c
}

func (c *Console) activeAdminPane() *adminPane {
	switch c.page {
	case navigation.AuditLog:
		return c.adminUI.audit
	case navigation.Quarantine:
		return c.adminUI.quarantine
	default:
		return nil
	}
}

func (c *Console) refreshAdmin() {
	a := c.adminUI
	if a.busy || !c.admin.Enabled() {
		return
	}
	a.busy = true
	a.operation = "Acquisizione in corso…"
	a.renderStatus()
	ctx := c.adminTask.start(c.ctx, func() {
		a.busy = false
		a.operation = "Acquisizione annullata."
		a.renderStatus()
	})
	go func() {
		snapshot, err := c.admin.Load(ctx)
		if err == nil {
			// Parse on the worker, including when the UI is showing another page.
			gw, gwErr := admin.Events(snapshot.Gateway, admin.Gateway)
			ev, evErr := admin.Events(snapshot.Evaluator, admin.Evaluator)
			approvals, approvalErr := admin.Approvals(snapshot.Quarantine)
			events := append(gw, ev...)
			admin.SortEvents(events)
			if ctx.Err() == nil {
				c.app.QueueUpdateDraw(func() {
					if !c.adminTask.finish(ctx) {
						return
					}
					a.busy, a.loaded = false, true
					a.operation, a.integrity = "", ""
					a.snapshot, a.events, a.approvals = snapshot, events, approvals
					a.auditAvailable = gwErr == nil || evErr == nil
					a.archiveStatus = "Gateway: " + resultText(gwErr) + " · Evaluator: " + resultText(evErr)
					a.quarantineStatus = resultText(approvalErr)
					a.index()
					a.renderAudit()
					a.renderQuarantine()
					c.updateAuditContext()
					c.updateOverview()
				})
			}
		} else if ctx.Err() == nil {
			c.app.QueueUpdateDraw(func() {
				if !c.adminTask.finish(ctx) {
					return
				}
				a.busy, a.loaded = false, true
				a.operation = "Acquisizione fallita: " + admin.Cell(err.Error())
				a.renderStatus()
			})
		}
	}()
}

func resultText(err error) string {
	if err != nil {
		return admin.Cell(err.Error())
	}
	return "letto"
}

func (a *adminViews) index() {
	a.evIndex = make(map[string]admin.Event)
	a.gwByPolicy = make(map[string][]admin.Event)
	a.callIndex = make(map[string][]admin.Event)
	a.discoveryIndex = make(map[string]admin.Event)
	for _, e := range a.events {
		if e.Source == admin.Gateway && e.PolicyEvent != "" {
			a.gwByPolicy[e.PolicyEvent] = append(a.gwByPolicy[e.PolicyEvent], e)
		}
		switch {
		case e.Source == admin.Evaluator:
			if _, duplicate := a.evIndex[e.ID]; duplicate {
				a.evIndex[e.ID] = admin.Event{}
			} else {
				a.evIndex[e.ID] = e
			}
		case strings.HasPrefix(e.Type, "call_") && e.Client == "aegis-security-console" && e.ClientVersion != "":
			a.callIndex[e.ClientVersion] = append(a.callIndex[e.ClientVersion], e)
		case strings.HasPrefix(e.Type, "discovery_") && e.Tool() != "" && e.Decision != "":
			if _, exists := a.discoveryIndex[e.Tool()]; !exists {
				a.discoveryIndex[e.Tool()] = e
			}
		}
	}
}

func (a *adminViews) renderStatus() {
	origin := "Fonte facoltativa: -admin-project o -admin-snapshot."
	if !a.snapshot.Captured.IsZero() {
		origin = admin.Cell(a.snapshot.Origin) + " · acquisito " + a.snapshot.Captured.Local().Format("2006-01-02 15:04:05")
	}
	integrity := a.integrity
	if integrity == "" {
		integrity = "Catena Evaluator da verificare · V"
	}
	color := a.integrityColor
	if a.integrity == "" {
		color = muted
	}
	audit := styled(color, integrity) + "\n" + tview.Escape(origin)
	quarantineText := tview.Escape(origin)
	if a.mode != "" {
		quarantineText += "\n" + tview.Escape(a.mode)
	}
	if !a.snapshot.Captured.IsZero() {
		counters := map[string]int{}
		for _, e := range a.events {
			counters[e.Decision]++
		}
		audit += fmt.Sprintf("\n%d eventi letti · ALLOW %d · DENY %d · QUARANTINE %d\n%s",
			len(a.events), counters["ALLOW"], counters["DENY"], counters["QUARANTINE"], tview.Escape(a.archiveStatus))
		quarantineText += "\n" + tview.Escape(a.quarantineStatus)
		if a.quarantineStatus == "letto" {
			pending, active := 0, 0
			for _, row := range a.approvals {
				if row.Status == "pending" {
					pending++
				} else {
					active++
				}
			}
			quarantineText = styled(quarantine, fmt.Sprintf("Pending %d", pending)) + " · " + styled(allow, fmt.Sprintf("Active %d", active)) + "\n" + quarantineText
		}
	}
	if a.operation != "" {
		audit = styled(color, integrity) + "\n" + tview.Escape(a.operation) + "\n" + tview.Escape(origin)
		quarantineText = tview.Escape(a.operation) + "\n" + quarantineText
	}
	a.audit.status.SetText(audit)
	a.quarantine.status.SetText(quarantineText)
}

func (a *adminViews) renderAudit() {
	p := a.audit
	p.filter.SetLabel(auditFilters[a.decision])
	p.table.Clear().SetOffset(0, 0)
	tableRow(p.table, 0, "Ora", "Registro", "Decisione", "Tool")
	query := strings.ToLower(strings.TrimSpace(p.search.GetText()))
	a.auditRows = a.auditRows[:0]
	for _, e := range a.events {
		if a.decision > 0 && e.Decision != auditFilters[a.decision] {
			continue
		}
		if query != "" && !containsAny(query, e.Tool(), e.Key(), e.PolicyEvent) {
			continue
		}
		a.auditRows = append(a.auditRows, e)
		tableRow(p.table, len(a.auditRows), e.Time.Local().Format("15:04:05"), e.Source, e.Decision, e.Tool())
	}
	if len(a.auditRows) > 0 {
		p.table.Select(1, 0)
	} else {
		p.table.Select(0, 0)
	}
	a.renderStatus()
}

func (a *adminViews) renderQuarantine() {
	p := a.quarantine
	p.filter.SetLabel(quarantineFilters[a.status])
	p.table.Clear().SetOffset(0, 0)
	tableRow(p.table, 0, "Stato", "Tool", "Server")
	query := strings.ToLower(strings.TrimSpace(p.search.GetText()))
	a.approvalRows = a.approvalRows[:0]
	for _, r := range a.approvals {
		if a.status > 0 && r.Status != quarantineFilters[a.status] {
			continue
		}
		if query != "" && !containsAny(query, r.ID, r.Tool, r.Server, r.Fingerprint) {
			continue
		}
		a.approvalRows = append(a.approvalRows, r)
		tableRow(p.table, len(a.approvalRows), r.Status, r.Tool, r.Server)
	}
	if len(a.approvalRows) > 0 {
		p.table.Select(1, 0)
	} else {
		p.table.Select(0, 0)
	}
	a.renderStatus()
}

func containsAny(needle string, values ...string) bool {
	for _, value := range values {
		if strings.Contains(strings.ToLower(value), needle) {
			return true
		}
	}
	return false
}

func (a *adminViews) showEvent(row int) {
	if row < 1 || row > len(a.auditRows) {
		a.audit.detail.SetText("Nessun evento da visualizzare.")
		return
	}
	e := a.auditRows[row-1]
	format := eventFields
	title := "Evento · J per JSON"
	if a.auditJSON {
		title = "JSON integrale · J per dettagli"
		format = func(e admin.Event) string { return e.Detail }
	}
	paneTitle(a.audit.detail.Box, title)
	detail := format(e)
	if related := a.evIndex[e.PolicyEvent]; related.ID != "" {
		detail += "\n\nEvaluator correlato · policy_audit_event_id → event_id\n" + format(related)
	}
	if e.Source == admin.Evaluator && a.evIndex[e.ID].ID != "" {
		for _, related := range a.gwByPolicy[e.ID] {
			detail += "\n\nGateway correlato · policy_audit_event_id → event_id\n" + format(related)
		}
	}
	a.audit.detail.SetText(detail).ScrollToBeginning()
}

func eventFields(e admin.Event) string {
	lines := []string{e.Source + " · " + e.Type, e.Time.UTC().Format("2006-01-02 15:04:05.000 UTC"), ""}
	for _, field := range [][2]string{
		{"Tool", e.Tool()}, {"Backend", e.Backend}, {"Server", e.Server}, {"Decisione", e.Decision}, {"Motivo", e.Reason},
		{"Evento", e.ID}, {"Richiesta", e.Request}, {"Evento Evaluator", e.PolicyEvent},
		{"Policy", e.PolicyID}, {"Versione policy", e.PolicyVersion},
		{"Fingerprint SHA-256", e.Fingerprint}, {"Fingerprint osservato", e.ObservedFingerprint},
		{"Fingerprint atteso", e.ExpectedFingerprint}, {"Approvazione", e.ApprovalID},
		{"Codice errore", e.ErrorCode}, {"Errore", e.Error},
	} {
		if field[1] != "" {
			lines = append(lines, field[0]+": "+field[1])
		}
	}
	if v := e.Verdict; v != nil {
		lines = append(lines, "", "Verdetto Detection: "+v.Label)
		if v.Score != nil {
			lines = append(lines, fmt.Sprintf("Score: %.4f", *v.Score))
		}
		if len(v.Reasons) > 0 {
			lines = append(lines, "Motivazioni: "+strings.Join(v.Reasons, ", "))
		}
	}
	return admin.Text(strings.Join(lines, "\n"))
}

func (a *adminViews) showApproval(row int) {
	if row < 1 || row > len(a.approvalRows) {
		a.quarantine.detail.SetText("Nessuna richiesta da visualizzare.")
		return
	}
	a.quarantine.detail.SetText(a.approvalRows[row-1].Detail).ScrollToBeginning()
}
