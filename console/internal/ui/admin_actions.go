package ui

import (
	"fmt"
	"strings"

	"github.com/rivo/tview"

	"github.com/stefano478/AEGIS/console/internal/admin"
)

func (c *Console) verifyAudit() {
	a := c.adminUI
	if a.busy || !c.admin.Enabled() {
		return
	}
	a.busy = true
	a.operation = "Verifica dell’archivio Evaluator in corso…"
	prior, priorColor := a.integrity, a.integrityColor
	a.integrity = ""
	a.renderStatus()
	ctx := c.adminTask.start(c.ctx, func() {
		a.busy = false
		a.integrity, a.integrityColor = prior, priorColor
		a.operation = "Verifica annullata."
		a.renderStatus()
	})
	archive := a.snapshot.Evaluator
	go func() {
		result, err := c.admin.Verify(ctx, archive)
		if ctx.Err() == nil {
			c.app.QueueUpdateDraw(func() {
				if !c.adminTask.finish(ctx) {
					return
				}
				a.busy, a.operation = false, ""
				if err != nil {
					a.integrityColor = deny
					a.integrity = "Integrità Evaluator non verificata · " + admin.Cell(err.Error())
				} else if strings.HasPrefix(result, "valid: ") {
					a.integrityColor = allow
					a.integrity = "Integrità Evaluator verificata · " + admin.Cell(result)
				} else {
					a.integrityColor = deny
					a.integrity = "Risposta inattesa del verificatore Evaluator."
				}
				a.renderStatus()
			})
		}
	}()
}

func (c *Console) confirmApproval() {
	a := c.adminUI
	if a.busy || c.confirming {
		return
	}
	if c.admin.Actor() == "" {
		a.operation = "Sola lettura. L’approvazione richiede -admin-project e -admin-actor."
		a.renderStatus()
		return
	}
	row, _ := a.quarantine.table.GetSelection()
	if row < 1 || row > len(a.approvalRows) || a.approvalRows[row-1].Status != "pending" {
		a.operation = "Seleziona una richiesta pending."
		a.renderStatus()
		return
	}
	req := a.approvalRows[row-1]
	message := fmt.Sprintf("Approvare la richiesta %s?\n\n%s / %s\n%s\nAmministratore: %s\n%s",
		req.ID, req.Server, req.Tool, req.Fingerprint, c.admin.Actor(), a.snapshot.Origin)
	modal := c.themedModal("Conferma approvazione", tview.Escape(admin.Text(message)), "Approva")
	modal.SetDoneFunc(func(button int, _ string) {
		c.confirming = false
		c.frame.SwitchToPage("console").RemovePage("confirm-admin")
		c.app.SetFocus(a.quarantine.table)
		if button == 1 {
			c.approve(req.ID)
		}
	})
	c.confirming = true
	c.frame.AddAndSwitchToPage("confirm-admin", modal, true)
	c.app.SetFocus(modal)
}

func (c *Console) approve(approval string) {
	a := c.adminUI
	a.busy = true
	a.operation = "Approvazione tramite quarantine-admin in corso…"
	a.renderStatus()
	ctx := c.ctx
	go func() {
		result, err := c.admin.Approve(ctx, approval, true)
		if ctx.Err() == nil {
			c.app.QueueUpdateDraw(func() {
				a.busy = false
				if err != nil {
					a.operation = "Esito da verificare. Aggiorna prima di riprovare. " + admin.Cell(err.Error())
					a.renderStatus()
					return
				}
				c.refreshAdmin()
				a.operation = admin.Cell(result) + " · acquisizione in corso…"
				a.renderStatus()
			})
		}
	}()
}

func (c *Console) updateAuditContext() {
	if row, _ := c.discovery.table.GetSelection(); row > 0 {
		c.discovery.showDetails(row)
	}
	if c.cancelCall == nil {
		c.execution.showRecord(c.execution.history.GetCurrentItem())
	}
}

func (a *adminViews) discoveryEvidence(tool string) string {
	e, ok := a.discoveryIndex[tool]
	if !ok {
		return ""
	}
	info := fmt.Sprintf("Precedente audit Gateway per nome · %s · %s · %s", e.Decision, e.Backend, e.Time.Local().Format("2006-01-02 15:04:05"))
	if related, found := a.evIndex[e.PolicyEvent]; found && related.Verdict != nil {
		info += "\nVerdetto Evaluator correlato: " + related.Verdict.Label
	}
	return admin.Text(info)
}

func (a *adminViews) callEvidence(record callRecord) string {
	if record.result.AuditClientVersion == "" {
		return ""
	}
	var lines []string
	for _, e := range a.callIndex[record.result.AuditClientVersion] {
		if e.Tool() != record.name {
			continue
		}
		switch e.Type {
		case "call_allowed", "call_denied":
			if e.Decision == "ALLOW" || e.Decision == "DENY" {
				lines = append(lines, fmt.Sprintf("Decisione registrata dal Gateway: %s · %s · richiesta %s", e.Decision, e.Reason, e.Request))
			}
		case "call_outcome":
			lines = append(lines, "Esito registrato dal Gateway: "+e.Reason)
		}
	}
	return admin.Text(strings.Join(lines, "\n"))
}
