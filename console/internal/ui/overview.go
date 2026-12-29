package ui

import (
	"fmt"
	"strings"
	"time"

	"github.com/gdamore/tcell/v2"

	"github.com/rivo/tview"

	"github.com/stefano478/AEGIS/console/internal/admin"
	"github.com/stefano478/AEGIS/console/internal/navigation"
	"github.com/stefano478/AEGIS/console/internal/state"
)

type overviewView struct {
	root                                 *tview.Flex
	gateway, discovery, benchmark, admin *tview.TextView
}

func newOverviewView() *overviewView {
	o := &overviewView{gateway: inspector("Gateway  ·  live"), discovery: inspector("Discovery  ·  catalogo"), benchmark: inspector("Benchmark  ·  storico"), admin: inspector("Audit e quarantena  ·  ultima acquisizione")}
	for _, card := range o.cards() {
		card.SetDynamicColors(true)
		card.SetBorderPadding(inset, 0, inset, inset)
	}
	gutter := newFlex().AddItem(o.gateway, 0, 1, true).AddItem(nil, 1, 0, false).
		AddItem(o.discovery, 0, 1, false).AddItem(nil, 1, 0, false).AddItem(o.benchmark, 0, 1, false)
	legend := textView(muted, background).SetDynamicColors(true)
	legend.SetBorderPadding(0, 0, inset, inset)
	legend.SetText(decisionLegend())
	o.root = newFlex().SetDirection(tview.FlexRow).AddItem(gutter, 11, 0, true).
		AddItem(o.admin, 7, 0, false).AddItem(legend, 1, 0, false).AddItem(nil, 0, 1, false)
	return o
}

func (o *overviewView) cards() []*tview.TextView {
	return []*tview.TextView{o.gateway, o.discovery, o.benchmark, o.admin}
}

func (c *Console) showOverview() {
	useCards := c.mainWidth >= 94 && c.bodyHeight >= 21
	if (useCards && !c.overviewGrid && c.content.HasFocus()) ||
		(!useCards && c.overviewGrid && c.dashboard.root.HasFocus()) {
		c.app.SetFocus(c.sidebar)
	}
	c.overviewGrid = useCards
	if useCards {
		c.pages.SwitchToPage("overview")
	} else {
		c.pages.SwitchToPage("text")
	}
}

func (c *Console) updateOverview() {
	if c.page != navigation.Overview {
		return
	}
	c.content.SetText(c.overview())
	c.dashboard.gateway.SetText(strings.Join(c.gatewayOverview(), "\n"))
	c.dashboard.discovery.SetText(strings.Join(c.discoveryOverview(), "\n"))
	c.dashboard.benchmark.SetText(strings.Join(c.benchmark.overview(), "\n"))
	c.dashboard.admin.SetText(strings.Join(c.adminOverview(), "\n"))
}

func (c *Console) gatewayOverview() []string {
	status, color := healthLabel(c.health.Status)
	if c.health.HTTPCode != 0 {
		status += fmt.Sprintf(" (HTTP %d)", c.health.HTTPCode)
	}
	lines := []string{styled(color, status), styled(muted, "GET "+c.gateway.Endpoint())}
	if !c.health.CheckedAt.IsZero() {
		lines = append(lines, styled(muted, "Ultima verifica conclusa alle "+c.health.CheckedAt.Format("15:04:05")))
	}
	return lines
}

func (c *Console) discoveryOverview() []string {
	d := c.discovery
	switch {
	case d.loaded:
		title := fmt.Sprintf("%d tool esposti dal Gateway", len(d.catalog.Tools))
		if d.loading || d.lastErr != nil {
			title = fmt.Sprintf("%d tool · catalogo precedente", len(d.catalog.Tools))
		}
		lines := []string{styled(textColor, title), styled(muted, fmt.Sprintf("MCP %s · %s", d.catalog.Protocol, d.catalog.Duration.Round(time.Millisecond)))}
		if d.loading {
			lines = append(lines, styled(cyan, "Aggiornamento in corso…"))
		}
		if d.lastErr != nil {
			lines = append(lines, styled(quarantine, admin.Cell(d.lastErr.Error())))
		}
		return lines
	case d.loading:
		return []string{styled(cyan, "Acquisizione in corso…")}
	case d.lastErr != nil:
		return []string{styled(quarantine, admin.Cell(d.lastErr.Error()))}
	default:
		return []string{styled(muted, "Catalogo da acquisire · apri Discovery con 2")}
	}
}

func (c *Console) overview() string {
	lines := append([]string{heading("Stato del Gateway")}, c.gatewayOverview()...)
	lines = append(lines, "", heading("Ultimo benchmark importato · dati storici"))
	lines = append(lines, c.benchmark.overview()...)
	lines = append(lines, "", heading("Discovery · catalogo"))
	lines = append(lines, c.discoveryOverview()...)
	lines = append(lines, "", heading("Audit e quarantena · ultima acquisizione"))
	lines = append(lines, c.adminOverview()...)
	return strings.Join(append(lines, "", decisionLegend()), "\n")
}

func decisionLegend() string {
	return styled(allow, "ALLOW") + " Autorizzazione  ·  " + styled(deny, "DENY") + " Blocco  ·  " + styled(quarantine, "QUARANTINE") + " Revisione"
}

func healthLabel(status state.HealthStatus) (string, tcell.Color) {
	switch status {
	case state.Checking:
		return "Verifica in corso", cyan
	case state.Ready:
		return "Raggiungibile e operativo", allow
	case state.NotReady:
		return "Raggiungibile, non pronto", quarantine
	case state.UnexpectedResponse:
		return "Risposta inattesa da /health", quarantine
	case state.Unreachable:
		return "Non raggiungibile", deny
	case state.TimedOut:
		return "Tempo di risposta scaduto", quarantine
	default:
		return "In attesa di verifica", muted
	}
}

func (c *Console) adminOverview() []string {
	a := c.adminUI
	if a.snapshot.Captured.IsZero() {
		if a.busy {
			return []string{styled(cyan, "Acquisizione amministrativa in corso…")}
		}
		return []string{styled(muted, "Dati amministrativi da acquisire")}
	}
	lines := []string{styled(muted, admin.Cell(a.snapshot.Origin)+" · "+a.snapshot.Captured.Local().Format("15:04:05"))}
	if a.auditAvailable {
		totals := map[string]int{}
		for _, e := range a.events {
			totals[e.Decision]++
		}
		lines = append(lines, styled(textColor, fmt.Sprintf("Audit · %d eventi letti", len(a.events)))+"  "+
			styled(allow, fmt.Sprintf("ALLOW %d", totals["ALLOW"]))+" · "+
			styled(deny, fmt.Sprintf("DENY %d", totals["DENY"]))+" · "+
			styled(quarantine, fmt.Sprintf("QUARANTINE %d", totals["QUARANTINE"])))
	}
	if a.quarantineStatus == "letto" {
		pending, active := 0, 0
		for _, r := range a.approvals {
			switch r.Status {
			case "pending":
				pending++
			case "active":
				active++
			}
		}
		lines = append(lines, "Quarantena · "+styled(quarantine, fmt.Sprintf("Pending %d", pending))+" · "+styled(allow, fmt.Sprintf("Active %d", active)))
	}
	return lines
}
