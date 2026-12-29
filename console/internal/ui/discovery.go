package ui

import (
	"fmt"
	"strings"
	"time"

	"github.com/rivo/tview"

	"github.com/stefano478/AEGIS/console/internal/mcp"
)

type discoveryView struct {
	auditHint    func(string) string
	root, panels *tview.Flex
	status       *tview.TextView
	search       *tview.InputField
	table        *tview.Table
	details      *tview.TextView

	catalog mcp.Catalog
	matches []*mcp.Tool
	loaded  bool
	loading bool
	lastErr error
}

func newDiscoveryView() *discoveryView {
	d := &discoveryView{
		status:  statusView(),
		search:  themedInput("Cerca", "Nome o descrizione"),
		table:   themedTable("Catalogo"),
		details: inspector("Dettagli tool"),
	}
	d.search.SetChangedFunc(d.filter)
	d.table.SetSelectionChangedFunc(func(row, _ int) { d.showDetails(row) })
	d.panels = splitPane(d.table, d.details)
	d.root = newFlex().SetDirection(tview.FlexRow).
		AddItem(d.status, 2, 0, false).AddItem(d.search, 1, 0, true).AddItem(d.panels, 0, 1, false)
	d.filter("")
	return d
}

func (c *Console) checkDiscovery() {
	d := c.discovery
	if d.loading {
		return
	}
	previousErr := d.lastErr
	d.loading = true
	d.lastErr = nil
	d.renderStatus()
	c.execution.setCatalogProgress(true, nil)
	c.updateOverview()

	ctx := c.discoveryTask.start(c.ctx, func() {
		d.loading, d.lastErr = false, previousErr
		d.renderStatus()
		c.execution.setCatalogProgress(false, previousErr)
		c.updateOverview()
	})
	go func() {
		catalog, err := c.mcp.Discover(ctx)
		if ctx.Err() == nil {
			c.app.QueueUpdateDraw(func() {
				if !c.discoveryTask.finish(ctx) {
					return
				}
				d.loading = false
				d.lastErr = err
				c.execution.setCatalogProgress(false, err)
				if err == nil {
					d.catalog, d.loaded = catalog, true
					c.execution.setCatalog(catalog.Tools)
					d.filter(d.search.GetText())
				} else {
					d.renderStatus()
				}
				c.updateOverview()
			})
		}
	}()
}

func (d *discoveryView) filter(query string) {
	var selected string
	if row, _ := d.table.GetSelection(); row > 0 && row <= len(d.matches) {
		selected = d.matches[row-1].Name
	}

	query = strings.ToLower(strings.TrimSpace(query))
	d.matches = d.matches[:0]
	d.table.Clear().SetOffset(0, 0)
	tableRow(d.table, 0, "NOME DEL TOOL")

	row := 1
	for i := range d.catalog.Tools {
		tool := &d.catalog.Tools[i]
		if query != "" && !strings.Contains(strings.ToLower(tool.Name), query) &&
			!strings.Contains(strings.ToLower(tool.Description), query) {
			continue
		}
		d.matches = append(d.matches, tool)
		index := len(d.matches)
		tableRow(d.table, index, tool.Name)
		if tool.Name == selected {
			row = index
		}
	}
	if len(d.matches) == 0 {
		row = 0
	}
	d.table.Select(row, 0)
	d.renderStatus()
}

func (d *discoveryView) showDetails(row int) {
	if row < 1 || row > len(d.matches) {
		message := "Seleziona una riga per vedere descrizione e schema."
		if d.loaded && len(d.matches) == 0 {
			message = "Nessun tool corrisponde al catalogo e alla ricerca correnti."
		}
		d.details.SetText(message).ScrollToBeginning()
		return
	}

	tool := d.matches[row-1]
	description := tool.Description
	if description == "" {
		description = "Descrizione assente"
	}
	input := tool.InputSchema
	if input == "" {
		input = "Schema di input assente"
	}

	text := tool.Name + "\n\nDescrizione\n" + description + "\n\nJSON Schema · input\n" + input
	if d.auditHint != nil {
		if hint := d.auditHint(tool.Identifier); hint != "" {
			text = hint + "\n\n" + text
		}
	}
	if tool.OutputSchema != "" {
		text += "\n\nJSON Schema · output\n" + tool.OutputSchema
	}
	d.details.SetText(text).ScrollToBeginning()
}

func (d *discoveryView) renderStatus() {
	var catalog string
	if d.loaded {
		count := fmt.Sprintf("%d tool", len(d.catalog.Tools))
		if len(d.matches) != len(d.catalog.Tools) {
			count = fmt.Sprintf("%d/%d tool", len(d.matches), len(d.catalog.Tools))
		}
		catalog = fmt.Sprintf("%s · %s · MCP %s", count, d.catalog.Duration.Round(time.Millisecond), d.catalog.Protocol)
	}

	color := muted
	text := catalog
	switch {
	case d.loading:
		color = cyan
		text = "tools/list in corso…"
	case d.lastErr != nil:
		color = quarantine
		text = d.lastErr.Error()
	case !d.loaded:
		text = "F5 per caricare il catalogo MCP."
	}
	d.table.SetTitle(" Catalogo ")
	if d.loaded && (d.loading || d.lastErr != nil) {
		d.table.SetTitle(" Catalogo precedente ")
		text = "Catalogo precedente\n" + text
	}
	d.status.SetTextColor(color).SetText(text)
}

func (d *discoveryView) layout(width, height int) {
	statusHeight := 2
	if width < 50 && height >= 13 {
		statusHeight = 3
	}
	d.root.ResizeItem(d.status, statusHeight, 0)
	arrangeSplit(d.panels, d.table, d.details, width, height-statusHeight-1, 70, 23)
	framed(d.table.Box, d.table.HasFocus(), height >= 12)
	framed(d.details.Box, d.details.HasFocus(), height >= 12)
}
