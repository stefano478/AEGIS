package ui

import (
	"context"
	"fmt"

	"github.com/gdamore/tcell/v2"
	"github.com/rivo/tview"

	"github.com/stefano478/AEGIS/console/internal/admin"
	"github.com/stefano478/AEGIS/console/internal/gateway"
	"github.com/stefano478/AEGIS/console/internal/mcp"
	"github.com/stefano478/AEGIS/console/internal/navigation"
	"github.com/stefano478/AEGIS/console/internal/state"
)

const title = "AEGIS Security Console"

type Console struct {
	app                                                 *tview.Application
	gateway                                             *gateway.Client
	mcp                                                 *mcp.Client
	discovery                                           *discoveryView
	execution                                           *executionView
	benchmark                                           *benchmarkView
	dashboard                                           *overviewView
	overviewGrid                                        bool
	contrastKnown, limitedColors                        bool
	admin                                               *admin.Adapter
	adminUI                                             *adminViews
	ctx                                                 context.Context
	cancel                                              context.CancelFunc
	cancelCall                                          context.CancelFunc
	healthTask, discoveryTask, adminTask, benchmarkTask readTask
	confirming                                          bool
	health                                              state.Health
	page                                                navigation.Page

	root, header, body    *tview.Flex
	brand, summary        *tview.TextView
	content, footer       *tview.TextView
	sidebar               *tview.List
	pages, frame          *tview.Pages
	width, height         int
	mainWidth, bodyHeight int
	sidebarWidth          int
	navLabelPage          navigation.Page
	navLabelWidth         int
}

func New(client *gateway.Client, mcpClient *mcp.Client) *Console {
	c := &Console{
		app:       tview.NewApplication().EnableMouse(true).EnablePaste(true),
		gateway:   client,
		mcp:       mcpClient,
		discovery: newDiscoveryView(),
		execution: newExecutionView(),
		brand:     textView(cyan, panel),
		summary:   textView(muted, panel),
		sidebar:   themedList(),
		content:   textView(textColor, background),
		footer:    textView(muted, panel),
	}

	c.brand.SetTextStyle(tcell.StyleDefault.Foreground(cyan).Background(panel).Bold(true)).
		SetText(title).SetWrap(false)
	c.summary.SetWrap(false)
	c.footer.SetWrap(false).SetDynamicColors(true)
	c.content.SetDynamicColors(true).SetWordWrap(true).SetScrollable(true)
	c.content.SetTitleAlign(tview.AlignLeft).SetTitleColor(cyan)
	paneTitle(c.sidebar.Box, "Sezioni")
	for _, page := range navigation.Pages {
		c.sidebar.AddItem(page.Title, "", 0, nil)
	}
	c.sidebar.SetChangedFunc(func(index int, _, _ string, _ rune) {
		c.open(navigation.Page(index))
	})

	c.header = newFlex().AddItem(c.brand, 0, 1, false).AddItem(c.summary, 0, 0, false)
	c.pages = tview.NewPages().AddPage("text", c.content, true, true).
		AddPage("discovery", c.discovery.root, true, false).
		AddPage("execution", c.execution.root, true, false)
	c.body = newFlex().AddItem(c.sidebar, 24, 0, true).AddItem(c.pages, 0, 1, false)
	c.root = newFlex().SetDirection(tview.FlexRow).
		AddItem(c.header, 3, 0, false).
		AddItem(c.body, 0, 1, true).
		AddItem(c.footer, 2, 0, false)
	c.root.SetBackgroundColor(background)
	c.setupAdmin()
	c.benchmark = newBenchmarkView()
	c.dashboard = newOverviewView()
	c.pages.AddPage("overview", c.dashboard.root, true, false)
	c.pages.AddPage("benchmark", c.benchmark.root, true, false)
	c.discovery.auditHint = c.adminUI.discoveryEvidence
	c.execution.auditHint = c.adminUI.callEvidence
	c.frame = tview.NewPages().AddPage("console", c.root, true, true)
	c.frame.SetBackgroundColor(background)
	c.execution.execute.SetSelectedFunc(func() {
		if c.cancelCall != nil {
			c.interruptCall()
		} else {
			c.confirmCall()
		}
	})
	c.app.SetTitle(title).SetRoot(c.frame, true).SetFocus(c.sidebar).
		SetInputCapture(c.handleKey).SetBeforeDrawFunc(c.beforeDraw)
	c.open(navigation.Overview)
	c.renderHealth()
	return c
}

func (c *Console) Run() error {
	c.ctx, c.cancel = context.WithCancel(context.Background())
	defer c.cancel()
	c.checkHealth()
	c.refreshAdmin()
	if c.benchmark.path != "" || c.benchmark.basePath != "" {
		c.refreshBenchmark()
	}
	return c.app.Run()
}

func (c *Console) handleKey(event *tcell.EventKey) *tcell.EventKey {
	if c.confirming {
		if event.Key() == tcell.KeyCtrlC {
			c.stop()
			return nil
		}
		return event
	}
	pane := c.activeAdminPane()
	adminSearch := pane != nil && pane.search.HasFocus()
	executingPage := c.page == navigation.RunTool
	benchmarkPage := c.page == navigation.Benchmark
	searching := c.page == navigation.Discovery && c.discovery.search.HasFocus()
	editing := adminSearch || searching || (executingPage && c.execution.editing()) ||
		(benchmarkPage && c.benchmark.pickerFocused())
	switch event.Key() {
	case tcell.KeyTab, tcell.KeyBacktab:
		if benchmarkPage {
			c.closeBenchmarkPicker()
		}
		if executingPage && c.execution.picker.IsOpen() && c.execution.picker.HasFocus() {
			c.execution.picker.InputHandler()(tcell.NewEventKey(tcell.KeyEscape, 0, tcell.ModNone), func(p tview.Primitive) { c.app.SetFocus(p) })
		}
		c.moveFocus(event.Key() == tcell.KeyBacktab)
		return nil
	case tcell.KeyF5:
		if benchmarkPage {
			c.closeBenchmarkPicker()
			c.refreshBenchmark()
		} else if pane != nil {
			c.refreshAdmin()
		} else if c.page == navigation.Discovery || executingPage {
			c.checkDiscovery()
		} else {
			c.checkHealth()
		}
		return nil
	case tcell.KeyF6:
		c.cancelAttention()
		return nil
	case tcell.KeyF7:
		if executingPage {
			if c.execution.output.HasFocus() || c.execution.history.HasFocus() {
				c.app.SetFocus(c.execution.args)
			} else {
				c.app.SetFocus(c.execution.output)
			}
			return nil
		}
	case tcell.KeyF9:
		if c.page == navigation.Quarantine {
			c.confirmApproval()
			return nil
		}
		if executingPage {
			c.confirmCall()
			return nil
		}
	case tcell.KeyCtrlR:
		if c.page == navigation.Discovery && !editing {
			c.checkDiscovery()
			return nil
		}
	case tcell.KeyEnter:
		if benchmarkPage && c.benchmark.table.HasFocus() {
			c.app.SetFocus(c.benchmark.detail)
			return nil
		}
		if adminSearch {
			c.app.SetFocus(pane.table)
			return nil
		}
		if pane != nil && pane.table.HasFocus() {
			c.app.SetFocus(pane.detail)
			return nil
		}
		if searching {
			c.app.SetFocus(c.discovery.table)
			return nil
		}
		if c.page == navigation.Discovery && c.discovery.table.HasFocus() && len(c.discovery.matches) > 0 {
			c.app.SetFocus(c.discovery.details)
			return nil
		}
	case tcell.KeyEscape:
		if benchmarkPage {
			if c.closeBenchmarkPicker() {
				return nil
			}
			if c.benchmark.detail.HasFocus() || c.benchmark.status.HasFocus() {
				c.app.SetFocus(c.benchmark.table)
				return nil
			}
		}
		if pane != nil && (adminSearch || pane.detail.HasFocus()) {
			c.app.SetFocus(pane.table)
			return nil
		}
		if executingPage && c.execution.editing() {
			if c.execution.picker.IsOpen() && c.execution.picker.HasFocus() {
				return event
			}
			c.app.SetFocus(c.sidebar)
			return nil
		}
		if c.page == navigation.Discovery && (searching || c.discovery.details.HasFocus()) {
			c.app.SetFocus(c.discovery.table)
			return nil
		}
		c.stop()
		return nil
	case tcell.KeyCtrlC:
		if editing {
			return tcell.NewEventKey(event.Key(), event.Rune(), event.Modifiers())
		}
		c.stop()
		return nil
	case tcell.KeyRune:
		if editing {
			return event
		}
		if page, ok := navigation.Shortcut(event.Rune()); ok {
			c.app.SetFocus(c.sidebar)
			c.sidebar.SetCurrentItem(int(page))
			return nil
		}
		switch event.Rune() {
		case ']':
			if benchmarkPage {
				b := c.benchmark
				b.mode.SetCurrentOption((b.activeMode + 1) % len(benchModes))
				return nil
			}
		case 'j', 'J':
			if c.page == navigation.AuditLog {
				a := c.adminUI
				a.auditJSON = !a.auditJSON
				row, _ := a.audit.table.GetSelection()
				a.showEvent(row)
				c.app.SetFocus(a.audit.detail)
				return nil
			}
		case 'v', 'V':
			if c.page == navigation.AuditLog {
				c.verifyAudit()
				return nil
			}
		case '/':
			if pane != nil {
				c.app.SetFocus(pane.search)
				return nil
			}
			if c.page == navigation.Discovery {
				c.app.SetFocus(c.discovery.search)
				return nil
			}
		case 'r', 'R':
			c.checkHealth()
			return nil
		case 'q', 'Q':
			c.stop()
			return nil
		}
	}
	return event
}

func (c *Console) moveFocus(backwards bool) {
	targets := []tview.Primitive{c.sidebar, c.content}
	if pane := c.activeAdminPane(); pane != nil {
		targets = []tview.Primitive{c.sidebar, pane.search, pane.filter}
		if !pane.action.IsDisabled() {
			targets = append(targets, pane.action)
		}
		targets = append(targets, pane.table, pane.detail)
	}
	switch c.page {
	case navigation.Overview:
		if c.overviewGrid {
			targets = []tview.Primitive{c.sidebar, c.dashboard.gateway, c.dashboard.discovery, c.dashboard.benchmark, c.dashboard.admin}
		}
	case navigation.Benchmark:
		targets = append([]tview.Primitive{c.sidebar}, c.benchmark.focusTargets()...)
	case navigation.Discovery:
		targets = []tview.Primitive{c.sidebar, c.discovery.search, c.discovery.table, c.discovery.details}
	case navigation.RunTool:
		r := c.execution
		targets = []tview.Primitive{c.sidebar, r.mode, r.selectorFocus(), r.schema, r.args, r.execute, r.output, r.history}
	}
	step := 1
	if backwards {
		step = len(targets) - 1
	}
	for i, item := range targets {
		if item.HasFocus() {
			c.app.SetFocus(targets[(i+step)%len(targets)])
			return
		}
	}
	c.app.SetFocus(c.sidebar)
}

func (c *Console) stop() {
	c.cancel()
	c.app.Stop()
}

func (c *Console) checkHealth() {
	if c.health.Status == state.Checking {
		return
	}
	previous := c.health
	c.health = state.Health{Status: state.Checking, CheckedAt: previous.CheckedAt}
	c.renderHealth()

	ctx := c.healthTask.start(c.ctx, func() {
		c.health = previous
		c.renderHealth()
	})
	go func() {
		result := c.gateway.CheckHealth(ctx)
		if ctx.Err() == nil {
			c.app.QueueUpdateDraw(func() {
				if !c.healthTask.finish(ctx) {
					return
				}
				c.health = result
				c.renderHealth()
			})
		}
	}()
}

func (c *Console) open(page navigation.Page) {
	c.page = page
	if page == navigation.Overview {
		paneTitle(c.content.Box, "Panoramica")
		c.showOverview()
		c.updateOverview()
		return
	}
	if page == navigation.Benchmark {
		c.pages.SwitchToPage("benchmark")
		if !c.benchmark.loaded {
			c.refreshBenchmark()
		}
		return
	}
	if c.activeAdminPane() != nil {
		if page == navigation.AuditLog {
			c.pages.SwitchToPage("audit")
		} else {
			c.pages.SwitchToPage("quarantine")
		}
		if !c.adminUI.loaded {
			c.refreshAdmin()
		}
		return
	}
	if c.admin.Enabled() && !c.adminUI.loaded && (page == navigation.Discovery || page == navigation.RunTool) {
		c.refreshAdmin()
	}
	if page == navigation.Discovery {
		c.pages.SwitchToPage("discovery")
		if !c.discovery.loaded && c.discovery.lastErr == nil {
			c.checkDiscovery()
		}
		return
	}
	if page == navigation.RunTool {
		c.pages.SwitchToPage("execution")
		if !c.discovery.loaded && c.discovery.lastErr == nil {
			c.checkDiscovery()
		}
		return
	}
	c.pages.SwitchToPage("text")
	c.content.SetTitle(" " + navigation.Pages[page].Title + " ")
	c.content.SetText(c.pageText()).ScrollToBeginning()
}

func (c *Console) renderHealth() {
	c.renderSummary()
	c.updateOverview()
}

func (c *Console) renderSummary() {
	label, color := healthLabel(c.health.Status)
	switch c.health.Status {
	case state.Ready:
		label = "Pronto"
	case state.NotReady:
		label = "Non pronto"
	case state.UnexpectedResponse:
		label = "Risposta inattesa"
	case state.TimedOut:
		label = "Timeout"
	}
	if c.width >= 32 {
		label = "Gateway · " + label
	}
	c.summary.SetTextStyle(tcell.StyleDefault.Foreground(color).Background(panel).Bold(true)).SetText(label)
}

func (c *Console) beforeDraw(screen tcell.Screen) bool {
	c.adaptContrast(screen)
	width, height := screen.Size()
	if width != c.width || height != c.height {
		c.width, c.height = width, height
		c.resize(width, height)
		switch c.page {
		case navigation.Overview:
			c.showOverview()
		case navigation.Architecture:
			c.content.SetText(c.pageText())
		}
	}
	if c.page == navigation.Overview && c.overviewGrid {
		for _, card := range c.dashboard.cards() {
			framed(card.Box, card.HasFocus(), true)
		}
	}
	framed(c.sidebar.Box, c.sidebar.HasFocus(), width >= 20 && height >= 8)
	framed(c.content.Box, c.content.HasFocus(), width >= 20 && height >= 8)
	c.renderSidebar()
	if c.page == navigation.Discovery {
		c.discovery.layout(c.mainWidth, c.bodyHeight)
	}
	if c.page == navigation.RunTool {
		c.execution.layout(c.mainWidth, c.bodyHeight)
	}
	if pane := c.activeAdminPane(); pane != nil {
		pane.layout(c.mainWidth, c.bodyHeight)
	}
	if c.page == navigation.Benchmark {
		c.benchmark.layout(c.mainWidth, c.bodyHeight)
	}
	c.renderFooter(width)
	return false
}

func (c *Console) resize(width, height int) {
	sidebarWidth, sidebarPadding, contentPadding := wideSidebar, inset, 2*inset
	switch {
	case width < 36:
		sidebarWidth, sidebarPadding, contentPadding = iconSidebar, 0, 0
	case width < 60:
		sidebarWidth, sidebarPadding, contentPadding = compactSidebar, 0, inset
	}
	c.sidebarWidth = sidebarWidth

	headerHeight, footerHeight, topPadding := 3, 2, 1
	if height < 15 {
		headerHeight, footerHeight, topPadding = 1, 1, 0
	}
	if width < 56 {
		headerHeight = 2
		c.header.SetDirection(tview.FlexRow).ResizeItem(c.brand, 1, 0).ResizeItem(c.summary, 1, 0)
		c.brand.SetBorderPadding(0, 0, sidebarPadding, 0)
		c.summary.SetTextAlign(tview.AlignLeft).SetBorderPadding(0, 0, sidebarPadding, 0)
	} else {
		c.header.SetDirection(tview.FlexColumn).ResizeItem(c.brand, 0, 1).ResizeItem(c.summary, 33, 0)
		c.brand.SetBorderPadding(topPadding, 0, sidebarPadding, 0)
		c.summary.SetTextAlign(tview.AlignRight).SetBorderPadding(topPadding, 0, 0, 2)
	}

	framed := width >= 20 && height >= 8
	if width < 36 {
		c.sidebar.SetTitle("")
	} else {
		c.sidebar.SetTitle(" Sezioni ")
	}
	c.sidebar.SetBorder(framed).SetBorderPadding(0, 0, sidebarPadding, sidebarPadding)
	c.content.SetBorder(framed).SetBorderPadding(topPadding, 0, contentPadding, contentPadding)
	c.footer.SetBorderPadding(0, 0, sidebarPadding, 0)

	c.body.ResizeItem(c.sidebar, sidebarWidth, 0)
	c.root.ResizeItem(c.header, headerHeight, 0)
	c.root.ResizeItem(c.footer, footerHeight, 0)
	c.mainWidth, c.bodyHeight = width-sidebarWidth, height-headerHeight-footerHeight
	c.renderSummary()
}

func (c *Console) renderFooter(width int) {
	footer := "1–7 Sezioni · ↑↓ Scorri · Tab Cambia focus · R/F5 Verifica · Q Esci"
	if width < 70 {
		footer = "1–7 Sezioni · Tab Focus · R Verifica · Q Esci"
	}
	if width < 45 {
		footer = "1–7 · R Verifica · Q Esci"
	}
	if c.page == navigation.Discovery {
		footer = "1–7 Sezioni · / Cerca · Tab Focus · Invio Dettagli · F5 Aggiorna · R Gateway · Q Esci"
		if width < 86 {
			footer = "/ Cerca · Tab Focus · Invio Dettagli · F5 Aggiorna · Q Esci"
		}
		if width < 62 {
			footer = "/ Cerca · Tab Focus · F5 Aggiorna"
		}
		if width < 34 {
			footer = "/ Cerca · F5 · Q Esci"
		}
	}
	if c.page == navigation.RunTool {
		footer = "F5 Catalogo · F9 Esegui · F6 Annulla · F7 Pannelli · Tab Focus · Q Esci"
		if width < 70 {
			footer = "F9 Esegui · F6 Annulla · F7 Pannelli · Tab Focus"
		}
		if width < 45 {
			footer = "F9 Esegui · F6 Annulla · F7"
		}
	}
	if c.page == navigation.AuditLog {
		footer = "/ Cerca · F5 Aggiorna · V Verifica · J JSON · Tab Focus"
	}
	if c.page == navigation.Quarantine {
		footer = "/ Cerca · F5 Aggiorna · Tab Focus"
		if !c.adminUI.quarantine.action.IsDisabled() {
			footer += " · F9 Approva"
		}
	}
	if c.page == navigation.Benchmark {
		footer = "F5 Aggiorna · ] Vista · Tab Focus · Invio Dettagli"
	}
	if c.page != navigation.RunTool && c.cancellableRead() {
		footer = "F6 Annulla · " + footer
	}
	c.footer.SetText(shortcuts(footer, width))
}

func (c *Console) renderSidebar() {
	if c.navLabelWidth == c.sidebarWidth && c.navLabelPage == c.page {
		return
	}
	c.navLabelWidth, c.navLabelPage = c.sidebarWidth, c.page
	for i, info := range navigation.Pages {
		prefix := " "
		if navigation.Page(i) == c.page {
			prefix = "›"
		}
		label := fmt.Sprintf("%s%d", prefix, i+1)
		if c.sidebarWidth == wideSidebar {
			label = fmt.Sprintf("%s %d", prefix, i+1)
		}
		switch c.sidebarWidth {
		case wideSidebar:
			label += "  " + info.Title
		case compactSidebar:
			label += " " + info.Short
		}
		c.sidebar.SetItemText(i, label, "")
	}
}

func (c *Console) cancellableRead() bool {
	switch c.page {
	case navigation.Discovery:
		return c.discoveryTask.cancel != nil
	case navigation.AuditLog, navigation.Quarantine:
		return c.adminTask.cancel != nil
	case navigation.Benchmark:
		return c.benchmarkTask.cancel != nil
	default:
		return c.healthTask.cancel != nil
	}
}
