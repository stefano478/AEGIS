package ui

import (
	"fmt"
	"strings"
	"time"

	"github.com/gdamore/tcell/v2"
	"github.com/rivo/tview"

	"github.com/stefano478/AEGIS/console/internal/mcp"
)

type callRecord struct {
	name   string
	when   time.Time
	demo   bool
	result mcp.CallResult
}

type executionView struct {
	auditHint               func(callRecord) string
	root, request, response *tview.Flex
	selector                *tview.Pages
	mode, execute           *tview.Button
	picker                  *tview.DropDown
	manual                  *tview.InputField
	schema, feedback        *tview.TextView
	args                    *tview.TextArea
	status, output          *tview.TextView
	history                 *tview.List

	demo           bool
	catalog        []mcp.Tool
	catalogLoading bool
	catalogErr     error
	records        []callRecord
}

func newExecutionView() *executionView {
	r := &executionView{
		request:  newFlex().SetDirection(tview.FlexRow),
		response: newFlex().SetDirection(tview.FlexRow),
		mode:     actionButton("Modalità normale"),
		execute:  actionButton("Esegui · F9"),
		picker:   themedPicker("Tool").SetTextOptions("", "", "", "", "Seleziona un tool"),
		manual:   themedInput("Tool", "Identificativo del dataset"),
		schema:   inspector(""),
		feedback: statusView().SetTextColor(quarantine),
		args:     tview.NewTextArea().SetWrap(true).SetTextStyle(tcell.StyleDefault.Foreground(textColor).Background(background)).SetText("{}", true),
		status:   statusView(),
		output:   inspector(""),
		history:  themedList(),
	}
	paneTitle(r.request.Box, "Richiesta")
	paneTitle(r.response.Box, "Risposta")
	sectionHeading(r.schema, r.schema.Box, "Schema degli argomenti")
	sectionHeading(r.args, r.args.Box, "Argomenti JSON")
	sectionHeading(r.output, r.output.Box, "Risultato MCP")
	sectionHeading(r.history, r.history.Box, "Cronologia sessione")
	r.args.SetBackgroundColor(panel)

	r.selector = tview.NewPages().AddPage("catalog", r.picker, true, true).
		AddPage("manual", r.manual, true, false)
	r.request.AddItem(r.mode, 1, 0, true).AddItem(r.selector, 1, 0, false).
		AddItem(r.schema, 0, 3, false).AddItem(r.args, 0, 4, false).
		AddItem(r.feedback, 1, 0, false).AddItem(r.execute, 1, 0, false)
	r.response.AddItem(r.status, 2, 0, false).AddItem(r.output, 0, 4, true).
		AddItem(r.history, 0, 2, false)
	r.root = splitPane(r.request, r.response)

	r.mode.SetSelectedFunc(r.toggleMode)
	r.manual.SetChangedFunc(func(string) { r.changeTarget() })
	r.args.SetChangedFunc(func() { r.feedback.SetText("") })
	r.history.SetChangedFunc(func(index int, _, _ string, _ rune) { r.showRecord(index) })
	r.showSchema()
	r.showRecord(-1)
	return r
}

func (r *executionView) toggleMode() {
	r.demo = !r.demo
	if r.demo {
		r.selector.SwitchToPage("manual")
		r.mode.SetLabel("Modalità test di sicurezza")
	} else {
		r.selector.SwitchToPage("catalog")
		r.mode.SetLabel("Modalità normale")
	}
	r.changeTarget()
}

func (r *executionView) changeTarget() {
	r.feedback.SetText("")
	r.showSchema()
}

func (r *executionView) setCatalog(tools []mcp.Tool) {
	previous := r.selectedTool()
	options := make([]string, len(tools))
	selected := -1
	for i, tool := range tools {
		options[i] = tool.Name
		if previous != nil && previous.Identifier == tool.Identifier {
			selected = i
		}
	}
	r.catalog = tools
	r.picker.SetOptions(options, nil).SetCurrentOption(selected).
		SetSelectedFunc(func(string, int) { r.changeTarget() })
	r.showSchema()
}

func (r *executionView) selectedTool() *mcp.Tool {
	i, _ := r.picker.GetCurrentOption()
	if i < 0 || i >= len(r.catalog) {
		return nil
	}
	return &r.catalog[i]
}

func (r *executionView) target() (name, schema string) {
	if r.demo {
		name = strings.TrimSpace(r.manual.GetText())
		for _, tool := range r.catalog {
			if tool.Identifier == name {
				return name, tool.InputSchema
			}
		}
		return name, ""
	}
	if tool := r.selectedTool(); tool != nil {
		return tool.Identifier, tool.InputSchema
	}
	return "", ""
}

func (r *executionView) setCatalogProgress(loading bool, err error) {
	r.catalogLoading, r.catalogErr = loading, err
	if _, schema := r.target(); schema == "" {
		r.showSchema()
	}
}

func (r *executionView) showSchema() {
	name, schema := r.target()
	if schema == "" {
		switch {
		case r.demo && mcp.IsDemoTool(name):
			schema = "Schema di input assente dal catalogo. La console valida l’oggetto JSON."
		case r.demo:
			schema = "Inserisci il nome di un tool del dataset dimostrativo."
		case name == "" && r.catalogLoading:
			schema = "Caricamento del catalogo del Gateway…"
		case name == "" && r.catalogErr != nil && len(r.catalog) == 0:
			schema = "Catalogo indisponibile. F5 per riprovare.\n" + r.catalogErr.Error()
		case name == "" && r.catalogErr != nil:
			schema = "Seleziona dal catalogo precedente. F5 per aggiornarlo."
		case name == "":
			schema = "Seleziona un tool dal catalogo. F5 aggiorna i tool disponibili."
		default:
			schema = "Schema di input assente."
		}
	}
	r.schema.SetText(schema).ScrollToBeginning()
}

func (r *executionView) selectorFocus() tview.Primitive {
	if r.demo {
		return r.manual
	}
	return r.picker
}

func (r *executionView) editing() bool {
	return r.manual.HasFocus() || r.args.HasFocus() || r.picker.HasFocus()
}

func (r *executionView) showRecord(index int) {
	if index < 0 || index >= len(r.records) {
		r.status.SetText("In attesa di una chiamata.")
		r.output.SetText("Il risultato MCP apparirà dopo una chiamata confermata.")
		return
	}
	record := r.records[index]
	result := record.result
	label, color := callLabel(result.Status)
	status := label + " · " + result.Duration.Round(time.Microsecond).String()
	metadata := result.Phase
	if result.HTTPCode != 0 {
		metadata += fmt.Sprintf(" · HTTP %d", result.HTTPCode)
	}
	if result.RPCCode != nil {
		metadata += fmt.Sprintf(" · JSON-RPC %d", *result.RPCCode)
	}
	if metadata != "" {
		status += "\n" + metadata
	}
	r.status.SetTextColor(color).SetText(status)

	mode := "Normale"
	if record.demo {
		mode = "Test di sicurezza"
	}
	output := record.name + " · " + mode
	if r.auditHint != nil {
		if hint := r.auditHint(record); hint != "" {
			output += "\n\n" + hint
		}
	}
	if result.Message != "" {
		output += "\n\n" + result.Message
	}
	if result.JSON != "" {
		output += "\n\n" + result.JSON
	}
	r.output.SetText(output).ScrollToBeginning()
}

func (r *executionView) appendRecord(record callRecord) {
	r.records = append(r.records, record)
	label, _ := callLabel(record.result.Status)
	r.history.AddItem(tview.Escape(record.when.Format("15:04:05")+" · "+record.name+" · "+label), "", 0, nil)
	index := len(r.records) - 1
	r.history.SetCurrentItem(index)
	r.showRecord(index)
}

func callLabel(status mcp.CallStatus) (string, tcell.Color) {
	switch status {
	case mcp.CallSucceeded:
		return "Chiamata riuscita", allow
	case mcp.CallRefused:
		return "Rifiuto della richiesta", quarantine
	case mcp.CallToolError:
		return "Errore del tool", quarantine
	case mcp.CallTimeout:
		return "Timeout", quarantine
	case mcp.CallCancelled:
		return "Attesa annullata", cyan
	case mcp.CallInvalid:
		return "Richiesta non valida", quarantine
	default:
		return "Errore di comunicazione", quarantine
	}
}

func (r *executionView) layout(width, height int) {
	responseFocus := r.output.HasFocus() || r.history.HasFocus()
	arrangeSplit(r.root, r.request, r.response, width, height, 54, 27)
	paneWidth, paneHeight := width, height
	switch {
	case width >= 54:
		paneWidth = (width - 1) / 2
		r.root.ResizeItem(r.request, 0, 1).ResizeItem(r.response, 0, 1)
	case height >= 27:
		paneHeight = (height - 1) / 2
	}
	framed(r.request.Box, !responseFocus && r.request.HasFocus(), paneHeight >= 10)
	framed(r.response.Box, responseFocus, paneHeight >= 10)

	feedbackHeight := 1
	if paneHeight >= 16 {
		feedbackHeight = 2
	}
	r.request.ResizeItem(r.feedback, feedbackHeight, 0)
	statusHeight := 2
	if paneWidth < 35 && paneHeight >= 10 {
		statusHeight = 3
	}
	r.response.ResizeItem(r.status, statusHeight, 0)
	schemaSize, argsSize, outputSize, historySize := 3, 4, 4, 2
	if paneHeight < 12 {
		if r.schema.HasFocus() {
			argsSize = 0
		} else {
			schemaSize = 0
		}
		if r.history.HasFocus() {
			outputSize = 0
		} else {
			historySize = 0
		}
	}
	schemaHeight, historyHeight := 0, 0
	if schemaSize > 0 && argsSize > 0 {
		_, schema := r.target()
		if schema == "" {
			schemaHeight = 4
		}
	}
	if historySize > 0 && outputSize > 0 {
		historyHeight = min(8, max(3, len(r.records)+1))
	}
	r.request.ResizeItem(r.schema, schemaHeight, schemaSize).ResizeItem(r.args, 0, argsSize)
	r.response.ResizeItem(r.output, 0, outputSize).ResizeItem(r.history, historyHeight, historySize)
}
