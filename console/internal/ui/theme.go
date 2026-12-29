package ui

import (
	"fmt"
	"strings"

	"github.com/gdamore/tcell/v2"
	"github.com/rivo/tview"

	"github.com/stefano478/AEGIS/console/internal/admin"
)

const (
	inset          = 1
	wideSidebar    = 24
	compactSidebar = 16
	iconSidebar    = 4
)

var (
	background = tcell.NewHexColor(0x0D181C)
	panel      = tcell.NewHexColor(0x14272D)
	cyan       = tcell.NewHexColor(0x69DFE1)
	allow      = tcell.NewHexColor(0x50D890)
	deny       = tcell.NewHexColor(0xF87171)
	quarantine = tcell.NewHexColor(0xFBBF24)
	textColor  = tcell.NewHexColor(0xE2E8F0)
	muted      = tcell.NewHexColor(0x94A3B8)
	border     = tcell.NewHexColor(0x304951)
	selection  = tcell.NewHexColor(0x24555D)

	fieldStyle    = tcell.StyleDefault.Foreground(textColor).Background(selection)
	labelStyle    = tcell.StyleDefault.Foreground(cyan).Background(panel)
	selectedStyle = fieldStyle.Bold(true)
)

func newFlex() *tview.Flex {
	f := tview.NewFlex()
	f.Box = tview.NewBox().SetBackgroundColor(background)
	return f
}

func textView(foreground, surface tcell.Color) *tview.TextView {
	view := tview.NewTextView().SetTextStyle(tcell.StyleDefault.Foreground(foreground).Background(surface))
	view.SetBackgroundColor(surface)
	return view
}

func statusView() *tview.TextView {
	view := textView(muted, panel).SetWordWrap(true).SetScrollable(true)
	view.SetDrawFunc(func(screen tcell.Screen, x, y, width, height int) (int, int, int, int) {
		if width <= 2*inset || height < 1 {
			return x, y, width, height
		}
		if view.HasFocus() {
			tview.Print(screen, "›", x, y, inset, tview.AlignLeft, cyan)
		}
		return x + inset, y, width - 2*inset, height
	})
	return view
}

func inspector(title string) *tview.TextView {
	view := textView(textColor, panel).SetDynamicColors(false).SetRegions(false).SetWordWrap(true).SetScrollable(true)
	paneTitle(view.Box, title)
	view.SetBorderPadding(0, 0, inset, inset)
	return view
}

func paneTitle(box *tview.Box, title string) {
	box.SetTitle(" " + title + " ").SetTitleAlign(tview.AlignLeft).SetTitleColor(cyan)
}

func framed(box *tview.Box, focused, visible bool) {
	color := border
	if focused {
		color = cyan
	}
	box.SetBorder(visible).SetBorderStyle(tcell.StyleDefault.Foreground(color).Background(box.GetBackgroundColor()))
}

func sectionHeading(widget tview.Primitive, box *tview.Box, title string) {
	box.SetDrawFunc(func(screen tcell.Screen, x, y, width, height int) (int, int, int, int) {
		if height < 2 || width < 4 {
			return x, y, width, height
		}
		color, prefix := muted, "  "
		if widget.HasFocus() {
			color, prefix = cyan, "› "
		}
		tview.Print(screen, prefix+title, x+inset, y, width-2*inset, tview.AlignLeft, color)
		return x + inset, y + 1, width - 2*inset, height - 1
	})
}

func themedInput(label, placeholder string) *tview.InputField {
	input := tview.NewInputField().SetLabel(label + "  ").SetPlaceholder(placeholder).
		SetLabelStyle(labelStyle).SetFieldStyle(fieldStyle).
		SetPlaceholderStyle(tcell.StyleDefault.Foreground(muted).Background(selection))
	input.SetBackgroundColor(panel)
	return input
}

func themedPicker(label string) *tview.DropDown {
	picker := tview.NewDropDown().SetUseStyleTags(false).SetLabel(label+"  ").
		SetLabelStyle(labelStyle).SetFieldStyle(fieldStyle).SetFocusedStyle(selectedStyle).
		SetListStyles(tcell.StyleDefault.Foreground(textColor).Background(panel), selectedStyle)
	picker.SetBackgroundColor(panel)
	return picker
}

func actionButton(label string) *tview.Button {
	button := tview.NewButton(label).SetStyle(labelStyle.Bold(true)).SetActivatedStyle(selectedStyle.Reverse(true))
	button.SetBackgroundColor(panel)
	return button
}

func (c *Console) themedModal(title, message, action string) *tview.Modal {
	modal := tview.NewModal().SetBackgroundColor(panel).SetTextColor(textColor).
		SetButtonStyle(labelStyle).SetButtonActivatedStyle(selectedStyle.Reverse(true)).
		SetText(message).AddButtons([]string{"Annulla", action}).SetFocus(0)
	if c.limitedColors {
		modal.SetButtonActivatedStyle(tcell.StyleDefault.Foreground(tcell.ColorWhite).Background(tcell.ColorBlack).Reverse(true).Bold(true))
	}
	paneTitle(modal.Box, title)
	framed(modal.Box, true, true)
	return modal
}

func themedList() *tview.List {
	list := tview.NewList().ShowSecondaryText(false).
		SetMainTextStyle(tcell.StyleDefault.Foreground(textColor).Background(panel)).
		SetSelectedStyle(selectedStyle).SetHighlightFullLine(true)
	list.SetBackgroundColor(panel)
	return list
}

func themedTable(title string) *tview.Table {
	table := tview.NewTable().SetFixed(1, 0).SetSelectable(true, false).SetSelectedStyle(selectedStyle)
	table.SetBackgroundColor(panel)
	paneTitle(table.Box, title)
	return table
}

func tableRow(table *tview.Table, row int, columns ...string) {
	surface := panel
	if row%2 == 1 {
		surface = background
	}
	for col, value := range columns {
		color := textColor
		switch value {
		case "ALLOW", "active":
			color = allow
		case "DENY":
			color = deny
		case "QUARANTINE", "pending":
			color = quarantine
		}
		if row == 0 {
			color = cyan
		}
		style := tcell.StyleDefault.Foreground(color).Background(surface).Bold(row == 0)
		cell := tview.NewTableCell(tview.Escape(admin.Cell(value))).SetStyle(style).SetSelectable(row != 0)
		if col == len(columns)-1 {
			cell.SetExpansion(1)
		}
		table.SetCell(row, col, cell)
	}
}

func splitPane(left, right tview.Primitive) *tview.Flex {
	return newFlex().AddItem(left, 0, 3, true).AddItem(nil, 1, 0, false).AddItem(right, 0, 2, false)
}

// arrangeSplit keeps both panes side by side where they are readable. The
// inspector follows the focus when the screen cannot fit two useful panes.
func arrangeSplit(split *tview.Flex, left, right tview.Primitive, width, height, threshold, stackHeight int) {
	direction, leftWeight, rightWeight, gap := tview.FlexColumn, 3, 2, 1
	if width < threshold {
		direction, leftWeight, rightWeight = tview.FlexRow, 2, 3
		if height < stackHeight {
			gap = 0
			if right.HasFocus() {
				leftWeight = 0
			} else {
				rightWeight = 0
			}
		}
	}
	split.SetDirection(direction).ResizeItem(left, 0, leftWeight).ResizeItem(right, 0, rightWeight).ResizeItem(nil, gap, 0)
}

func styled(color tcell.Color, value string) string {
	return fmt.Sprintf("[#%06x]%s[-]", color.Hex(), tview.Escape(value))
}

func heading(value string) string {
	return fmt.Sprintf("[#%06x::b]%s[-::-]", cyan.Hex(), tview.Escape(value))
}

func shortcuts(footer string, width int) string {
	var segments []string
	column := 1
	for _, item := range strings.Split(footer, " · ") {
		gap := 0
		if len(segments) > 0 {
			gap = 3
		}
		size := tview.TaggedStringWidth(item)
		if column+gap+size > width {
			break
		}
		key, hint, _ := strings.Cut(item, " ")
		segments = append(segments, styled(cyan, key)+" "+tview.Escape(hint))
		column += size + gap
	}
	return strings.Join(segments, " · ")
}

// A small terminal palette can map two distinct theme colors to similar ANSI
// colors. Reverse video retains a readable selection and focus cue there.
func (c *Console) adaptContrast(screen tcell.Screen) {
	limited := screen.Colors() <= 16
	if c.contrastKnown && c.limitedColors == limited {
		return
	}
	c.contrastKnown, c.limitedColors = true, limited
	field, active := fieldStyle, selectedStyle
	placeholder := tcell.StyleDefault.Foreground(muted).Background(selection)
	if limited {
		field = tcell.StyleDefault.Foreground(tcell.ColorWhite).Background(tcell.ColorBlack).Reverse(true)
		placeholder = field
		active = field.Bold(true)
	}
	for _, list := range []*tview.List{c.sidebar, c.execution.history} {
		list.SetSelectedStyle(active)
	}
	for _, table := range []*tview.Table{c.discovery.table, c.adminUI.audit.table, c.adminUI.quarantine.table, c.benchmark.table} {
		table.SetSelectedStyle(active)
	}
	for _, input := range []*tview.InputField{c.discovery.search, c.adminUI.audit.search, c.adminUI.quarantine.search, c.execution.manual} {
		input.SetFieldStyle(field).SetPlaceholderStyle(placeholder)
	}
	for _, picker := range []*tview.DropDown{c.execution.picker, c.benchmark.primary, c.benchmark.baseline, c.benchmark.mode} {
		picker.SetFieldStyle(field).SetFocusedStyle(active).
			SetListStyles(tcell.StyleDefault.Foreground(textColor).Background(panel), active)
	}
	button := selectedStyle.Reverse(true)
	if limited {
		button = active
	}
	for _, widget := range []*tview.Button{c.execution.mode, c.execution.execute, c.adminUI.audit.filter, c.adminUI.audit.action, c.adminUI.quarantine.filter, c.adminUI.quarantine.action} {
		widget.SetActivatedStyle(button)
	}
}
