package ui

import (
	"context"
	"encoding/json"
	"fmt"
	"time"

	"github.com/rivo/tview"

	"github.com/stefano478/AEGIS/console/internal/mcp"
	"github.com/stefano478/AEGIS/console/internal/navigation"
)

func (c *Console) confirmCall() {
	r := c.execution
	if c.cancelCall != nil || c.confirming {
		return
	}
	if r.picker.IsOpen() {
		r.feedback.SetText("Conferma la selezione del tool con Invio.")
		return
	}
	name, schema := r.target()
	if r.demo && !mcp.IsDemoTool(name) {
		r.feedback.SetText("Inserisci un nome del dataset dimostrativo AEGIS.")
		return
	}
	if name == "" {
		r.feedback.SetText("Seleziona un tool dal catalogo autorizzato.")
		return
	}
	if !mcp.ValidToolName(name) {
		r.feedback.SetText("Nome del tool non valido per il Gateway.")
		return
	}
	args, err := mcp.ParseArguments(r.args.GetText(), schema)
	if err != nil {
		r.feedback.SetText(err.Error())
		return
	}

	demo := r.demo
	mode := "Normale"
	if demo {
		mode = "Test di sicurezza"
	}
	message := fmt.Sprintf("Eseguire il tool %s?\n\nModalità %s · %d byte di argomenti JSON",
		tview.Escape(name), mode, len(args))
	modal := c.themedModal("Conferma esecuzione", message, "Esegui")
	modal.SetDoneFunc(func(button int, _ string) {
		c.confirming = false
		c.frame.SwitchToPage("console").RemovePage("confirm")
		c.app.SetFocus(r.execute)
		if button == 1 {
			if current, currentSchema := r.target(); current != name || currentSchema != schema {
				r.feedback.SetText("La selezione o lo schema sono cambiati. Verifica il tool e conferma di nuovo.")
				return
			}
			c.startCall(name, args, demo)
		}
	})
	c.confirming = true
	c.frame.AddAndSwitchToPage("confirm", modal, true)
	c.app.SetFocus(modal)
}

func (c *Console) startCall(name string, args json.RawMessage, demo bool) {
	r := c.execution
	ctx, cancel := context.WithCancel(c.ctx)
	c.cancelCall = cancel
	r.feedback.SetText("Richiesta in corso…")
	r.execute.SetLabel("Annulla attesa · F6")
	r.status.SetTextColor(cyan).SetText("tools/call in corso…")
	r.output.SetText(name).ScrollToBeginning()
	started := time.Now()

	go func() {
		result := c.mcp.Call(ctx, name, args)
		cancel()
		if c.ctx.Err() == nil {
			c.app.QueueUpdateDraw(func() {
				c.cancelCall = nil
				r.feedback.SetText("")
				r.execute.SetLabel("Esegui · F9")
				r.appendRecord(callRecord{name: name, when: started, demo: demo, result: result})
				c.refreshAdmin()
				if c.page == navigation.RunTool && r.execute.HasFocus() {
					c.app.SetFocus(r.output)
				}
			})
		}
	}()
}

func (c *Console) interruptCall() {
	if c.cancelCall != nil {
		c.cancelCall()
		c.execution.feedback.SetText("Annullamento dell’attesa in corso…")
	}
}
