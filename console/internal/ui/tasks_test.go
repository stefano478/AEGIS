package ui

import (
	"context"
	"testing"
)

func TestReadCancellationKeepsNewerWork(t *testing.T) {
	var task readTask
	restored := false
	older := task.start(t.Context(), func() { restored = true })
	if !task.interrupt() || !restored || older.Err() != context.Canceled {
		t.Fatal("annullamento della lettura incompleto")
	}
	newer := task.start(t.Context(), func() { t.Error("ripristino inatteso") })
	if task.finish(older) || !task.finish(newer) || task.interrupt() {
		t.Fatal("una risposta vecchia ha interferito con una lettura successiva")
	}
}
