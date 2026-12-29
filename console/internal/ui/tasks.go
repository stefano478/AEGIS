package ui

import (
	"context"

	"github.com/stefano478/AEGIS/console/internal/navigation"
)

// readTask is owned by the event loop. Its context prevents late results from
// replacing the view after cancellation or shutdown.
type readTask struct {
	cancel  context.CancelFunc
	restore func()
}

func (t *readTask) start(parent context.Context, restore func()) context.Context {
	ctx, cancel := context.WithCancel(parent)
	t.cancel, t.restore = cancel, restore
	return ctx
}

func (t *readTask) finish(ctx context.Context) bool {
	if ctx.Err() != nil {
		return false
	}
	t.cancel()
	t.cancel, t.restore = nil, nil
	return true
}

func (t *readTask) interrupt() bool {
	if t.cancel == nil {
		return false
	}
	t.cancel()
	restore := t.restore
	t.cancel, t.restore = nil, nil
	restore()
	return true
}

func (c *Console) cancelAttention() {
	if c.cancelCall != nil {
		c.interruptCall()
		return
	}
	switch c.page {
	case navigation.Discovery, navigation.RunTool:
		c.discoveryTask.interrupt()
	case navigation.AuditLog, navigation.Quarantine:
		c.adminTask.interrupt()
	case navigation.Benchmark:
		c.benchmarkTask.interrupt()
	default:
		c.healthTask.interrupt()
	}
}
