package state

import "time"

type HealthStatus uint8

const (
	Unchecked HealthStatus = iota
	Checking
	Ready
	NotReady
	UnexpectedResponse
	Unreachable
	TimedOut
)

// Health describes only the Gateway's most recent HTTP probe.
type Health struct {
	Status    HealthStatus
	HTTPCode  int
	CheckedAt time.Time
}
