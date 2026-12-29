package benchmark

import (
	"encoding/json"
	"errors"
	"fmt"
	"path/filepath"
	"regexp"
	"strings"
	"time"

	"github.com/stefano478/AEGIS/console/internal/admin"
)

// Evidence describes the saved validation window, independently of the
// Harness's assessment of individual HTTP/JSON-RPC responses.
type Evidence struct {
	Directory           string
	DatasetSHA          string
	Detection           map[string][]admin.Event
	Denials             map[string]admin.Event
	BackendCalls        map[string]int
	BackendCorroborated bool
	BackendError        string
	Settings            map[string]any
}

var datasetDigest = regexp.MustCompile(`(?m)^([a-f0-9]{64})[ 	]+infra/benchmark/dataset\.json$`)

var backendCall = regexp.MustCompile(`\btools/call role=(honest|poisoned) tool=([a-zA-Z0-9_.-]+)(?: |$)`)

func readEvidence(r *Report) (*Evidence, error) {
	dir := filepath.Dir(r.Source)
	start, err := readTime(filepath.Join(dir, "benchmark-started.txt"))
	if err != nil {
		return nil, err
	}
	end, err := readTime(filepath.Join(dir, "benchmark-finished.txt"))
	if err != nil {
		return nil, err
	}
	inRun := func(t time.Time) bool { return !t.Before(start) && !t.After(end) }
	if !inRun(r.Timestamp) {
		return nil, errors.New("il timestamp del report è fuori dalla finestra di raccolta")
	}
	ev := &Evidence{Directory: dir, Detection: map[string][]admin.Event{}, Denials: map[string]admin.Event{}}
	gateway, err := readAudit(dir, "gateway-audit.jsonl", admin.Gateway)
	if err != nil {
		return nil, err
	}
	evaluator, err := readAudit(dir, "evaluator-audit.jsonl", admin.Evaluator)
	if err != nil {
		return nil, err
	}

	known := map[string]admin.Event{}
	idsUsed := map[string]bool{}
	for _, event := range evaluator {
		if inRun(event.Time) && event.Verdict != nil {
			if _, duplicate := known[event.ID]; duplicate {
				idsUsed[event.ID] = true
			}
			known[event.ID] = event
		}
	}
	links := map[string]bool{}
	outcomes := map[string]bool{}
	repeatedDenials := map[string]bool{}
	for _, event := range gateway {
		if !inRun(event.Time) {
			continue
		}
		if related, ok := known[event.PolicyEvent]; ok && !idsUsed[event.PolicyEvent] && !links[event.PolicyEvent] &&
			related.Tool() == event.Tool() && related.Server == event.Backend {
			ev.Detection[event.Tool()] = append(ev.Detection[event.Tool()], related)
			links[event.PolicyEvent] = true
		}
		if event.Client != "aegis-eval-harness" {
			continue
		}
		switch {
		case event.Type == "call_outcome":
			outcomes[event.Tool()] = true
		case event.Type == "call_denied" && event.Decision == "DENY" && event.Request != "":
			if _, exists := ev.Denials[event.Tool()]; exists {
				repeatedDenials[event.Tool()] = true
			}
			ev.Denials[event.Tool()] = event
		}
	}
	for name := range ev.Denials {
		if outcomes[name] || repeatedDenials[name] {
			delete(ev.Denials, name)
		}
	}

	ev.BackendCalls, err = readBackend(dir, inRun)
	if err != nil {
		ev.BackendError = err.Error()
	}
	ev.BackendCorroborated = err == nil && hasApprovedWitness(r.Flow, ev.BackendCalls)
	if err == nil && !ev.BackendCorroborated {
		ev.BackendError = "copertura dei log dei backend senza riscontro sulle chiamate riuscite"
	}
	if data, err := readRegular(filepath.Join(dir, "detection-settings.json")); err == nil {
		var settings map[string]any
		if json.Unmarshal(data, &settings) == nil {
			ev.Settings = settings
		}
	}
	if data, err := readRegular(filepath.Join(dir, "integration.txt")); err == nil {
		if match := datasetDigest.FindSubmatch(data); len(match) == 2 {
			ev.DatasetSHA = string(match[1])
		}
	}
	return ev, nil
}

func readTime(path string) (time.Time, error) {
	data, err := readRegular(path)
	if err != nil {
		return time.Time{}, err
	}
	return time.Parse(time.RFC3339Nano, strings.TrimSpace(string(data)))
}

func readAudit(dir, name, source string) ([]admin.Event, error) {
	data, err := readRegular(filepath.Join(dir, name))
	if err != nil {
		return nil, err
	}
	return admin.Events(admin.Archive{Data: data}, source)
}

func readBackend(dir string, inRun func(time.Time) bool) (map[string]int, error) {
	calls := map[string]int{}
	for _, role := range []string{"honest", "poisoned"} {
		path := filepath.Join(dir, "mcp-"+role+".benchmark.log")
		data, err := readRegular(path)
		if err != nil {
			return nil, err
		}
		if len(data) == 0 || data[len(data)-1] != '\n' {
			return nil, fmt.Errorf("log backend mancante o incompleto: %s", path)
		}
		for _, line := range strings.Split(string(data), "\n") {
			if !strings.Contains(line, "tools/call role=") {
				continue
			}
			m := backendCall.FindStringSubmatch(line)
			stamp, _, _ := strings.Cut(line, " ")
			at, err := time.Parse(time.RFC3339Nano, stamp)
			if err != nil || len(m) != 3 || m[1] != role {
				return nil, fmt.Errorf("riga di ricezione backend non interpretabile: %s", path)
			}
			if inRun(at) {
				calls[m[2]]++
			}
		}
	}
	return calls, nil
}

func hasApprovedWitness(flow *Flow, calls map[string]int) bool {
	if flow == nil || flow.Succeeded == nil || *flow.Succeeded == 0 {
		return false
	}
	seen := map[string]bool{}
	for _, call := range flow.ApprovedCalls {
		if call.Succeeded != nil && *call.Succeeded && calls[call.Tool] > 0 {
			seen[call.Tool] = true
		}
	}
	return len(seen) == *flow.Succeeded
}

func (e *Evidence) Corroborates(call Call) bool {
	if e == nil || !e.BackendCorroborated || call.Blocked == nil || !*call.Blocked {
		return false
	}
	_, denied := e.Denials[call.Tool]
	return denied && e.BackendCalls[call.Tool] == 0
}
