package ui

import (
	"strings"
	"testing"

	"github.com/stefano478/AEGIS/console/internal/admin"
	"github.com/stefano478/AEGIS/console/internal/mcp"
)

func TestAuditContextUsesRecordedEvidence(t *testing.T) {
	a := adminViews{events: []admin.Event{
		{Source: admin.Evaluator, ID: "eval-1", EvaluatorTool: "demo", Verdict: &admin.Verdict{Label: "UNKNOWN"}},
		{Source: admin.Gateway, Type: "discovery_denied", GatewayTool: "demo", Decision: "DENY", PolicyEvent: "eval-1"},
		{Source: admin.Gateway, Type: "call_denied", Client: "aegis-security-console", ClientVersion: "0.3.0+one", Request: "{2}", GatewayTool: "demo", Decision: "DENY", Reason: "not_in_registry"},
		{Source: admin.Gateway, Type: "call_allowed", Client: "aegis-security-console", ClientVersion: "0.3.0+other", Request: "{2}", GatewayTool: "demo", Decision: "ALLOW"},
	}}
	a.index()
	discovery := a.discoveryEvidence("demo")
	if !strings.Contains(discovery, "UNKNOWN") || strings.Contains(discovery, "MALICIOUS") || a.discoveryEvidence("assente") != "" {
		t.Fatalf("evidenza Discovery inattesa %q", discovery)
	}
	call := callRecord{name: "demo", result: mcp.CallResult{Status: mcp.CallRefused}}
	if a.callEvidence(call) != "" {
		t.Fatal("rifiuto JSON-RPC trasformato in decisione")
	}
	call.result.AuditClientVersion = "0.3.0+one"
	evidence := a.callEvidence(call)
	if !strings.Contains(evidence, "DENY") || strings.Contains(evidence, "ALLOW") {
		t.Fatalf("correlazione con identificativo MCP riutilizzato: %q", evidence)
	}
}

func TestAuditStructuredAndJSON(t *testing.T) {
	v := adminViews{audit: newAdminPane("Audit", "Verifica")}
	v.auditRows = []admin.Event{{Source: admin.Evaluator, Type: "tool.decision", Decision: "DENY",
		Detail: `{"decision":"DENY","note":"[red]"}`, Verdict: &admin.Verdict{Label: "UNKNOWN", Reasons: []string{"detector_timeout"}}}}
	v.showEvent(1)
	if text := v.audit.detail.GetText(false); !strings.Contains(text, "Verdetto Detection: UNKNOWN") || !strings.Contains(text, "detector_timeout") {
		t.Fatalf("dettaglio strutturato incompleto: %s", text)
	}
	v.auditJSON = true
	v.showEvent(1)
	if text := v.audit.detail.GetText(false); text != v.auditRows[0].Detail {
		t.Fatalf("JSON non preservato: %s", text)
	}
}
