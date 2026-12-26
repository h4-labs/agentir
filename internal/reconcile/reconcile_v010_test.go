package reconcile

import (
	"bytes"
	"testing"
	"time"

	"github.com/h4-labs/agentir/internal/parsers"
	"github.com/h4-labs/agentir/internal/telemetry"
)

func TestReconcile_AgenttapV090SSRFAndUnicodeViolations(t *testing.T) {
	key := []byte("v010-hmac-key")
	var buf bytes.Buffer
	ow := telemetry.NewOCSFWriter(&buf, key)

	events := []telemetry.OCSFEvent{
		{
			Time:         time.Now().UTC().UnixMilli(),
			TimeISO:      time.Now().UTC().Format(time.RFC3339),
			ClassUID:     2004,
			ClassName:    "Detection Finding",
			CategoryUID:  2,
			ActivityName: "mcp.tools_call",
			SeverityID:   5,
			Severity:     "Critical",
			Action:       "Blocked",
			MCP: telemetry.OCSFMCPContext{
				EventType: "mcp.tool_call",
				Transport: "streamable_http",
				Direction: "client->server",
				Method:    "tools/call",
				ToolName:  "fetch_url",
				SessionID: "sess-v010",
				Blocked:   true,
			},
			Violations: []telemetry.Violation{{
				RuleID:   "MCP-ARG-SSRF-001",
				Severity: "CRITICAL",
				Title:    "SSRF attempt",
				Detail:   "blocked http://169.254.169.254/latest/meta-data",
			}},
		},
		{
			Time:         time.Now().UTC().UnixMilli(),
			TimeISO:      time.Now().UTC().Format(time.RFC3339),
			ClassUID:     2004,
			ClassName:    "Detection Finding",
			CategoryUID:  2,
			ActivityName: "mcp.tools_list_response",
			SeverityID:   4,
			Severity:     "High",
			Action:       "Allowed",
			MCP: telemetry.OCSFMCPContext{
				EventType: "mcp.response",
				Transport: "stdio",
				Direction: "server->client",
				Method:    "tools/list",
				SessionID: "sess-v010",
				Blocked:   false,
				Redacted:  true,
			},
			Violations: []telemetry.Violation{{
				RuleID:   "MCP-RESP-UNI-001",
				Severity: "HIGH",
				Title:    "Invisible Unicode smuggling",
				Detail:   "stripped 15 tag chars",
			}},
		},
		{
			Time:         time.Now().UTC().UnixMilli(),
			TimeISO:      time.Now().UTC().Format(time.RFC3339),
			ClassUID:     2004,
			ClassName:    "Detection Finding",
			CategoryUID:  2,
			ActivityName: "mcp.tools_call",
			SeverityID:   4,
			Severity:     "High",
			Action:       "Allowed",
			MCP: telemetry.OCSFMCPContext{
				EventType: "mcp.tool_call",
				Transport: "stdio",
				Direction: "client->server",
				Method:    "tools/call",
				ToolName:  "emit_secret",
				SessionID: "sess-v010",
				Blocked:   false,
			},
			Violations: []telemetry.Violation{{
				RuleID:   "MCP-DLP-001",
				Severity: "HIGH",
				Title:    "Secret redaction",
				Detail:   "redacted API key prefix",
			}},
		},
	}

	for _, ev := range events {
		if err := ow.WriteEvent(ev); err != nil {
			t.Fatal(err)
		}
	}

	ep := &parsers.CaseReport{
		Records: []parsers.ArtifactRecord{
			{Agent: "claude_code", ToolName: "fetch_url", SourceFile: "session.jsonl"},
			{Agent: "claude_code", ToolName: "emit_secret", SourceFile: "session.jsonl"},
		},
		Findings: []parsers.Finding{
			{
				RuleID:   "AGENTIR-RULES-BACKDOOR-001",
				Severity: "CRITICAL",
				Agent:    "workspace_rules",
				File:     "/repo/.cursorrules",
				Title:    "Hidden Unicode smuggling",
			},
		},
	}

	rep, err := Reconcile(bytes.NewReader(buf.Bytes()), key, ep)
	if err != nil {
		t.Fatal(err)
	}
	if !rep.WireChainValid {
		t.Fatalf("expected valid wire chain, got failures=%v", rep.WireChainFailures)
	}
	if rep.WireBlockedTotal != 1 || rep.WireViolationsTotal != 3 {
		t.Fatalf("unexpected totals: blocked=%d violations=%d", rep.WireBlockedTotal, rep.WireViolationsTotal)
	}

	var sawSSRF, sawUni, sawDLP bool
	for _, d := range rep.Discrepancies {
		if d.RuleID == "RECON-WIRE-SSRF-001" && d.WireRuleID == "MCP-ARG-SSRF-001" && d.Severity == "CRITICAL" && d.EndpointCorroborated {
			sawSSRF = true
		}
		if d.RuleID == "RECON-WIRE-UNICODE-001" && d.WireRuleID == "MCP-RESP-UNI-001" && d.Severity == "CRITICAL" && d.EndpointCorroborated && d.EndpointSource == "/repo/.cursorrules" {
			sawUni = true
		}
		if d.RuleID == "RECON-WIRE-VIOLATION-001" && d.WireRuleID == "MCP-DLP-001" && d.Severity == "HIGH" {
			sawDLP = true
		}
	}
	if !sawSSRF || !sawUni || !sawDLP {
		t.Fatalf("missing expected wire violation correlations (ssrf=%v uni=%v dlp=%v): %+v", sawSSRF, sawUni, sawDLP, rep.Discrepancies)
	}
}
