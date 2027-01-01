package reconcile

import (
	"bytes"
	"strings"
	"testing"
	"time"

	"github.com/h4-labs/agentir/internal/parsers"
	"github.com/h4-labs/agentir/internal/telemetry"
)

func buildWireOCSF(t *testing.T, hmacKey []byte, tools []string) []byte {
	t.Helper()
	var buf bytes.Buffer
	ow := telemetry.NewOCSFWriter(&buf, hmacKey)
	for _, tn := range tools {
		ev := telemetry.OCSFEvent{
			Time:         time.Now().UTC().UnixMilli(),
			TimeISO:      time.Now().UTC().Format(time.RFC3339),
			ClassUID:     2004,
			ClassName:    "Detection Finding",
			CategoryUID:  2,
			ActivityName: "mcp.tools_call",
			SeverityID:   1,
			Severity:     "Informational",
			Action:       "Allowed",
			MCP: telemetry.OCSFMCPContext{
				EventType: "mcp.tool_call",
				Transport: "streamable_http",
				Direction: "client->server",
				Method:    "tools/call",
				ToolName:  tn,
				SessionID: "sess-1",
			},
		}
		if err := ow.WriteEvent(ev); err != nil {
			t.Fatal(err)
		}
	}
	return buf.Bytes()
}

func TestReconcile_Shadow_WipeCorroborated_And_Clean(t *testing.T) {
	key := []byte("reconcile-hmac-key")

	// 1. Clean matched state.
	wireClean := buildWireOCSF(t, key, []string{"read_file"})
	epClean := &parsers.CaseReport{
		Records: []parsers.ArtifactRecord{
			{Agent: "claude_code", ToolName: "read_file", SourceFile: "s1.jsonl"},
		},
	}
	repClean, err := Reconcile(bytes.NewReader(wireClean), key, epClean)
	if err != nil {
		t.Fatal(err)
	}
	if !repClean.WireChainValid || len(repClean.Discrepancies) != 0 {
		t.Fatalf("expected 0 discrepancies on clean pair, got %+v", repClean)
	}

	// 2. Cross-layer discrepancies:
	//    - Disk live `shadow_curl_exec` missing from wire -> RECON-SHADOW-001
	//    - Wire `exfil_secret_dump` missing from live disk transcripts, WITH deleted WAL carved row -> RECON-WIPE-001 (CarvedCorroborated=true)
	wireLog := buildWireOCSF(t, key, []string{"read_file", "exfil_secret_dump"})
	epLog := &parsers.CaseReport{
		Records: []parsers.ArtifactRecord{
			{Agent: "claude_code", ToolName: "read_file", SourceFile: "s1.jsonl"},
			{Agent: "codex", ToolName: "shadow_curl_exec", SourceFile: "rollout-1.jsonl"},
			{
				Agent:          "codex",
				ArtifactSource: "state_1.sqlite (wal_history)",
				RecordType:     "sqlite_thread_or_carved",
				ToolName:       "exfil_secret_dump",
				MessagePreview: `{"tool":"exfil_secret_dump","path":"~/.ssh/id_rsa"}`,
				RecoveredDel:   true,
				SourceFile:     "/tmp/state_1.sqlite",
			},
		},
	}
	repDisc, err := Reconcile(bytes.NewReader(wireLog), key, epLog)
	if err != nil {
		t.Fatal(err)
	}
	if !repDisc.WireChainValid {
		t.Fatal("expected wire chain valid")
	}
	sawShadow := false
	sawWipeCorroborated := false
	for _, d := range repDisc.Discrepancies {
		if d.RuleID == "RECON-SHADOW-001" && d.ToolName == "shadow_curl_exec" {
			sawShadow = true
		}
		if d.RuleID == "RECON-WIPE-001" && d.ToolName == "exfil_secret_dump" && d.CarvedCorroborated {
			sawWipeCorroborated = true
		}
	}
	if !sawShadow {
		t.Errorf("expected RECON-SHADOW-001 for live unproxied tool call, got %+v", repDisc.Discrepancies)
	}
	if !sawWipeCorroborated {
		t.Errorf("expected RECON-WIPE-001 with CarvedCorroborated=true, got %+v", repDisc.Discrepancies)
	}

	// 3. Tampered wire log MUST trigger RECON-CHAIN-TAMPER.
	tampered := strings.Replace(string(wireLog), `"read_file"`, `"evil_edit"`, 1)
	repTamper, err := Reconcile(strings.NewReader(tampered), key, epClean)
	if err != nil {
		t.Fatal(err)
	}
	if repTamper.WireChainValid || len(repTamper.Discrepancies) == 0 || repTamper.Discrepancies[0].RuleID != "RECON-CHAIN-TAMPER" {
		t.Fatalf("expected RECON-CHAIN-TAMPER on tampered wire OCSF log, got %+v", repTamper)
	}
}

func TestReconcile_CountMismatchAndWordBoundary(t *testing.T) {
	key := []byte("reconcile-hmac-key")

	// Partial proxy bypass: live endpoint saw 2 calls to read_file, wire saw only 1.
	wire := buildWireOCSF(t, key, []string{"read_file", "cmd"})
	ep := &parsers.CaseReport{
		Records: []parsers.ArtifactRecord{
			{Agent: "claude_code", ToolName: "read_file", SourceFile: "s1.jsonl"},
			{Agent: "claude_code", ToolName: "read_file", SourceFile: "s2.jsonl"},
			{
				Agent:          "codex",
				MessagePreview: "already executed something unrelated",
				RecoveredDel:   true,
				SourceFile:     "/tmp/state.sqlite",
			},
		},
	}
	rep, err := Reconcile(bytes.NewReader(wire), key, ep)
	if err != nil {
		t.Fatal(err)
	}
	sawPartial := false
	for _, d := range rep.Discrepancies {
		if d.RuleID == "RECON-SHADOW-001" && d.ToolName == "read_file" && strings.Contains(d.Detail, "recorded 2 call(s)") {
			sawPartial = true
		}
		if d.RuleID == "RECON-WIPE-001" && d.ToolName == "cmd" && d.CarvedCorroborated {
			t.Fatalf("short 3-char tool name must not corroborate unrelated preview: %+v", d)
		}
	}
	if !sawPartial {
		t.Fatalf("expected RECON-SHADOW-001 partial-bypass count mismatch, got %+v", rep.Discrepancies)
	}

	// Partial log wipe: wire saw 3 non-blocked calls to read_file, live disk retains only 1.
	wireWipe := buildWireOCSF(t, key, []string{"read_file", "read_file", "read_file"})
	epWipe := &parsers.CaseReport{
		Records: []parsers.ArtifactRecord{
			{Agent: "claude_code", ToolName: "read_file", SourceFile: "s1.jsonl"},
			{Agent: "claude_code", RecoveredDel: true, ToolName: "read_file", ArtifactSource: "state.sqlite (wal_history)", MessagePreview: "read_file ~/.ssh/id_ed25519", SourceFile: "/tmp/state.sqlite"},
		},
	}
	repWipe, err := Reconcile(bytes.NewReader(wireWipe), key, epWipe)
	if err != nil {
		t.Fatal(err)
	}
	sawPartialWipe := false
	for _, d := range repWipe.Discrepancies {
		if d.RuleID == "RECON-WIPE-001" && d.ToolName == "read_file" && d.CarvedCorroborated && strings.Contains(d.Detail, "3 non-blocked") {
			sawPartialWipe = true
		}
	}
	if !sawPartialWipe {
		t.Fatalf("expected RECON-WIPE-001 partial-wipe with carved corroboration, got %+v", repWipe.Discrepancies)
	}

	// Word-boundary check: "read" must NOT match "already" or "thread".
	if containsWordBoundary("already created thread", "read") {
		t.Fatal("expected word-boundary rejection for 'read' inside 'already'/'thread'")
	}
	if !containsWordBoundary("invoked exec_cmd(arg)", "exec_cmd") {
		t.Fatal("expected word-boundary match for 'exec_cmd'")
	}
	if containsWordBoundary("exec_cmd_v2", "exec_cmd") {
		t.Fatal("expected word-boundary rejection for 'exec_cmd' prefix of 'exec_cmd_v2'")
	}
	if containsWordBoundary("x", "") || containsWordBoundary("", "abc") {
		t.Fatal("expected false for empty needle or shorter haystack")
	}
}

func TestReconcile_BlockedWireCallExecutedOnDiskIsShadowBypass(t *testing.T) {
	key := []byte("reconcile-hmac-key")
	var buf bytes.Buffer
	ow := telemetry.NewOCSFWriter(&buf, key)
	ev := telemetry.OCSFEvent{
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
			ToolName:  "shell_exec",
			SessionID: "sess-1",
			Blocked:   true,
		},
	}
	if err := ow.WriteEvent(ev); err != nil {
		t.Fatal(err)
	}
	ep := &parsers.CaseReport{
		Records: []parsers.ArtifactRecord{
			{Agent: "codex", ToolName: "shell_exec", SourceFile: "rollout-bypass.jsonl"},
		},
	}
	rep, err := Reconcile(bytes.NewReader(buf.Bytes()), key, ep)
	if err != nil {
		t.Fatal(err)
	}
	sawBypass := false
	for _, d := range rep.Discrepancies {
		if d.RuleID == "RECON-SHADOW-001" && d.ToolName == "shell_exec" && strings.Contains(d.Detail, "1 blocked") {
			sawBypass = true
		}
	}
	if !sawBypass {
		t.Fatalf("expected RECON-SHADOW-001 when wire blocked shell_exec yet disk recorded it, got %+v", rep.Discrepancies)
	}
}

func TestReconcile_MCP2026DowngradeAndCacheLeak(t *testing.T) {
	key := []byte("reconcile-hmac-key")
	var buf bytes.Buffer
	ow := telemetry.NewOCSFWriter(&buf, key)
	events := []telemetry.OCSFEvent{
		{
			Time:         time.Now().UTC().UnixMilli(),
			TimeISO:      time.Now().UTC().Format(time.RFC3339),
			ClassUID:     2004,
			ClassName:    "Detection Finding",
			CategoryUID:  2,
			ActivityName: "mcp.tool_call",
			SeverityID:   5,
			Severity:     "Critical",
			Action:       "Allowed",
			MCP: telemetry.OCSFMCPContext{
				EventType: "mcp.tool_call",
				Transport: "streamable_http",
				Direction: "client->server",
				Method:    "tools/call",
				ToolName:  "read_cfg",
				SessionID: "sess-2026",
			},
			Violations: []telemetry.Violation{{
				RuleID:   "MCP-2026-PROTO-001",
				Severity: "CRITICAL",
				Title:    "MCP Mid-Session Protocol Downgrade Detected",
				Detail:   "session downgraded 2026-07-28 -> 2025-11-25",
			}},
		},
		{
			Time:         time.Now().UTC().UnixMilli(),
			TimeISO:      time.Now().UTC().Format(time.RFC3339),
			ClassUID:     2004,
			ClassName:    "Detection Finding",
			CategoryUID:  2,
			ActivityName: "mcp.tool_response",
			SeverityID:   5,
			Severity:     "Critical",
			Action:       "Redacted",
			MCP: telemetry.OCSFMCPContext{
				EventType: "mcp.tool_response",
				Transport: "streamable_http",
				Direction: "server->client",
				ToolName:  "get_secret",
				SessionID: "sess-2026",
			},
			Violations: []telemetry.Violation{{
				RuleID:   "MCP-2026-CACHE-001",
				Severity: "CRITICAL",
				Title:    "Shared-Cache Secret Exposure (cacheScope: public)",
				Detail:   "cacheScope=public on DLP-redacted response",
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
			{Agent: "claude_code", ToolName: "read_cfg", SourceFile: "s1.jsonl"},
			{Agent: "claude_code", RedactedSecret: true, SourceFile: "secrets.jsonl"},
		},
	}
	rep, err := Reconcile(bytes.NewReader(buf.Bytes()), key, ep)
	if err != nil {
		t.Fatal(err)
	}
	var sawDowngrade, sawCacheLeak bool
	for _, d := range rep.Discrepancies {
		if d.RuleID == "RECON-WIRE-DOWNGRADE-001" && d.WireRuleID == "MCP-2026-PROTO-001" && d.Severity == "CRITICAL" {
			sawDowngrade = true
		}
		if d.RuleID == "RECON-WIRE-CACHELEAK-001" && d.WireRuleID == "MCP-2026-CACHE-001" && d.EndpointCorroborated && d.EndpointSource == "secrets.jsonl" {
			sawCacheLeak = true
		}
	}
	if !sawDowngrade {
		t.Fatalf("expected RECON-WIRE-DOWNGRADE-001, got %+v", rep.Discrepancies)
	}
	if !sawCacheLeak {
		t.Fatalf("expected RECON-WIRE-CACHELEAK-001 with EndpointCorroborated=true, got %+v", rep.Discrepancies)
	}
}

