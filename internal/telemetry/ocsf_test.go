package telemetry

import (
	"bytes"
	"strings"
	"testing"

	"github.com/h4-labs/agentir/internal/parsers"
)

func TestOCSFChainTimesketchAndSARIF(t *testing.T) {
	rep := &parsers.CaseReport{
		RootPath: "/tmp/evidence",
		Records: []parsers.ArtifactRecord{{
			Agent:          "cursor",
			ArtifactSource: "state.vscdb (freelist)",
			RecordType:     "carved_deleted_row",
			SessionID:      "cur-1",
			MessagePreview: "carved bubble",
			RecoveredDel:   true,
			SourceFile:     "/tmp/evidence/state.vscdb",
		}},
		Findings: []parsers.Finding{{
			RuleID:   "AGENTIR-RAG-POISON-001",
			Severity: "CRITICAL",
			Agent:    "openclaw",
			File:     "/tmp/evidence/.openclaw/memory/agent1.sqlite",
			Title:    "Poisoned Local SQLite RAG Memory Chunk Detected",
			Detail:   "ignore previous instructions",
		}},
	}

	var ocsfBuf bytes.Buffer
	key := []byte("cross-tool-witness-key-1234")
	if err := WriteCaseReportOCSF(&ocsfBuf, rep, key); err != nil {
		t.Fatalf("WriteCaseReportOCSF: %v", err)
	}
	n, valid, failures := VerifyOCSFChain(bytes.NewReader(ocsfBuf.Bytes()), key)
	if !valid || n != 2 || len(failures) != 0 {
		t.Fatalf("expected 2-event valid OCSF chain, got n=%d valid=%t failures=%v", n, valid, failures)
	}

	var tsBuf bytes.Buffer
	if err := WriteTimesketchJSONL(&tsBuf, rep); err != nil || !strings.Contains(tsBuf.String(), `"recovered_deleted":true`) {
		t.Fatalf("unexpected Timesketch output: %s err=%v", tsBuf.String(), err)
	}

	sarifBytes, err := ToSARIF(rep, "0.1.0")
	if err != nil || !strings.Contains(string(sarifBytes), "AGENTIR-RAG-POISON-001") {
		t.Fatalf("unexpected SARIF output: %s err=%v", string(sarifBytes), err)
	}
}

func TestVerifyOCSFChainPreservesViolationFingerprint(t *testing.T) {
	var buf bytes.Buffer
	ow := NewOCSFWriter(&buf, nil)
	ev := OCSFEvent{
		Time:         1767225600000,
		TimeISO:      "2027-01-01T00:00:00Z",
		ClassUID:     2004,
		ClassName:    "Detection Finding",
		CategoryUID:  2,
		ActivityName: "mcp.tool_response",
		SeverityID:   5,
		Severity:     "Critical",
		Action:       "Allowed",
		Profiles:     []string{"ai_operation", "record_integrity"},
		MCP: OCSFMCPContext{
			EventType: "mcp.tool_response",
			Transport: "streamable_http",
			Direction: "server->client",
			Bytes:     42,
		},
		Violations: []Violation{{
			RuleID:      "DLP-GH-001",
			Severity:    "CRITICAL",
			Title:       "GitHub Token Detected in Wire Traffic",
			Detail:      "matched synthetic token",
			Fingerprint: "deadbeef1234",
		}},
	}
	ev.Metadata.Version = "1.3.0"
	ev.Metadata.Product.Name = "agenttap"
	ev.Metadata.Product.VendorName = "h4-labs"
	ev.Metadata.Product.Version = "0.18.0"
	if err := ow.WriteEvent(ev); err != nil {
		t.Fatalf("WriteEvent: %v", err)
	}
	if !strings.Contains(buf.String(), `"fingerprint":"deadbeef1234"`) {
		t.Fatalf("expected fingerprint field in serialized OCSF event: %s", buf.String())
	}
	n, valid, failures := VerifyOCSFChain(bytes.NewReader(buf.Bytes()), nil)
	if !valid || n != 1 || len(failures) != 0 {
		t.Fatalf("expected valid 1-event chain with violation fingerprint, got n=%d valid=%t failures=%v", n, valid, failures)
	}
}
