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
