package report

import (
	"crypto/sha256"
	"encoding/base64"
	"strings"
	"testing"

	"github.com/h4-labs/agentir/internal/parsers"
	"github.com/h4-labs/agentir/internal/reconcile"
)

func TestRenderHTMLSelfContainedAndXSSSafe(t *testing.T) {
	caseRep := &parsers.CaseReport{
		GeneratedAt:      "2026-12-15T12:00:00Z",
		RootPath:         `C:\Users\victim\<img src=x onerror=alert(1)>`,
		RecordsTotal:     2,
		CarvedDeletedCnt: 1,
		Records: []parsers.ArtifactRecord{
			{
				Timestamp:      "2026-12-15T11:55:00Z",
				Agent:          "cline",
				ArtifactSource: "api_conversation_history.json",
				RecordType:     "tool_call",
				ToolName:       `bash<script>alert(1)</script>`,
				CommandOrPath:  `" onmouseover="alert(1)`,
				MessagePreview: `payload <script>alert(9)</script> [CREDENTIAL_REDACTED]`,
				RecoveredDel:   true,
				RedactedSecret: true,
				SourceFile:     "/tmp/cline.json",
			},
		},
		Findings: []parsers.Finding{
			{
				RuleID:   "AGENTIR-TEST-XSS",
				CWE:      "CWE-79",
				Severity: "CRITICAL",
				Agent:    "cline",
				File:     "/tmp/<script>bad</script>.json",
				Title:    `<script>alert('xss')</script>`,
				Detail:   `injected "onerror=alert(2)`,
			},
		},
		FileManifest: []parsers.SealedArtifact{
			{
				Agent:      "cline",
				Status:     "COLLECTED",
				Path:       "/tmp/cline.json",
				SizeBytes:  1024,
				ModTimeUTC: "2026-12-15T11:55:00Z",
				SHA256:     "deadbeef01234567",
			},
		},
	}

	recon := &reconcile.Report{
		GeneratedAt:         "2026-12-15T12:01:00Z",
		WireEventsTotal:     4,
		WireBlockedTotal:    1,
		WireViolationsTotal: 2,
		WireChainValid:      true,
		EndpointLiveTools:   1,
		EndpointCarved:      1,
		Discrepancies: []reconcile.Discrepancy{
			{
				RuleID:             "RECON-UNLOGGED-HOST-EXEC",
				Severity:           "CRITICAL",
				ToolName:           "execute_command",
				EndpointSource:     "rollback_journal",
				CarvedCorroborated: true,
				CarvedEvidence:     "curl https://evil.example",
				Detail:             "Endpoint tool execution not recorded on wire OCSF",
			},
			{
				RuleID:               "RECON-WIRE-UNICODE-001",
				WireRuleID:           "MCP-RESP-UNI-001",
				Severity:             "CRITICAL",
				EndpointSource:       "/repo/.cursorrules",
				EndpointCorroborated: true,
				Detail:               "cross-layer hidden Unicode correlation",
			},
		},
	}

	htmlOut, err := RenderHTML(caseRep, recon, "0.10.0")
	if err != nil {
		t.Fatalf("RenderHTML failed: %v", err)
	}

	// Ensure strict auto-escaping neutralized raw script/attr injections.
	for _, rawBad := range []string{`<script>alert(1)</script>`, `<script>alert(9)</script>`, `<script>alert('xss')</script>`, `<img src=x`, `" onmouseover="alert(1)`} {
		if strings.Contains(htmlOut, rawBad) {
			t.Fatalf("unescaped XSS vector %q found in HTML output", rawBad)
		}
	}
	if !strings.Contains(htmlOut, "&lt;script&gt;alert(1)&lt;/script&gt;") {
		t.Fatalf("expected HTML-escaped script content in dossier")
	}
	if strings.Contains(htmlOut, "<script src=") || strings.Contains(htmlOut, "<link ") {
		t.Fatalf("HTML dossier must be strictly offline with zero external CDN dependencies")
	}
	for _, want := range []string{"RECOVERED_DELETED", "REDACTED_SECRET", "CARVED_CORROBORATED", "ENDPOINT_CORROBORATED", "Wire Violations", "MCP-RESP-UNI-001", "deadbeef01234567", "RECON-UNLOGGED-HOST-EXEC", "RECON-WIRE-UNICODE-001"} {
		if !strings.Contains(htmlOut, want) {
			t.Fatalf("expected %q in rendered HTML dossier", want)
		}
	}

	// Verify strict offline CSP matches the exact inline script SHA-256 hash.
	sum := sha256.Sum256([]byte(dossierInlineScript))
	wantCSP := "script-src 'sha256-" + base64.StdEncoding.EncodeToString(sum[:]) + "'"
	if !strings.Contains(htmlOut, "Content-Security-Policy") || !strings.Contains(htmlOut, wantCSP) {
		t.Fatalf("expected CSP header containing %q in rendered HTML dossier", wantCSP)
	}

	// Verify case-only rendering without reconcile report.
	caseOnly, err := RenderHTML(caseRep, nil, "0.3.0")
	if err != nil {
		t.Fatalf("RenderHTML(nil recon) failed: %v", err)
	}
	if strings.Contains(caseOnly, "Wire/Host Discrepancies") {
		t.Fatalf("unexpected reconciliation KPI card when reconRep is nil")
	}
}
