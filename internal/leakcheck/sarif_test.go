package leakcheck

import (
	"encoding/json"
	"path/filepath"
	"strings"
	"testing"
)

func TestReportToSARIF(t *testing.T) {
	root := t.TempDir()
	rawTok := "ghp_" + "9X8Y7Z6W5V4U3T2S1R0Q9P8O7N6M5L4K3J2I"
	fp := fingerprintSecret(rawTok)
	rep := &Report{
		RootPath: root,
		Exposures: []Exposure{{
			Kind:        "github_pat",
			Severity:    "CRITICAL",
			Fingerprint: fp,
			Mask:        maskSecret(rawTok, 8),
			RotateURL:   "https://github.com/settings/tokens",
			Agent:       "claude_code",
			Layer:       LayerDeletedWALHistory,
			DeletedOnly: true,
			SourceFile:  filepath.Join(root, ".claude", "history.jsonl"),
		}},
	}
	b, err := rep.ToSARIF("0.8.1")
	if err != nil {
		t.Fatalf("ToSARIF: %v", err)
	}
	if strings.Contains(string(b), rawTok) {
		t.Fatal("raw token leaked into SARIF output")
	}
	var doc struct {
		Version string `json:"version"`
		Runs    []struct {
			Results []struct {
				RuleID              string            `json:"ruleId"`
				Level               string            `json:"level"`
				PartialFingerprints map[string]string `json:"partialFingerprints"`
				Locations           []struct {
					PhysicalLocation struct {
						ArtifactLocation struct {
							URI string `json:"uri"`
						} `json:"artifactLocation"`
					} `json:"physicalLocation"`
				} `json:"locations"`
			} `json:"results"`
		} `json:"runs"`
	}
	if err := json.Unmarshal(b, &doc); err != nil {
		t.Fatalf("invalid SARIF JSON: %v", err)
	}
	if doc.Version != "2.1.0" || len(doc.Runs) != 1 || len(doc.Runs[0].Results) != 1 {
		t.Fatalf("unexpected SARIF envelope: %+v", doc)
	}
	res := doc.Runs[0].Results[0]
	if res.RuleID != "AGENTIR-GITHUB_PAT" || res.Level != "error" {
		t.Fatalf("unexpected rule/level: %+v", res)
	}
	if res.PartialFingerprints["secretSha256Prefix"] != fp {
		t.Fatalf("fingerprint mismatch: got %q want %q", res.PartialFingerprints["secretSha256Prefix"], fp)
	}
	if res.Locations[0].PhysicalLocation.ArtifactLocation.URI != ".claude/history.jsonl" {
		t.Fatalf("expected relative slash URI, got %q", res.Locations[0].PhysicalLocation.ArtifactLocation.URI)
	}
	// Ensure spaces and # in paths are percent-encoded in SARIF URIs.
	rep.Exposures[0].SourceFile = filepath.Join(root, "my dir", "chat#1.jsonl")
	b2, err := rep.ToSARIF("0.9.0")
	if err != nil {
		t.Fatalf("ToSARIF encoded: %v", err)
	}
	if !strings.Contains(string(b2), `"uri": "my%20dir/chat%231.jsonl"`) {
		t.Fatalf("expected percent-encoded SARIF URI, got:\n%s", b2)
	}
}
