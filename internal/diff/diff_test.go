package diff

import (
	"encoding/json"
	"encoding/xml"
	"strings"
	"testing"

	"github.com/h4-labs/agentir/internal/parsers"
)

func TestComputeVerdictsAndAntisymmetry(t *testing.T) {
	base := &parsers.CaseReport{
		CarvedDeletedCnt: 1,
		Findings: []parsers.Finding{
			{RuleID: "AIR-RAG-001", Severity: "HIGH", Agent: "openclaw", File: "mem.sqlite", Title: "Prompt override"},
		},
		Records: []parsers.ArtifactRecord{
			{Agent: "claude_code", ArtifactSource: "history.jsonl", SourceFile: "h.jsonl", RedactedSecret: true},
		},
	}
	head := &parsers.CaseReport{
		CarvedDeletedCnt: 2,
		Findings: []parsers.Finding{
			{RuleID: "AIR-HOOK-002", Severity: "CRITICAL", Agent: "cursor", File: "hooks.json", Title: "<script>alert(1)</script>"},
		},
	}

	r := Compute("base.json", base, "head.json", head)
	if r.Schema != "agentir-diff/v1" {
		t.Fatalf("unexpected schema %q", r.Schema)
	}
	if r.Verdict != "mixed" {
		t.Fatalf("expected mixed verdict, got %q", r.Verdict)
	}
	if r.IntroducedCount != 1 || r.FixedCount != 2 || r.PersistedCount != 0 {
		t.Fatalf("unexpected counts: %+v", r)
	}
	if r.RegressionScore != 350 {
		t.Fatalf("expected score 350 (300 critical + 50 carved), got %d", r.RegressionScore)
	}

	rev := Compute("head.json", head, "base.json", base)
	if rev.IntroducedCount != r.FixedCount || rev.FixedCount != r.IntroducedCount {
		t.Fatalf("antisymmetry failed: %+v vs %+v", r, rev)
	}

	svg := RenderSVG(r)
	if strings.Contains(svg, "<script>") || !strings.Contains(svg, "&lt;script&gt;alert(1)&lt;/script&gt;") {
		t.Fatalf("SVG XSS escape failed: %s", svg)
	}
	if err := xml.Unmarshal([]byte(svg), new(struct{})); err != nil {
		t.Fatalf("SVG not well-formed XML: %v", err)
	}

	clr := Compute("a", &parsers.CaseReport{}, "b", &parsers.CaseReport{})
	if clr.Verdict != "clear" || clr.RegressionScore != 0 {
		t.Fatalf("expected clear/0, got %+v", clr)
	}
	rem := Compute("a", base, "b", &parsers.CaseReport{})
	if rem.Verdict != "remediated" || rem.RegressionScore != 0 {
		t.Fatalf("expected remediated/0, got %+v", rem)
	}
}

func TestRenderSARIFAndJUnit(t *testing.T) {
	head := &parsers.CaseReport{
		Findings: []parsers.Finding{
			{RuleID: "AIR-XSS-001", Severity: "CRITICAL", Agent: "cursor", File: "a<1>.json", Title: "<script>alert(1)</script>"},
		},
		Records: []parsers.ArtifactRecord{
			{Agent: "claude_code", ArtifactSource: "hist.jsonl", SourceFile: "hist.jsonl", RedactedSecret: true, MessagePreview: "sk-FAKE-NEVER-PRINT"},
		},
	}
	rep := Compute("base.json", &parsers.CaseReport{}, "head.json", head)
	sarifRaw, err := RenderSARIF(rep)
	if err != nil {
		t.Fatalf("RenderSARIF: %v", err)
	}
	if strings.Contains(sarifRaw, "sk-FAKE-NEVER-PRINT") {
		t.Fatalf("SARIF leaked raw secret text")
	}
	var sarif struct {
		Version string `json:"version"`
		Runs    []struct {
			Results []struct {
				RuleID              string            `json:"ruleId"`
				PartialFingerprints map[string]string `json:"partialFingerprints"`
			} `json:"results"`
		} `json:"runs"`
	}
	if err := json.Unmarshal([]byte(sarifRaw), &sarif); err != nil {
		t.Fatalf("invalid SARIF JSON: %v", err)
	}
	if sarif.Version != "2.1.0" || len(sarif.Runs) != 1 || len(sarif.Runs[0].Results) != 2 {
		t.Fatalf("unexpected SARIF shape: %+v", sarif)
	}
	if sarif.Runs[0].Results[0].PartialFingerprints["primaryLocationLineHash"] == "" {
		t.Fatalf("missing primaryLocationLineHash fingerprint")
	}
	ju := RenderJUnit(rep)
	if strings.Contains(ju, "<script>") || strings.Contains(ju, "sk-FAKE-NEVER-PRINT") {
		t.Fatalf("JUnit unescaped XSS or leaked secret: %s", ju)
	}
	if err := xml.Unmarshal([]byte(ju), new(any)); err != nil {
		t.Fatalf("invalid JUnit XML: %v\n%s", err, ju)
	}
	if !strings.Contains(ju, `tests="2" failures="2"`) {
		t.Fatalf("unexpected JUnit counts: %s", ju)
	}
}
