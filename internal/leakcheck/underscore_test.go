package leakcheck

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestUnderscoreAdjacentSecretsDetectedAndRedacted(t *testing.T) {
	ghTok := "ghp_" + "9X8Y7Z6W5V4U3T2S1R0Q9P8O7N6M5L4K3J2I"
	awsTok := "AKIA" + "Q7W9X2M4K8P6V3N5"
	antTok := "sk-ant-api03-" + "AbCdEfGhIjKlMnOpQrStUvWxYz0123456789"
	line := "drop_" + ghTok + ".txt KEY_" + awsTok + "_END env_" + antTok + "_done"

	hits := ScanText(line)
	kinds := map[string]bool{}
	for _, h := range hits {
		kinds[h.Kind] = true
	}
	for _, want := range []string{"github_pat", "aws_access_key_id", "anthropic_api_key"} {
		if !kinds[want] {
			t.Fatalf("expected %s detected in underscore-adjacent text, got hits=%+v", want, hits)
		}
	}

	redacted, changed := RedactText(line)
	if !changed {
		t.Fatal("expected RedactText to report change")
	}
	for _, raw := range []string{ghTok, awsTok, antTok} {
		if strings.Contains(redacted, raw) {
			t.Fatalf("raw secret %q leaked in RedactText: %q", raw, redacted)
		}
	}
	if !strings.HasPrefix(redacted, "drop_[CREDENTIAL_REDACTED].txt KEY_[CREDENTIAL_REDACTED]_END") {
		t.Fatalf("expected delimiters preserved in RedactText, got %q", redacted)
	}

	// Back-to-back single-delimiter AWS tokens must both be detected and redacted.
	aws2 := "ASIA" + "R8V4C6B2N9M1L5K3"
	pair := awsTok + "," + aws2
	if got := ScanText(pair); len(got) != 2 {
		t.Fatalf("expected 2 AWS tokens in comma-separated pair, got %+v", got)
	}
	redPair, _ := RedactText(pair)
	if strings.Contains(redPair, awsTok) || strings.Contains(redPair, aws2) {
		t.Fatalf("raw token leaked in comma-separated pair: %q", redPair)
	}
}

func TestScanClaudeSettingsLocalPreservesDelimiters(t *testing.T) {
	td := t.TempDir()
	cfg := filepath.Join(td, "settings.local.json")
	ghTok := "ghp_" + "9X8Y7Z6W5V4U3T2S1R0Q9P8O7N6M5L4K3J2I"
	body := `{"permissions":{"allow":["Bash(curl -H Authorization:token_` + ghTok + ` https://example.com)"]}}`
	if err := os.WriteFile(cfg, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	rep := &Report{ByLayer: map[string]int{}}
	var exps []Exposure
	if err := scanClaudeSettingsLocal("claude_code", cfg, rep, func(e Exposure) { exps = append(exps, e) }); err != nil {
		t.Fatalf("scanClaudeSettingsLocal: %v", err)
	}
	if len(exps) != 1 || exps[0].Layer != LayerAllowedForeverRule {
		t.Fatalf("expected 1 ALLOWED_FOREVER_RULE exposure, got %+v", exps)
	}
	if len(rep.PermissiveRules) != 1 || strings.Contains(rep.PermissiveRules[0], ghTok) {
		t.Fatalf("expected redacted permissive rule, got %+v", rep.PermissiveRules)
	}
}
