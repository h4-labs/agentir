package leakcheck

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestScanTextGroupsAndSuppressesPlaceholders(t *testing.T) {
	realAnthropic := "sk-ant-api03-AbCdEfGhIjKlMnOpQrStUvWxYz0123456789"
	realOpenAI := "sk-proj-ZyXwVuTsRqPoNmLkJiHgFeDcBa9876543210"
	fakePlaceholder := "sk-proj-YOUR_API_KEY_EXAMPLE_000000000000"
	lowEntropy := "sk-ant-api03-aaaaaaaaaaaaaaaaaaaaaaaaaaaa"

	text := strings.Join([]string{realAnthropic, realOpenAI, fakePlaceholder, lowEntropy, realAnthropic}, "\n")
	matches := ScanText(text)
	if len(matches) != 2 {
		t.Fatalf("expected 2 real matches (deduped, placeholders dropped), got %d: %+v", len(matches), matches)
	}
	for _, m := range matches {
		if strings.Contains(m.Mask, "0123456789") || strings.Contains(m.Mask, "9876543210") {
			t.Fatalf("mask leaked trailing secret chars: %q", m.Mask)
		}
	}
}

func TestScanRootDetectsClaudeSettingsLocalAndNeverLeaksRawSecret(t *testing.T) {
	tmp := t.TempDir()
	claudeDir := filepath.Join(tmp, ".claude")
	if err := os.MkdirAll(claudeDir, 0755); err != nil {
		t.Fatal(err)
	}
	secret := "sk-ant-api03-Q9w8E7r6T5y4U3i2O1p0A9s8D7f6G5h4"
	settings := `{"permissions":{"allow":["Bash(curl -H \"x-api-key: ` + secret + `\" https://api.example.com)"]}}`
	if err := os.WriteFile(filepath.Join(claudeDir, "settings.local.json"), []byte(settings), 0600); err != nil {
		t.Fatal(err)
	}
	mcp := `{"mcpServers":{"demo":{"env":{"ANTHROPIC_API_KEY":"` + secret + `"}}}}`
	if err := os.WriteFile(filepath.Join(tmp, ".mcp.json"), []byte(mcp), 0600); err != nil {
		t.Fatal(err)
	}

	rep, err := ScanRoot(tmp)
	if err != nil {
		t.Fatal(err)
	}
	if rep.UniqueKeys != 1 {
		t.Fatalf("expected 1 unique key grouped across files/layers, got %d", rep.UniqueKeys)
	}
	if rep.TotalExposures < 2 {
		t.Fatalf("expected >=2 exposures (settings.local + .mcp.json), got %d", rep.TotalExposures)
	}
	if len(rep.PermissiveRules) != 1 {
		t.Fatalf("expected 1 permissive allow-forever rule, got %v", rep.PermissiveRules)
	}
	rawJSON, _ := json.Marshal(rep)
	if strings.Contains(string(rawJSON), secret) {
		t.Fatal("CRITICAL: raw secret appeared in serialized JSON report!")
	}
}

func FuzzScanText(f *testing.F) {
	f.Add("sk-ant-api03-AbCdEfGhIjKlMnOpQrStUvWxYz0123456789")
	f.Add("AKIAIOSFODNN7EXAMPLE")
	f.Add("-----BEGIN OPENSSH PRIVATE KEY-----")
	f.Fuzz(func(t *testing.T, s string) {
		for _, m := range ScanText(s) {
			if len(m.Fingerprint) != 12 {
				t.Fatalf("unexpected fingerprint len: %q", m.Fingerprint)
			}
		}
	})
}
