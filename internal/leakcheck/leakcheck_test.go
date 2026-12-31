package leakcheck

import (
	"encoding/json"
	"os"
	"os/exec"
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

func TestCommunityGitleaksRulesLoadedAndFire(t *testing.T) {
	if TotalRuleCount() < 200 {
		t.Fatalf("expected >=200 total rules (built-in + Gitleaks MIT), got %d", TotalRuleCount())
	}
	// Databricks PAT (not in original 19 DefaultRules; covered by Gitleaks MIT rulepack).
	dbx := "dapi" + "9f8e7d6c5b4a32109876543210fedcba"
	matches := ScanText("DATABRICKS_TOKEN=" + dbx)
	if len(matches) == 0 {
		t.Fatalf("expected Gitleaks community rule to detect Databricks token, got 0 matches")
	}
}

func TestCompareWithGitRepoClassifiesHistory(t *testing.T) {
	home := t.TempDir()
	repo := t.TempDir()

	keyRemoved := "sk-ant-api03-R9mN2pQ5rS8tV1wX4yZ7aB0cD3eF6gH9"
	keyInHead := "sk-proj-H4nB7vC2xZ5lK8jH1gF4dS7aP0oI3uY6"
	keyAgentOnly := "ghp_A1x2C3v4B5n6M7a8S9d0F1g2H3j4K5l6Q7w8"

	// Put all 3 keys into agent store
	if err := os.WriteFile(filepath.Join(home, ".mcp.json"), []byte(keyRemoved+"\n"+keyInHead+"\n"+keyAgentOnly+"\n"), 0600); err != nil {
		t.Fatal(err)
	}

	run := func(args ...string) {
		cmd := exec.Command("git", append([]string{"-C", repo}, args...)...)
		cmd.Env = append(os.Environ(),
			"GIT_AUTHOR_NAME=test", "GIT_AUTHOR_EMAIL=t@example.com",
			"GIT_COMMITTER_NAME=test", "GIT_COMMITTER_EMAIL=t@example.com",
		)
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("git %v failed: %v\n%s", args, err, out)
		}
	}
	run("init")
	if err := os.WriteFile(filepath.Join(repo, "app.env"), []byte("A="+keyRemoved+"\nB="+keyInHead+"\n"), 0600); err != nil {
		t.Fatal(err)
	}
	run("add", "app.env")
	run("commit", "-m", "add keys")
	// Remove keyRemoved in commit 2 (still in git history!)
	if err := os.WriteFile(filepath.Join(repo, "app.env"), []byte("B="+keyInHead+"\n"), 0600); err != nil {
		t.Fatal(err)
	}
	run("add", "app.env")
	run("commit", "-m", "remove key A")

	rep, err := ScanRoot(home)
	if err != nil {
		t.Fatal(err)
	}
	if err := CompareWithGitRepo(rep, repo); err != nil {
		t.Fatal(err)
	}
	got := map[string]string{}
	for _, k := range rep.Keys {
		got[k.Fingerprint] = k.GitStatus
	}
	if got[fingerprintSecret(keyRemoved)] != "REMOVED_FROM_GIT_BUT_IN_AGENT" {
		t.Fatalf("keyRemoved status mismatch: %v", got)
	}
	if got[fingerprintSecret(keyInHead)] != "STILL_IN_GIT_HEAD" {
		t.Fatalf("keyInHead status mismatch: %v", got)
	}
	if got[fingerprintSecret(keyAgentOnly)] != "AGENT_ONLY" {
		t.Fatalf("keyAgentOnly status mismatch: %v", got)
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

func TestScanTextDetectsV0120AIAndInfraTokens(t *testing.T) {
	samples := []struct {
		wantKind string
		token    string
	}{
		{"cerebras_api_key", "csk-" + "a1B2c3D4e5F6g7H8i9J0k1L2m3N4o5P6q7R8s9T0u1V2w3X4"},
		{"together_api_key", "tgp_v1_" + "AbCdEfGhIjKlMnOpQrStUvWxYz0123456789_-xy"},
		{"wandb_api_key", "wandb_v1_" + "9f8e7d6c5b4a32109876543210fedcbaAbCdEfGh"},
		{"neon_api_key", "napi_" + "a1b2c3d4e5f6g7h8i9j0k1l2m3n4o5p6q7r8s9t0u1v2w3x4y5z6a7b8c9d0"},
		{"voyage_api_key", "pa-" + "ZyXwVuTsRqPoNmLkJiHgFeDcBa0123456789_-abcd"},
	}
	for _, tc := range samples {
		t.Run(tc.wantKind, func(t *testing.T) {
			hits := ScanText("KEY=" + tc.token)
			found := false
			for _, h := range hits {
				if h.Kind == tc.wantKind {
					found = true
					if strings.Contains(h.Mask, tc.token[len(tc.token)-8:]) {
						t.Fatalf("mask leaked suffix for %s: %q", tc.wantKind, h.Mask)
					}
				}
			}
			if !found {
				t.Fatalf("expected %s match, got %+v", tc.wantKind, hits)
			}
		})
	}
	if len(ScanText("KEY="+"csk-"+"short")) != 0 {
		t.Fatal("expected short cerebras placeholder not to match")
	}
	if TotalRuleCount() != 251 {
		t.Fatalf("expected 251 total rules, got %d", TotalRuleCount())
	}
}
