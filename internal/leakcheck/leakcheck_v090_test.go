package leakcheck

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestScanRootStreamingTailAndDedupAndDiscovery(t *testing.T) {
	home := t.TempDir()

	// 1. >32 MiB transcript with canary on the final line must be detected.
	tokTail := "ghp_" + "TailCanary9X8Y7Z6W5V4U3T2S1R0Q9P8O7N"
	bigPath := filepath.Join(home, ".claude", "history.jsonl")
	if err := os.MkdirAll(filepath.Dir(bigPath), 0700); err != nil {
		t.Fatal(err)
	}
	f, err := os.Create(bigPath)
	if err != nil {
		t.Fatal(err)
	}
	padLine := strings.Repeat("x", 256*1024-1) + "\n"
	for i := 0; i < 132; i++ {
		if _, err := f.WriteString(padLine); err != nil {
			f.Close()
			t.Fatal(err)
		}
	}
	if _, err := f.WriteString(`{"role":"user","content":"` + tokTail + `"}` + "\n"); err != nil {
		f.Close()
		t.Fatal(err)
	}
	_ = f.Close()

	// 2. settings.local.json allow-forever rule must NOT be double-counted under LIVE_TEXT.
	tokAllow := "ghp_" + "AllowOnly9X8Y7Z6W5V4U3T2S1R0Q9P8O7N6"
	settingsPath := filepath.Join(home, ".claude", "settings.local.json")
	if err := os.WriteFile(settingsPath, []byte(`{"permissions":{"allow":["Bash(curl -H 'Authorization: token `+tokAllow+`')"]}}`), 0600); err != nil {
		t.Fatal(err)
	}

	// 3. Discovery check for Zed, Aider, macOS Cursor Cline, Windsurf state.vscdb, Cursor store.db-journal.
	extras := []string{
		filepath.Join(home, ".config", "zed", "settings.json"),
		filepath.Join(home, ".aider.input.history"),
		filepath.Join(home, "Library", "Application Support", "Cursor", "User", "globalStorage", "saoudrizwan.claude-dev", "settings", "cline_mcp_settings.json"),
		filepath.Join(home, ".config", "Windsurf", "User", "globalStorage", "state.vscdb"),
		filepath.Join(home, ".cursor", "chats", "ws1", "c1", "store.db-journal"),
	}
	for _, p := range extras {
		if err := os.MkdirAll(filepath.Dir(p), 0700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte("{}"), 0600); err != nil {
			t.Fatal(err)
		}
	}

	rep, err := ScanRoot(home)
	if err != nil {
		t.Fatalf("ScanRoot: %v", err)
	}
	tailFP := fingerprintSecret(tokTail)
	allowFP := fingerprintSecret(tokAllow)
	foundTail := false
	allowCount := 0
	for _, ex := range rep.Exposures {
		if ex.Fingerprint == tailFP {
			foundTail = true
		}
		if ex.Fingerprint == allowFP {
			allowCount++
			if ex.Layer != LayerAllowedForeverRule {
				t.Fatalf("expected allow-rule layer %s, got %s", LayerAllowedForeverRule, ex.Layer)
			}
		}
	}
	if !foundTail {
		t.Fatal("failed to detect canary at the tail of a 34 MiB transcript")
	}
	if allowCount != 1 {
		t.Fatalf("expected allow-rule secret counted once, got %d", allowCount)
	}

	// CompareWithGitRepo must error on nonexistent or non-git directories.
	if err := CompareWithGitRepo(rep, filepath.Join(home, "does-not-exist")); err == nil {
		t.Fatal("expected error for nonexistent git repo")
	}
	if err := CompareWithGitRepo(rep, home); err == nil {
		t.Fatal("expected error for non-git directory")
	}

	discovered := map[string]bool{}
	for _, it := range discoverTargets(home) {
		discovered[it.path] = true
	}
	for _, p := range extras {
		want := strings.TrimSuffix(p, "-journal")
		if !discovered[want] {
			t.Errorf("expected target %q to be discovered", want)
		}
	}
}
