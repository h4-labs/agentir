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

func TestScanRootSingleLineOver8MiB(t *testing.T) {
	home := t.TempDir()
	p := filepath.Join(home, ".claude", "history.jsonl")
	if err := os.MkdirAll(filepath.Dir(p), 0700); err != nil {
		t.Fatal(err)
	}
	f, err := os.Create(p)
	if err != nil {
		t.Fatal(err)
	}
	// One continuous 9 MiB JSONL line (exceeds bufio.Scanner 8 MiB token limit) with secret at tail.
	pad := strings.Repeat("A", 1024*1024)
	for i := 0; i < 9; i++ {
		if _, err := f.WriteString(pad); err != nil {
			f.Close()
			t.Fatal(err)
		}
	}
	tok := "ghp_" + "HugeLine9X8Y7Z6W5V4U3T2S1R0Q9P8O7N"
	if _, err := f.WriteString(" " + tok + "\n"); err != nil {
		f.Close()
		t.Fatal(err)
	}
	_ = f.Close()

	rep, err := ScanRoot(home)
	if err != nil {
		t.Fatalf("ScanRoot: %v", err)
	}
	wantFP := fingerprintSecret(tok)
	for _, ex := range rep.Exposures {
		if ex.Fingerprint == wantFP {
			return
		}
	}
	t.Fatal("failed to detect secret past 8 MiB inside a single JSONL line")
}

func TestSourcegraphCommitSHANotFlaggedAndAssignedTokenFlagged(t *testing.T) {
	sha := "3bb12739e2b45a8f0c1d9e7a6b5c4d3e2f109876"
	// Even with "sourcegraph" on the same line, a bare 40-hex commit SHA must not match.
	benign := "Amp (Sourcegraph) workflow pin uses: actions/checkout@" + sha
	for _, m := range ScanText(benign) {
		if m.Kind == "sourcegraph-access-token" {
			t.Fatalf("unexpected sourcegraph FP on commit SHA: %+v", m)
		}
	}
	// Explicit assignment and sgp_-prefixed tokens must still be detected.
	if ms := ScanText("sourcegraph_token = " + sha); len(ms) == 0 {
		t.Fatal("expected explicit sourcegraph_token assignment to match")
	}
	sgp := "sgp" + "_0123456789abcdef_" + "abcdef0123456789abcdef0123456789abcdef01"
	if ms := ScanText("token=" + sgp); len(ms) == 0 {
		t.Fatal("expected sgp_-prefixed sourcegraph token to match")
	}

	// Cross-line isolation: keyword on line 1 must not taint line 2.
	home := t.TempDir()
	logPath := filepath.Join(home, ".claude", "history.jsonl")
	if err := os.MkdirAll(filepath.Dir(logPath), 0700); err != nil {
		t.Fatal(err)
	}
	content := "sourcegraph notes line\nuses: actions/checkout@" + sha + "\n"
	if err := os.WriteFile(logPath, []byte(content), 0600); err != nil {
		t.Fatal(err)
	}
	rep, err := ScanRoot(home)
	if err != nil {
		t.Fatalf("ScanRoot: %v", err)
	}
	if rep.UniqueKeys != 0 {
		t.Fatalf("expected 0 findings on benign two-line file, got %+v", rep.Keys)
	}
}

func TestScanRootRecordsSkippedCorruptSQLite(t *testing.T) {
	home := t.TempDir()
	dbPath := filepath.Join(home, ".cursor", "chats", "ws", "c1", "store.db")
	if err := os.MkdirAll(filepath.Dir(dbPath), 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(dbPath, []byte("not-a-sqlite-database-at-all"), 0600); err != nil {
		t.Fatal(err)
	}
	rep, err := ScanRoot(home)
	if err != nil {
		t.Fatalf("ScanRoot: %v", err)
	}
	if len(rep.SkippedTargets) == 0 {
		t.Fatalf("expected corrupt SQLite DB to be recorded in SkippedTargets, got %+v", rep)
	}
}
