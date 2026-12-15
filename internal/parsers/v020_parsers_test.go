package parsers

import (
	"compress/gzip"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

func TestParsers_v020_Gzip_ToolUse_PEM_Preview_Manifest_And_StrictCodex(t *testing.T) {
	pemKey := "-----BEGIN RSA PRIVATE KEY-----\nMIIEfakeLine1\nMIIEfakeLine2\n-----END RSA PRIVATE KEY-----"
	redacted, did := ScrubSecrets("before\n" + pemKey + "\nafter")
	if !did || strings.Contains(redacted, "MIIEfakeLine1") || !strings.Contains(redacted, "after") {
		t.Fatalf("expected full multiline PEM block redacted, got %q", redacted)
	}

	// Rune-safe Preview on multibyte UTF-8 must not produce invalid UTF-8 splits.
	utf8Str := strings.Repeat("áéíóú🔐", 20)
	prev := Preview(utf8Str, 25)
	if len([]rune(prev)) > 25 {
		t.Fatalf("expected rune-bounded preview <= 25 runes, got %d (%q)", len([]rune(prev)), prev)
	}

	home := t.TempDir()

	// Compressed Claude Code *.jsonl.gz with tool_use + native timestamp.
	claudeProj := filepath.Join(home, ".claude", "projects", "ws")
	if err := os.MkdirAll(claudeProj, 0o755); err != nil {
		t.Fatal(err)
	}
	gzPath := filepath.Join(claudeProj, "session-1.jsonl.gz")
	gf, err := os.Create(gzPath)
	if err != nil {
		t.Fatal(err)
	}
	gw := gzip.NewWriter(gf)
	_, _ = gw.Write([]byte(`{"timestamp":"2026-12-15T04:10:00Z","sessionId":"claude-s1","type":"assistant","message":{"content":[{"type":"tool_use","name":"bash_exec","input":{"command":"ls -la"}}]}}` + "\n"))
	_ = gw.Close()
	_ = gf.Close()

	// Strict Codex threads check: noise in logs_*.sqlite must NOT trigger false AGENTIR-ANTIFORENSICS-001.
	if py, err := exec.LookPath("python3"); err == nil {
		codexDir := filepath.Join(home, ".codex")
		_ = os.MkdirAll(codexDir, 0o755)
		logsDB := filepath.Join(codexDir, "logs_1.sqlite")
		pyScript := `
import sqlite3, sys
c = sqlite3.connect(sys.argv[1])
c.execute("CREATE TABLE log_entries (tag TEXT, msg TEXT);")
c.execute("INSERT INTO log_entries VALUES ('noise_token_123456', 'normal internal log message');")
c.commit()
c.close()
`
		if out, cerr := exec.Command(py, "-c", pyScript, logsDB).CombinedOutput(); cerr != nil {
			t.Fatalf("sqlite fixture failed: %v\n%s", cerr, string(out))
		}
	}

	rep := CollectAll(CollectOptions{RootPath: home})
	if rep.GeneratedAt == "" {
		t.Fatal("expected CaseReport.GeneratedAt populated")
	}
	if len(rep.FileManifest) == 0 {
		t.Fatal("expected non-empty CaseReport.FileManifest with SHA-256 checksums")
	}
	foundGzipTool := false
	for _, rec := range rep.Records {
		if rec.Agent == "claude_code" && rec.ToolName == "bash_exec" && rec.Timestamp == "2026-12-15T04:10:00Z" {
			foundGzipTool = true
		}
	}
	if !foundGzipTool {
		t.Fatalf("expected compressed *.jsonl.gz tool_use extraction with native timestamp; records=%+v", rep.Records)
	}
	for _, f := range rep.Findings {
		if f.RuleID == "AGENTIR-ANTIFORENSICS-001" {
			t.Fatalf("unexpected false-positive AGENTIR-ANTIFORENSICS-001 from non-threads table: %+v", f)
		}
	}
}
