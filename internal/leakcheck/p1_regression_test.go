package leakcheck

import (
	"bytes"
	"compress/gzip"
	"os"
	"path/filepath"
	"testing"
)

func TestScanRoot_GzippedLogsAndGoosePathsAndCorruptWAL(t *testing.T) {
	home := t.TempDir()

	// 1. Gzipped nested Claude Code transcript containing a synthetic GitHub PAT.
	claudeDir := filepath.Join(home, ".claude", "projects", "proj-a", "sub")
	if err := os.MkdirAll(claudeDir, 0o700); err != nil {
		t.Fatal(err)
	}
	var gzBuf bytes.Buffer
	gw := gzip.NewWriter(&gzBuf)
	_, _ = gw.Write([]byte(`{"msg":"token=` + "ghp_" + `AbCdEfGhIjKlMnOpQrStUvWxYz123456"}` + "\n"))
	_ = gw.Close()
	if err := os.WriteFile(filepath.Join(claudeDir, "session.jsonl.gz"), gzBuf.Bytes(), 0o600); err != nil {
		t.Fatal(err)
	}

	// 2. macOS/Windows Goose secrets.yaml path discovery.
	gooseDir := filepath.Join(home, "Library", "Application Support", "goose")
	if err := os.MkdirAll(gooseDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(gooseDir, "secrets.yaml"), []byte("OPENAI_API_KEY: sk-proj-ABCDEFGHIJKLMNOPQRSTUVWXYZ123456\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	// 3. Corrupt -wal sidecar triggers SkippedTargets (fail-closed attest).
	codexDir := filepath.Join(home, ".codex")
	if err := os.MkdirAll(codexDir, 0o700); err != nil {
		t.Fatal(err)
	}
	dbPath := filepath.Join(codexDir, "state_1.sqlite")
	if err := os.WriteFile(dbPath, []byte{}, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(dbPath+"-wal", bytes.Repeat([]byte("BADMAGIC"), 16), 0o600); err != nil {
		t.Fatal(err)
	}

	rep, err := ScanRoot(home)
	if err != nil {
		t.Fatal(err)
	}
	if rep.UniqueKeys < 2 {
		t.Fatalf("expected >= 2 unique leaked keys across gzip Claude + macOS Goose, got %d (%+v)", rep.UniqueKeys, rep.Keys)
	}
	if len(rep.SkippedTargets) == 0 {
		t.Fatalf("expected corrupt -wal sidecar to be recorded in SkippedTargets (fail-closed attest)")
	}
	sawWALErr := false
	for _, st := range rep.SkippedTargets {
		if st.Agent == "codex" && st.Path == dbPath {
			sawWALErr = true
		}
	}
	if !sawWALErr {
		t.Fatalf("expected SkippedTarget for codex corrupt WAL, got %+v", rep.SkippedTargets)
	}
}
