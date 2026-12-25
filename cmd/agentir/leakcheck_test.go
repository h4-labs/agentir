package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestRunLeakCheck_FormatsAttestAndInvalidFlag(t *testing.T) {
	emptyRoot := t.TempDir()
	if rc := runLeakCheck([]string{"--root", emptyRoot, "--format", "bogus"}); rc != 2 {
		t.Fatalf("expected exit 2 for invalid --format, got %d", rc)
	}

	attEmpty := filepath.Join(t.TempDir(), "att_empty.json")
	if rc := runLeakCheck([]string{"--root", emptyRoot, "--format", "attest", "--out", attEmpty}); rc != 0 {
		t.Fatalf("expected exit 0 for empty root attest, got %d", rc)
	}
	b, err := os.ReadFile(attEmpty)
	if err != nil {
		t.Fatal(err)
	}
	var att map[string]any
	if err := json.Unmarshal(b, &att); err != nil {
		t.Fatal(err)
	}
	if att["verdict"] != "INCOMPLETE" {
		t.Fatalf("expected INCOMPLETE verdict on empty root, got %v", att["verdict"])
	}

	// Dirty synthetic home with a runtime-synthesized fake token.
	dirtyRoot := t.TempDir()
	claudeDir := filepath.Join(dirtyRoot, ".claude")
	if err := os.MkdirAll(claudeDir, 0o700); err != nil {
		t.Fatal(err)
	}
	fakeTok := "gh" + "p_" + "A1b2C3d4E5f6G7h8I9j0K1L2M3N4O5P6Q7R8"
	if err := os.WriteFile(filepath.Join(claudeDir, "history.jsonl"), []byte(`{"display":"tok `+fakeTok+`"}`+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	for _, fmtName := range []string{"text", "markdown", "json", "sarif", "attest"} {
		out := filepath.Join(t.TempDir(), "out."+fmtName)
		if rc := runLeakCheck([]string{"--root", dirtyRoot, "--format", fmtName, "--out", out}); rc != 1 {
			t.Fatalf("expected exit 1 on exposed secret for format=%s, got %d", fmtName, rc)
		}
		raw, err := os.ReadFile(out)
		if err != nil || len(raw) == 0 {
			t.Fatalf("expected non-empty output for %s (err=%v)", fmtName, err)
		}
		if strings.Contains(string(raw), fakeTok) {
			t.Fatalf("raw secret leaked in leakcheck --format %s output", fmtName)
		}
	}
}
