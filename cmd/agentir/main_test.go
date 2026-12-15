package main

import (
	"os"
	"path/filepath"
	"testing"
)

func TestCLI_CollectAndVerifyChain(t *testing.T) {
	tmp := t.TempDir()
	claudeDir := filepath.Join(tmp, ".claude")
	if err := os.MkdirAll(claudeDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(claudeDir, "history.jsonl"), []byte(`{"display":"build project","sessionId":"s1"}`+"\n"), 0600); err != nil {
		t.Fatal(err)
	}

	ocsfOut := filepath.Join(tmp, "out.jsonl")
	tsOut := filepath.Join(tmp, "ts.jsonl")
	sarifOut := filepath.Join(tmp, "out.sarif")

	rc := runCollect([]string{"--root", tmp, "--ocsf", ocsfOut, "--timesketch", tsOut, "--sarif", sarifOut, "--hmac-key", "test-hmac-key-12345"})
	if rc != 0 {
		t.Fatalf("expected clean collect rc=0, got %d", rc)
	}
	if rc := runVerifyChain([]string{"--ocsf", ocsfOut, "--hmac-key", "test-hmac-key-12345"}); rc != 0 {
		t.Fatalf("expected verify-chain rc=0, got %d", rc)
	}
}
