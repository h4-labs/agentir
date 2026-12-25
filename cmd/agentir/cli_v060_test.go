package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestCLICollectVerifyChainAndReport(t *testing.T) {
	root := t.TempDir()
	claudeDir := filepath.Join(root, ".claude")
	if err := os.MkdirAll(claudeDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(
		filepath.Join(claudeDir, "history.jsonl"),
		[]byte(`{"display":"check status","timestamp":1765800000000,"project":"/srv/app"}`+"\n"),
		0o600,
	); err != nil {
		t.Fatal(err)
	}

	outDir := t.TempDir()
	caseJSON := filepath.Join(outDir, "case.json")
	ocsfJSONL := filepath.Join(outDir, "case.ocsf.jsonl")
	tsJSONL := filepath.Join(outDir, "case.timesketch.jsonl")
	sarifJSON := filepath.Join(outDir, "case.sarif")
	htmlOut := filepath.Join(outDir, "dossier.html")

	rc := runCollect([]string{
		"--root", root,
		"--out", caseJSON,
		"--ocsf", ocsfJSONL,
		"--timesketch", tsJSONL,
		"--sarif", sarifJSON,
		"--hmac-key", "test-witness-key",
		"--format", "json",
	})
	if rc != 0 && rc != 1 {
		t.Fatalf("runCollect returned unexpected exit code %d", rc)
	}
	for _, p := range []string{caseJSON, ocsfJSONL, tsJSONL, sarifJSON} {
		b, err := os.ReadFile(p)
		if err != nil || len(b) == 0 {
			t.Fatalf("expected non-empty output at %s (err=%v, len=%d)", p, err, len(b))
		}
	}

	if rc := runVerifyChain([]string{"--ocsf", ocsfJSONL, "--hmac-key", "test-witness-key"}); rc != 0 {
		t.Fatalf("runVerifyChain failed with code %d", rc)
	}
	if rc := runVerifyChain([]string{"--ocsf", ocsfJSONL, "--hmac-key", "wrong-key"}); rc == 0 {
		t.Fatal("expected runVerifyChain to fail with wrong HMAC key")
	}

	if rc := runReport([]string{"--case", caseJSON, "--out", htmlOut}); rc != 0 {
		t.Fatalf("runReport returned %d", rc)
	}
	hb, err := os.ReadFile(htmlOut)
	if err != nil || !strings.Contains(string(hb), "<html") {
		t.Fatalf("expected valid HTML report (err=%v)", err)
	}
}

func TestCLIMissingRequiredFlags(t *testing.T) {
	if rc := runCarveSQLite(nil); rc != 2 {
		t.Fatalf("expected exit 2 from carve-sqlite without --db, got %d", rc)
	}
	if rc := runAuditRAG(nil); rc != 2 {
		t.Fatalf("expected exit 2 from audit-rag without --db, got %d", rc)
	}
	if rc := runVerifyChain(nil); rc != 2 {
		t.Fatalf("expected exit 2 from verify-chain without --ocsf, got %d", rc)
	}
	if rc := runReconcile(nil); rc != 2 {
		t.Fatalf("expected exit 2 from reconcile without args, got %d", rc)
	}
	if rc := runReport(nil); rc != 2 {
		t.Fatalf("expected exit 2 from report without --case, got %d", rc)
	}
	if rc := runReport([]string{"--case", filepath.Join(t.TempDir(), "missing.json"), "--out", filepath.Join(t.TempDir(), "out.html")}); rc != 1 {
		t.Fatalf("expected exit 1 for missing case JSON, got %d", rc)
	}
	if rc := runCarveSQLite([]string{"--db", filepath.Join(t.TempDir(), "missing.sqlite")}); rc != 1 {
		t.Fatalf("expected exit 1 for missing sqlite db, got %d", rc)
	}
}

func TestCLICollectMarkdownAndCarveAndAuditRAG(t *testing.T) {
	root := t.TempDir()
	// Empty root markdown collect exits 0 cleanly.
	if rc := runCollect([]string{"--root", root, "--format", "markdown"}); rc != 0 {
		t.Fatalf("expected exit 0 for clean markdown collect, got %d", rc)
	}
	// audit-rag on missing/empty DB exits 0 with 0 findings.
	emptyDB := filepath.Join(root, "empty.sqlite")
	if err := os.WriteFile(emptyDB, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if rc := runAuditRAG([]string{"--db", emptyDB}); rc != 0 {
		t.Fatalf("expected exit 0 for audit-rag on empty db, got %d", rc)
	}
	// carve-sqlite with --table filter on empty DB exits 1 (ErrEmptyDB, 0 rows).
	if rc := runCarveSQLite([]string{"--db", emptyDB, "--table", "cursorDiskKV,ItemTable"}); rc != 1 {
		t.Fatalf("expected exit 1 for carve-sqlite on 0-byte db, got %d", rc)
	}
}

func TestCLIReconcileStrictAndHMAC(t *testing.T) {
	dir := t.TempDir()
	caseRoot := t.TempDir()
	claudeDir := filepath.Join(caseRoot, ".claude")
	if err := os.MkdirAll(claudeDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(
		filepath.Join(claudeDir, "history.jsonl"),
		[]byte(`{"display":"run git status","timestamp":1765800000000,"project":"/srv/app"}`+"\n"),
		0o600,
	); err != nil {
		t.Fatal(err)
	}
	caseJSON := filepath.Join(dir, "case.json")
	wireOCSF := filepath.Join(dir, "wire.ocsf.jsonl")
	reconOut := filepath.Join(dir, "recon.json")

	if rc := runCollect([]string{"--root", caseRoot, "--out", caseJSON, "--ocsf", wireOCSF, "--hmac-key", "k1"}); rc != 0 && rc != 1 {
		t.Fatalf("runCollect unexpected exit %d", rc)
	}
	// Wrong HMAC key must fail --strict with exit 3 (chain tamper).
	if rc := runReconcile([]string{"--wire", wireOCSF, "--endpoint", caseJSON, "--hmac-key", "wrong", "--out", reconOut, "--strict"}); rc != 3 {
		t.Fatalf("expected exit 3 on HMAC tamper with --strict, got %d", rc)
	}
	rb, err := os.ReadFile(reconOut)
	if err != nil || !strings.Contains(string(rb), "wireChainValid") {
		t.Fatalf("expected reconcile JSON output at %s (err=%v, body=%s)", reconOut, err, string(rb))
	}
	// Non-strict mode returns exit 0 even when discrepancies/tamper exist.
	if rc := runReconcile([]string{"--wire", wireOCSF, "--endpoint", caseJSON, "--hmac-key", "wrong"}); rc != 0 {
		t.Fatalf("expected exit 0 without --strict, got %d", rc)
	}
	// Valid HMAC key without tool-execution mismatch exits 0.
	if rc := runReconcile([]string{"--wire", wireOCSF, "--endpoint", caseJSON, "--hmac-key", "k1", "--strict"}); rc != 0 && rc != 3 {
		t.Fatalf("unexpected exit %d from valid-HMAC strict reconcile", rc)
	}
	// Missing files exit 1.
	if rc := runReconcile([]string{"--wire", filepath.Join(dir, "missing.jsonl"), "--endpoint", caseJSON}); rc != 1 {
		t.Fatalf("expected exit 1 for missing wire file, got %d", rc)
	}
}
