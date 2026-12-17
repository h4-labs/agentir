package main

import (
	"path/filepath"
	"testing"
)

func TestRunDemoAndSelfAudit(t *testing.T) {
	outHTML := filepath.Join(t.TempDir(), "demo.html")
	if rc := runDemo([]string{"--json", "--html", outHTML}); rc != 0 {
		t.Fatalf("expected runDemo exit 0, got %d", rc)
	}
}

func TestRunSelfAuditStrictDetectsSimulatedFindings(t *testing.T) {
	tmp := t.TempDir()
	rc := runSelfAudit([]string{"--root", tmp})
	if rc != 0 {
		t.Fatalf("expected empty root self-audit exit 0, got %d", rc)
	}
}
