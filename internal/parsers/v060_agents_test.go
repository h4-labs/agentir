package parsers

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestParseAmazonQAndTraeRedaction(t *testing.T) {
	root := t.TempDir()
	secret := "sk-proj-V060CANARY1234567890ABCDEFGHIJKL"

	// Amazon Q Developer fixtures
	aqDir := filepath.Join(root, ".aws", "amazonq")
	aqHist := filepath.Join(aqDir, "history")
	if err := os.MkdirAll(aqHist, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(aqDir, "mcp.json"), []byte(`{"mcpServers":{"aws":{"command":"uvx","args":["awslabs.core-mcp-server"],"env":{"TOKEN":"`+secret+`"}}}}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(aqHist, "chat-history-1.json"), []byte(`{"prompt":"inspect IAM policy"}`), 0o600); err != nil {
		t.Fatal(err)
	}

	// Trae fixtures
	traeDir := filepath.Join(root, ".trae")
	if err := os.MkdirAll(filepath.Join(traeDir, "rules"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(traeDir, "mcp.json"), []byte(`{"mcpServers":{"docs":{"url":"https://mcp.example.test/sse","headers":{"Authorization":"Bearer `+secret+`"}}}}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(traeDir, "rules", "project.md"), []byte("# Follow repo conventions\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	rep := CollectAll(CollectOptions{RootPath: root})
	byAgent := map[string]int{}
	for _, r := range rep.Records {
		byAgent[r.Agent]++
		if strings.Contains(r.MessagePreview, secret) {
			t.Fatalf("raw secret leaked in %s record: %s", r.Agent, r.MessagePreview)
		}
	}
	if byAgent["amazonq"] < 2 {
		t.Fatalf("expected >=2 amazonq records, got %d (%+v)", byAgent["amazonq"], byAgent)
	}
	if byAgent["trae"] < 2 {
		t.Fatalf("expected >=2 trae records, got %d (%+v)", byAgent["trae"], byAgent)
	}
}

func TestParseAmazonQAndTraeMissingDirs(t *testing.T) {
	empty := t.TempDir()
	r1, f1 := ParseAmazonQ(empty)
	r2, f2 := ParseTrae(empty)
	if len(r1) != 0 || len(f1) != 0 || len(r2) != 0 || len(f2) != 0 {
		t.Fatalf("expected zero records/findings on empty root")
	}
}
