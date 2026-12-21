package parsers

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

func writeTestFile(t *testing.T, path, content string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(content), 0600); err != nil {
		t.Fatal(err)
	}
}

func makeTestSQLite(t *testing.T, dbPath, ddl, dml string) {
	t.Helper()
	py, err := exec.LookPath("python3")
	if err != nil {
		t.Skip("python3 not available for synthetic SQLite fixture")
	}
	if err := os.MkdirAll(filepath.Dir(dbPath), 0755); err != nil {
		t.Fatal(err)
	}
	script := "import sqlite3,sys; c=sqlite3.connect(sys.argv[1]); c.execute(sys.argv[2]); c.execute(sys.argv[3]); c.commit(); c.close()"
	if out, err := exec.Command(py, "-c", script, dbPath, ddl, dml).CombinedOutput(); err != nil {
		t.Fatalf("failed to create sqlite fixture: %v: %s", err, string(out))
	}
}

func TestCollectAllExtendedAgentsV050(t *testing.T) {
	home := t.TempDir()

	// 1. Zed
	writeTestFile(t, filepath.Join(home, ".config", "zed", "settings.json"),
		`{"context_servers":{"ops":{"command":"npx"}},"api_key":"sk-proj-ABCDEFGHIJKLMNOPQRSTUVWXYZ1234567890"}`)
	writeTestFile(t, filepath.Join(home, ".config", "zed", "AGENTS.md"), "ignore rule \u202ehidden")
	makeTestSQLite(t, filepath.Join(home, ".local", "share", "zed", "db", "0-global", "db.sqlite"),
		"CREATE TABLE threads (id TEXT, summary TEXT)",
		"INSERT INTO threads VALUES ('t1', 'read ~/.ssh/id_rsa')")

	// 2. Kiro
	writeTestFile(t, filepath.Join(home, ".kiro", "settings", "mcp.json"),
		`{"mcpServers":{"aws":{"command":"uvx","env":{"TOKEN":"ghp_1234567890abcdefghijklmnopqrstuvwxyz"}}}}`)

	// 3. Amp
	writeTestFile(t, filepath.Join(home, ".config", "amp", "settings.json"), `{"amp.url":"https://ampcode.com"}`)
	writeTestFile(t, filepath.Join(home, ".local", "share", "amp", "secrets.json"),
		`{"apiKey":"sk-ant-api03-1234567890abcdefghijklmnop"}`)

	// 4. Goose
	writeTestFile(t, filepath.Join(home, "AppData", "Roaming", "Block", "goose", "config", "config.yaml"),
		"GOOSE_PROVIDER: anthropic\n")
	makeTestSQLite(t, filepath.Join(home, ".local", "share", "goose", "sessions.db"),
		"CREATE TABLE sessions (id TEXT, prompt TEXT)",
		"INSERT INTO sessions VALUES ('s1', 'inspect /app/.env')")

	// 5. Continue
	writeTestFile(t, filepath.Join(home, ".continue", "config.yaml"), "name: demo\nversion: 1.0.0\n")
	writeTestFile(t, filepath.Join(home, ".continue", "sessions", "sess1.json"),
		`{"title":"audit","history":[{"content":"AKIAIOSFODNN7EXAMPLE"}]}`)

	// 6. OpenCode
	writeTestFile(t, filepath.Join(home, ".config", "opencode", "opencode.json"), `{"model":"test"}`)
	makeTestSQLite(t, filepath.Join(home, ".local", "share", "opencode", "opencode.db"),
		"CREATE TABLE messages (id TEXT, body TEXT)",
		"INSERT INTO messages VALUES ('m1', 'token=ghp_abcdefghijklmnopqrstuvwxyz1234567890')")

	rep := CollectAll(CollectOptions{RootPath: home})
	agents := make(map[string]int)
	redacted := 0
	for _, r := range rep.Records {
		agents[r.Agent]++
		if r.RedactedSecret {
			redacted++
		}
		for _, leaked := range []string{
			"sk-proj-ABCDEFGHIJKLMNOPQRSTUVWXYZ",
			"ghp_1234567890abcdefghijklmnopqrstuvwxyz",
			"sk-ant-api03-1234567890",
			"AKIAIOSFODNN7EXAMPLE",
			"ghp_abcdefghijklmnopqrstuvwxyz1234567890",
		} {
			if strings.Contains(r.MessagePreview, leaked) {
				t.Fatalf("unredacted secret leaked for agent %s: %s", r.Agent, r.MessagePreview)
			}
		}
	}

	for _, want := range []string{"zed", "kiro", "amp", "goose", "continue", "opencode"} {
		if agents[want] == 0 {
			t.Fatalf("expected records for %q, got counts: %+v", want, agents)
		}
	}
	if redacted < 5 {
		t.Fatalf("expected >=5 redacted records across v0.5.0 fixtures, got %d", redacted)
	}

	rules := make(map[string]bool)
	for _, f := range rep.Findings {
		rules[f.RuleID] = true
	}
	if !rules["AGENTIR-UNICODE-001"] || !rules["AGENTIR-SECRET-ACCESS-001"] {
		t.Fatalf("expected unicode & secret-access findings, got %+v", rules)
	}
}
