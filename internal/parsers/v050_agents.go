package parsers

import (
	"io"
	"os"
	"path/filepath"
	"strings"

	"github.com/h4-labs/agentir/internal/sqlitecarve"
)

// collectTextFiles walks a list of concrete files and globs, scrubbing secrets and recording
// deterministic findings for each readable non-empty artifact.
func collectTextFiles(agent, recType string, paths []string, seen map[string]bool) ([]ArtifactRecord, []Finding) {
	var records []ArtifactRecord
	var findings []Finding
	for _, p := range paths {
		p = filepath.Clean(p)
		if seen[p] {
			continue
		}
		info, err := os.Stat(p)
		if err != nil || info.IsDir() || info.Size() == 0 {
			continue
		}
		seen[p] = true
		f, err := os.Open(p)
		if err != nil {
			continue
		}
		// Bound text reads directly to 512 KiB so large logs never load whole into RAM.
		b, err := io.ReadAll(io.LimitReader(f, 512*1024))
		_ = f.Close()
		if err != nil || len(b) == 0 {
			continue
		}
		txt, red := ScrubSecrets(string(b))
		records = append(records, ArtifactRecord{
			Timestamp:      fileModTimeRFC3339(p),
			Agent:          agent,
			ArtifactSource: filepath.Base(p),
			RecordType:     recType,
			CommandOrPath:  p,
			MessagePreview: Preview(txt, 240),
			RedactedSecret: red,
			SourceFile:     p,
		})
		findings = append(findings, checkCommonTextIndicators(agent, p, txt)...)
	}
	return records, findings
}

// collectSQLiteFiles opens each discovered SQLite database read-only via sqlitecarve
// (replaying WAL/freelist/rollback-journal rows), scrubbing credentials before emission.
func collectSQLiteFiles(agent, sourceLabel string, dbPaths []string, targetTables []string, seen map[string]bool) ([]ArtifactRecord, []Finding) {
	var records []ArtifactRecord
	var findings []Finding
	for _, dbPath := range dbPaths {
		dbPath = filepath.Clean(dbPath)
		if seen[dbPath] {
			continue
		}
		info, err := os.Stat(dbPath)
		if err != nil || info.IsDir() {
			continue
		}
		seen[dbPath] = true
		rows, _, err := sqlitecarve.ExtractAndCarve(dbPath, targetTables)
		if err != nil && len(rows) == 0 {
			continue
		}
		dbMtime := fileModTimeRFC3339(dbPath)
		for _, r := range rows {
			if len(r.Values) == 0 {
				continue
			}
			var parts []string
			for _, v := range r.Values {
				if s := strings.TrimSpace(v.String()); s != "" {
					parts = append(parts, s)
				}
			}
			if len(parts) == 0 {
				continue
			}
			joined := strings.Join(parts, " | ")
			txt, red := ScrubSecrets(joined)
			recType := "sqlite_row"
			if r.Deleted {
				recType = "carved_row"
			}
			records = append(records, ArtifactRecord{
				Timestamp:      dbMtime,
				Agent:          agent,
				ArtifactSource: sourceLabel + "/" + filepath.Base(dbPath),
				RecordType:     recType,
				CommandOrPath:  dbPath,
				MessagePreview: Preview(txt, 240),
				RecoveredDel:   r.Deleted,
				RedactedSecret: red,
				SourceFile:     dbPath,
			})
			findings = append(findings, checkCommonTextIndicators(agent, dbPath, txt)...)
		}
	}
	return records, findings
}

func globFiles(patterns ...string) []string {
	var out []string
	for _, pat := range patterns {
		if m, err := filepath.Glob(pat); err == nil {
			out = append(out, m...)
		}
	}
	return out
}

// ParseZed collects Zed editor config, AGENTS.md, prompts, logs, external_agents metadata,
// and SQLite databases across Windows, macOS, and Linux layouts.
func ParseZed(root string) ([]ArtifactRecord, []Finding) {
	seenText := make(map[string]bool)
	seenDB := make(map[string]bool)

	cfgDirs := []string{
		filepath.Join(root, ".config", "zed"),
		filepath.Join(root, "AppData", "Roaming", "Zed"),
	}
	var textPaths []string
	for _, d := range cfgDirs {
		textPaths = append(textPaths,
			filepath.Join(d, "settings.json"),
			filepath.Join(d, "settings_backup.json"),
			filepath.Join(d, "keymap.json"),
			filepath.Join(d, "tasks.json"),
			filepath.Join(d, "debug.json"),
			filepath.Join(d, "AGENTS.md"),
		)
		textPaths = append(textPaths, globFiles(filepath.Join(d, "prompts", "*"))...)
	}

	dataDirs := []string{
		filepath.Join(root, ".local", "share", "zed"),
		filepath.Join(root, "AppData", "Local", "Zed"),
		filepath.Join(root, "Library", "Application Support", "Zed"),
	}
	var dbPaths []string
	for _, d := range dataDirs {
		textPaths = append(textPaths, globFiles(filepath.Join(d, "logs", "*"))...)
		dbPaths = append(dbPaths, globFiles(
			filepath.Join(d, "db", "*.sqlite"),
			filepath.Join(d, "db", "*", "*.sqlite"),
			filepath.Join(d, "db", "*.db"),
			filepath.Join(d, "db", "*", "*.db"),
		)...)
	}

	recs, finds := collectTextFiles("zed", "config_or_prompt", textPaths, seenText)
	dRecs, dFinds := collectSQLiteFiles("zed", "db", dbPaths, nil, seenDB)
	return append(recs, dRecs...), append(finds, dFinds...)
}

// ParseKiro collects Kiro global MCP/steering/skills/agent configs and VS Code-layout state.vscdb.
func ParseKiro(root string) ([]ArtifactRecord, []Finding) {
	seenText := make(map[string]bool)
	seenDB := make(map[string]bool)

	kiroHome := filepath.Join(root, ".kiro")
	textPaths := []string{
		filepath.Join(kiroHome, "settings", "mcp.json"),
		filepath.Join(kiroHome, "cli.json"),
	}
	textPaths = append(textPaths, globFiles(
		filepath.Join(kiroHome, "steering", "*"),
		filepath.Join(kiroHome, "prompts", "*"),
		filepath.Join(kiroHome, "skills", "*"),
		filepath.Join(kiroHome, "agents", "*"),
		filepath.Join(root, "AppData", "Roaming", "Kiro", "User", "settings.json"),
		filepath.Join(root, "Library", "Application Support", "Kiro", "User", "settings.json"),
	)...)

	dbPaths := globFiles(
		filepath.Join(root, "AppData", "Roaming", "Kiro", "User", "globalStorage", "state.vscdb"),
		filepath.Join(root, "AppData", "Roaming", "Kiro", "User", "workspaceStorage", "*", "state.vscdb"),
		filepath.Join(root, "Library", "Application Support", "Kiro", "User", "globalStorage", "state.vscdb"),
		filepath.Join(root, "Library", "Application Support", "Kiro", "User", "workspaceStorage", "*", "state.vscdb"),
	)

	recs, finds := collectTextFiles("kiro", "config_or_mcp", textPaths, seenText)
	dRecs, dFinds := collectSQLiteFiles("kiro", "storage", dbPaths, []string{"ItemTable", "cursorDiskKV"}, seenDB)
	return append(recs, dRecs...), append(finds, dFinds...)
}

// ParseAmp collects Amp (Sourcegraph) CLI settings, scrubbed credential/thread JSON metadata, and SQLite DBs.
func ParseAmp(root string) ([]ArtifactRecord, []Finding) {
	seenText := make(map[string]bool)
	seenDB := make(map[string]bool)

	textPaths := []string{
		filepath.Join(root, ".config", "amp", "settings.json"),
		filepath.Join(root, ".config", "amp", "settings.jsonc"),
	}
	var dbPaths []string
	for _, d := range []string{
		filepath.Join(root, ".local", "share", "amp"),
		filepath.Join(root, "AppData", "Local", "amp"),
	} {
		textPaths = append(textPaths, globFiles(
			filepath.Join(d, "*.json"),
			filepath.Join(d, "*.jsonl"),
			filepath.Join(d, "threads", "*"),
		)...)
		dbPaths = append(dbPaths, globFiles(
			filepath.Join(d, "*.db"),
			filepath.Join(d, "*.sqlite"),
		)...)
	}

	recs, finds := collectTextFiles("amp", "config_or_thread", textPaths, seenText)
	dRecs, dFinds := collectSQLiteFiles("amp", "data", dbPaths, nil, seenDB)
	return append(recs, dRecs...), append(finds, dFinds...)
}

// ParseGoose collects Block Goose YAML configs (redacting secrets.yaml) and SQLite sessions.db.
func ParseGoose(root string) ([]ArtifactRecord, []Finding) {
	seenText := make(map[string]bool)
	seenDB := make(map[string]bool)

	dirs := []string{
		filepath.Join(root, "AppData", "Roaming", "Block", "goose"),
		filepath.Join(root, "AppData", "Local", "Block", "goose"),
		filepath.Join(root, ".config", "goose"),
		filepath.Join(root, ".local", "share", "goose"),
		filepath.Join(root, ".local", "share", "Block", "goose"),
		filepath.Join(root, "Library", "Application Support", "goose"),
	}
	var textPaths []string
	var dbPaths []string
	for _, d := range dirs {
		textPaths = append(textPaths,
			filepath.Join(d, "config.yaml"),
			filepath.Join(d, "secrets.yaml"),
			filepath.Join(d, "config", "config.yaml"),
			filepath.Join(d, "config", "secrets.yaml"),
		)
		dbPaths = append(dbPaths, globFiles(
			filepath.Join(d, "sessions.db"),
			filepath.Join(d, "sessions", "*.db"),
			filepath.Join(d, "*.sqlite"),
		)...)
	}

	recs, finds := collectTextFiles("goose", "config_or_secret", textPaths, seenText)
	dRecs, dFinds := collectSQLiteFiles("goose", "sessions", dbPaths, nil, seenDB)
	return append(recs, dRecs...), append(finds, dFinds...)
}

// ParseContinue collects Continue.dev configuration files, rules, and chat session JSONs.
func ParseContinue(root string) ([]ArtifactRecord, []Finding) {
	seenText := make(map[string]bool)
	contHome := filepath.Join(root, ".continue")
	textPaths := []string{
		filepath.Join(contHome, "config.yaml"),
		filepath.Join(contHome, "config.json"),
		filepath.Join(contHome, "config.ts"),
	}
	textPaths = append(textPaths, globFiles(
		filepath.Join(contHome, "sessions", "*.json"),
		filepath.Join(contHome, "rules", "*"),
	)...)
	return collectTextFiles("continue", "config_or_session", textPaths, seenText)
}

// ParseOpenCode collects OpenCode config/auth JSONs (redacted) and carves opencode.db (+ WAL/freelist).
func ParseOpenCode(root string) ([]ArtifactRecord, []Finding) {
	seenText := make(map[string]bool)
	seenDB := make(map[string]bool)

	var textPaths []string
	var dbPaths []string
	for _, d := range []string{
		filepath.Join(root, ".config", "opencode"),
		filepath.Join(root, ".local", "share", "opencode"),
		filepath.Join(root, ".local", "state", "opencode"),
	} {
		textPaths = append(textPaths, globFiles(
			filepath.Join(d, "*.json"),
			filepath.Join(d, "*.jsonc"),
			filepath.Join(d, "*.toml"),
			filepath.Join(d, "*.yaml"),
			filepath.Join(d, "*.md"),
		)...)
		dbPaths = append(dbPaths, globFiles(
			filepath.Join(d, "*.db"),
			filepath.Join(d, "*.sqlite"),
		)...)
	}

	recs, finds := collectTextFiles("opencode", "config_or_auth", textPaths, seenText)
	dRecs, dFinds := collectSQLiteFiles("opencode", "db", dbPaths, nil, seenDB)
	return append(recs, dRecs...), append(finds, dFinds...)
}
