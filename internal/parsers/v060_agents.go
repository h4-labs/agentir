package parsers

import (
	"path/filepath"
)

// ParseAmazonQ collects Amazon Q Developer CLI and IDE configs, mcp.json, agent definitions,
// chat history files, and local data.sqlite3 state stores across Windows, macOS, and Linux.
func ParseAmazonQ(root string) ([]ArtifactRecord, []Finding) {
	seenText := make(map[string]bool)
	seenDB := make(map[string]bool)

	aqHome := filepath.Join(root, ".aws", "amazonq")
	textPaths := globFiles(
		filepath.Join(aqHome, "*.json"),
		filepath.Join(aqHome, "cli-agents", "*.json"),
		filepath.Join(aqHome, "agents", "*.json"),
		filepath.Join(aqHome, "history", "*"),
	)

	var dbPaths []string
	for _, d := range []string{
		filepath.Join(root, "AppData", "Local", "amazon-q"),
		filepath.Join(root, "Library", "Application Support", "amazon-q"),
		filepath.Join(root, ".local", "share", "amazon-q"),
		aqHome,
	} {
		dbPaths = append(dbPaths, globFiles(
			filepath.Join(d, "data.sqlite3"),
			filepath.Join(d, "*.db"),
			filepath.Join(d, "*.sqlite"),
		)...)
	}

	recs, finds := collectTextFiles("amazonq", "config_or_history", textPaths, seenText)
	dRecs, dFinds := collectSQLiteFiles("amazonq", "state", dbPaths, nil, seenDB)
	return append(recs, dRecs...), append(finds, dFinds...)
}

// ParseTrae collects Trae AI IDE user configs, MCP settings, hooks, rules, logs,
// and VS Code-layout state.vscdb databases across Windows, macOS, and Linux.
func ParseTrae(root string) ([]ArtifactRecord, []Finding) {
	seenText := make(map[string]bool)
	seenDB := make(map[string]bool)

	traeHome := filepath.Join(root, ".trae")
	textPaths := []string{
		filepath.Join(traeHome, "mcp.json"),
		filepath.Join(traeHome, "hooks.json"),
	}
	textPaths = append(textPaths, globFiles(
		filepath.Join(traeHome, "rules", "*"),
		filepath.Join(root, "AppData", "Roaming", "Trae", "User", "settings.json"),
		filepath.Join(root, "Library", "Application Support", "Trae", "User", "settings.json"),
		filepath.Join(root, ".config", "Trae", "User", "settings.json"),
		filepath.Join(root, "AppData", "Roaming", "Trae", "logs", "*", "*.log"),
		filepath.Join(root, "Library", "Application Support", "Trae", "logs", "*", "*.log"),
		filepath.Join(root, ".config", "Trae", "logs", "*", "*.log"),
	)...)

	dbPaths := globFiles(
		filepath.Join(root, "AppData", "Roaming", "Trae", "User", "globalStorage", "state.vscdb"),
		filepath.Join(root, "AppData", "Roaming", "Trae", "User", "workspaceStorage", "*", "state.vscdb"),
		filepath.Join(root, "Library", "Application Support", "Trae", "User", "globalStorage", "state.vscdb"),
		filepath.Join(root, "Library", "Application Support", "Trae", "User", "workspaceStorage", "*", "state.vscdb"),
		filepath.Join(root, ".config", "Trae", "User", "globalStorage", "state.vscdb"),
		filepath.Join(root, ".config", "Trae", "User", "workspaceStorage", "*", "state.vscdb"),
	)

	recs, finds := collectTextFiles("trae", "config_or_mcp", textPaths, seenText)
	dRecs, dFinds := collectSQLiteFiles("trae", "storage", dbPaths, []string{"ItemTable", "cursorDiskKV"}, seenDB)
	return append(recs, dRecs...), append(finds, dFinds...)
}
