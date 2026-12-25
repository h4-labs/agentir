package parsers

import (
	"os"
	"path/filepath"
	"strings"

	"github.com/h4-labs/agentir/internal/sqlitecarve"
)

// ParseCursor extracts live and carved records from Cursor IDE/CLI state.vscdb SQLite databases
// and hooks configs, strictly redacting live cursorAuth JWT tokens before emission.
func ParseCursor(root string) ([]ArtifactRecord, []Finding) {
	var records []ArtifactRecord
	var findings []Finding

	var candidates []string
	for _, p := range []string{
		filepath.Join(root, "User", "globalStorage", "state.vscdb"),
		filepath.Join(root, ".config", "Cursor", "User", "globalStorage", "state.vscdb"),
		filepath.Join(root, "Library", "Application Support", "Cursor", "User", "globalStorage", "state.vscdb"),
		filepath.Join(root, "AppData", "Roaming", "Cursor", "User", "globalStorage", "state.vscdb"),
		filepath.Join(root, ".cursor", "state.vscdb"),
	} {
		if _, err := os.Stat(p); err == nil {
			candidates = append(candidates, p)
		}
	}

	// Discover workspaceStorage/*/state.vscdb and ~/.cursor/chats/**/store.db.
	for _, wsBase := range []string{
		filepath.Join(root, "User", "workspaceStorage"),
		filepath.Join(root, ".config", "Cursor", "User", "workspaceStorage"),
		filepath.Join(root, "Library", "Application Support", "Cursor", "User", "workspaceStorage"),
		filepath.Join(root, "AppData", "Roaming", "Cursor", "User", "workspaceStorage"),
	} {
		if matches, err := filepath.Glob(filepath.Join(wsBase, "*", "state.vscdb")); err == nil {
			candidates = append(candidates, matches...)
		}
	}
	if matches, err := filepath.Glob(filepath.Join(root, ".cursor", "chats", "*", "*", "store.db")); err == nil {
		candidates = append(candidates, matches...)
	}

	seen := make(map[string]bool)
	for _, dbPath := range candidates {
		if seen[dbPath] {
			continue
		}
		seen[dbPath] = true
		rows, _, err := sqlitecarve.ExtractAndCarve(dbPath, []string{"ItemTable", "cursorDiskKV", "composerHeaders", "blobs", "meta"})
		if err != nil && len(rows) == 0 {
			continue
		}
		dbMtime := fileModTimeRFC3339(dbPath)
		for _, r := range rows {
			if len(r.Values) == 0 {
				continue
			}
			key := r.Values[0].String()
			val := ""
			if len(r.Values) >= 2 {
				val = r.Values[1].String()
			}

			// Mandatory redaction of Cursor auth tokens before exporting any forensic artifact.
			if strings.HasPrefix(key, "cursorAuth/") {
				records = append(records, ArtifactRecord{
					Timestamp:      dbMtime,
					Agent:          "cursor",
					ArtifactSource: filepath.Base(dbPath),
					RecordType:     "auth_token_marker",
					CommandOrPath:  key,
					MessagePreview: "[CREDENTIAL_REDACTED:cursorAuth]",
					RecoveredDel:   r.Deleted,
					RedactedSecret: true,
					SourceFile:     dbPath,
				})
				continue
			}

			// Keep relevant AI/Composer/prompt keys or deleted carved rows.
			isAIKey := key == "" ||
				strings.HasPrefix(key, "composerData:") ||
				strings.HasPrefix(key, "bubbleId:") ||
				strings.HasPrefix(key, "checkpointId:") ||
				strings.HasPrefix(key, "messageRequestContext:") ||
				strings.HasPrefix(key, "agentKv:") ||
				key == "aiService.prompts" ||
				key == "composer.composerData" ||
				r.Deleted || r.Source == "wal" || r.Source == "orphan_wal"

			if !isAIKey {
				continue
			}

			ts, sid, _, toolName, _ := extractJSONEventMeta(val)
			if ts == "" {
				ts = dbMtime
			}
			scrubbedKey, redKey := ScrubSecrets(key)
			scrubbedVal, redVal := ScrubSecrets(val)
			didRed := redKey || redVal
			combined := scrubbedKey + ": " + scrubbedVal
			if scrubbedVal == "" {
				combined = scrubbedKey
			}
			records = append(records, ArtifactRecord{
				Timestamp:      ts,
				Agent:          "cursor",
				ArtifactSource: filepath.Base(dbPath) + " (" + r.Source + ")",
				RecordType:     mapCursorRecType(r.Deleted),
				SessionID:      sid,
				ToolName:       toolName,
				CommandOrPath:  scrubbedKey,
				MessagePreview: Preview(combined, 240),
				RecoveredDel:   r.Deleted,
				RedactedSecret: didRed,
				SourceFile:     dbPath,
			})
			findings = append(findings, checkCommonTextIndicators("cursor", dbPath, combined)...)
		}
	}

	// Also inspect Cursor hooks / MCP configs for persistence or malicious rules.
	for _, cfg := range []string{
		filepath.Join(root, ".cursor", "hooks.json"),
		filepath.Join(root, ".cursor", "mcp.json"),
	} {
		if b, err := readFileBounded(cfg, 16<<20); err == nil {
			txt, red := ScrubSecrets(string(b))
			records = append(records, ArtifactRecord{
				Timestamp:      fileModTimeRFC3339(cfg),
				Agent:          "cursor",
				ArtifactSource: filepath.Base(cfg),
				RecordType:     "mcp_or_hook_config",
				MessagePreview: Preview(txt, 240),
				RedactedSecret: red,
				SourceFile:     cfg,
			})
			findings = append(findings, checkCommonTextIndicators("cursor", cfg, txt)...)
		}
	}

	return records, findings
}

func mapCursorRecType(deleted bool) string {
	if deleted {
		return "carved_deleted_row"
	}
	return "composer_state"
}
