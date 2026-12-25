package parsers

import (
	"bufio"
	"encoding/json"
	"path/filepath"
	"strings"
)

// ParseGeminiAndAntigravity extracts Gemini CLI artifacts (~/.gemini/tmp/*/chats, legacy session/checkpoint JSON,
// logs.json, Auto Memory .patch inbox) strictly separated from Antigravity configs (~/.gemini/config/mcp_config.json,
// ~/.gemini/antigravity/mcp_config.json, .agents/mcp_config.json) to prevent cross-agent misattribution.
func ParseGeminiAndAntigravity(root string) ([]ArtifactRecord, []Finding) {
	var records []ArtifactRecord
	var findings []Finding

	geminiDir := filepath.Join(root, ".gemini")

	// --- 1. Gemini CLI chats & legacy sessions ---
	chatGlobs := []string{
		filepath.Join(geminiDir, "tmp", "*", "chats", "*.jsonl"),
		filepath.Join(geminiDir, "tmp", "*", "chats", "*.jsonl.gz"),
		filepath.Join(geminiDir, "tmp", "*", "chats", "session-*.json"),
		filepath.Join(geminiDir, "tmp", "*", "session-*.json"),
		filepath.Join(geminiDir, "tmp", "*", "checkpoint-*.json"),
		filepath.Join(geminiDir, "tmp", "*", "logs.json"),
	}
	seenGemini := make(map[string]bool)
	for _, pat := range chatGlobs {
		matches, _ := filepath.Glob(pat)
		for _, p := range matches {
			if seenGemini[p] || strings.Contains(filepath.ToSlash(p), "/antigravity/") {
				continue
			}
			seenGemini[p] = true
			mtime := fileModTimeRFC3339(p)
			if strings.HasSuffix(p, ".jsonl") || strings.HasSuffix(p, ".jsonl.gz") {
				rc, err := openMaybeGzip(p)
				if err != nil {
					continue
				}
				sc := bufio.NewScanner(rc)
				sc.Buffer(make([]byte, 64*1024), 2*1024*1024)
				for sc.Scan() {
					rawLine := sc.Text()
					txt, red := ScrubSecrets(rawLine)
					ts, sid, recType, toolName, cmdOrPath := extractJSONEventMeta(rawLine)
					if ts == "" {
						ts = mtime
					}
					if recType == "" {
						recType = "session_event"
					}
					records = append(records, ArtifactRecord{
						Timestamp:      ts,
						Agent:          "gemini_cli",
						ArtifactSource: filepath.Base(p),
						RecordType:     recType,
						SessionID:      sid,
						ToolName:       toolName,
						CommandOrPath:  cmdOrPath,
						MessagePreview: Preview(txt, 240),
						RedactedSecret: red,
						SourceFile:     p,
					})
					findings = append(findings, checkCommonTextIndicators("gemini_cli", p, txt)...)
				}
				_ = rc.Close()
			} else if b, err := readFileBounded(p, 16<<20); err == nil && len(b) > 0 {
				rawStr := string(b)
				txt, red := ScrubSecrets(rawStr)
				ts, sid, _, toolName, _ := extractJSONEventMeta(rawStr)
				if ts == "" {
					ts = mtime
				}
				records = append(records, ArtifactRecord{
					Timestamp:      ts,
					Agent:          "gemini_cli",
					ArtifactSource: filepath.Base(p) + " (legacy)",
					RecordType:     "session_event",
					SessionID:      sid,
					ToolName:       toolName,
					MessagePreview: Preview(txt, 240),
					RedactedSecret: red,
					SourceFile:     p,
				})
				findings = append(findings, checkCommonTextIndicators("gemini_cli", p, txt)...)
			}
		}
	}

	// Gemini Auto Memory .patch inbox
	if patchFiles, _ := filepath.Glob(filepath.Join(geminiDir, "tmp", "*", "*.patch")); len(patchFiles) > 0 {
		for _, pf := range patchFiles {
			if b, err := readFileBounded(pf, 16<<20); err == nil {
				txt, red := ScrubSecrets(string(b))
				records = append(records, ArtifactRecord{
					Timestamp:      fileModTimeRFC3339(pf),
					Agent:          "gemini_cli",
					ArtifactSource: "auto_memory_patch",
					RecordType:     "memory_patch",
					MessagePreview: Preview(txt, 240),
					RedactedSecret: red,
					SourceFile:     pf,
				})
				findings = append(findings, checkCommonTextIndicators("gemini_cli", pf, txt)...)
			}
		}
	}

	// --- 2. Strict Antigravity separation ---
	for _, agCfg := range []string{
		filepath.Join(geminiDir, "config", "mcp_config.json"),
		filepath.Join(geminiDir, "antigravity", "mcp_config.json"),
		filepath.Join(root, ".agents", "mcp_config.json"),
	} {
		if b, err := readFileBounded(agCfg, 16<<20); err == nil && len(b) > 0 {
			txt, red := ScrubSecrets(string(b))
			var checkJSON map[string]any
			_ = json.Unmarshal(b, &checkJSON)
			records = append(records, ArtifactRecord{
				Timestamp:      fileModTimeRFC3339(agCfg),
				Agent:          "antigravity",
				ArtifactSource: filepath.Base(agCfg),
				RecordType:     "mcp_config",
				CommandOrPath:  agCfg,
				MessagePreview: Preview(txt, 240),
				RedactedSecret: red,
				SourceFile:     agCfg,
			})
			findings = append(findings, checkCommonTextIndicators("antigravity", agCfg, txt)...)
		}
	}

	// Gemini CLI settings.json (explicitly tagged gemini_cli, distinct from Antigravity).
	if b, err := readFileBounded(filepath.Join(geminiDir, "settings.json"), 16<<20); err == nil && len(b) > 0 {
		txt, red := ScrubSecrets(string(b))
		records = append(records, ArtifactRecord{
			Timestamp:      fileModTimeRFC3339(filepath.Join(geminiDir, "settings.json")),
			Agent:          "gemini_cli",
			ArtifactSource: "settings.json",
			RecordType:     "mcp_or_agent_config",
			MessagePreview: Preview(txt, 240),
			RedactedSecret: red,
			SourceFile:     filepath.Join(geminiDir, "settings.json"),
		})
		findings = append(findings, checkCommonTextIndicators("gemini_cli", filepath.Join(geminiDir, "settings.json"), txt)...)
	}

	return records, findings
}
