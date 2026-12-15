package parsers

import (
	"bufio"
	"encoding/json"
	"os"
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
			if strings.HasSuffix(p, ".jsonl") {
				f, err := os.Open(p)
				if err != nil {
					continue
				}
				sc := bufio.NewScanner(f)
				sc.Buffer(make([]byte, 64*1024), 2*1024*1024)
				for sc.Scan() {
					txt, red := ScrubSecrets(sc.Text())
					records = append(records, ArtifactRecord{
						Agent:          "gemini_cli",
						ArtifactSource: filepath.Base(p),
						RecordType:     "session_event",
						MessagePreview: Preview(txt, 240),
						RedactedSecret: red,
						SourceFile:     p,
					})
					findings = append(findings, checkCommonTextIndicators("gemini_cli", p, txt)...)
				}
				_ = f.Close()
			} else if b, err := os.ReadFile(p); err == nil && len(b) > 0 {
				txt, red := ScrubSecrets(string(b))
				records = append(records, ArtifactRecord{
					Agent:          "gemini_cli",
					ArtifactSource: filepath.Base(p) + " (legacy)",
					RecordType:     "session_event",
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
			if b, err := os.ReadFile(pf); err == nil {
				txt, red := ScrubSecrets(string(b))
				records = append(records, ArtifactRecord{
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
		if b, err := os.ReadFile(agCfg); err == nil && len(b) > 0 {
			txt, red := ScrubSecrets(string(b))
			var checkJSON map[string]any
			_ = json.Unmarshal(b, &checkJSON)
			records = append(records, ArtifactRecord{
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
	if b, err := os.ReadFile(filepath.Join(geminiDir, "settings.json")); err == nil && len(b) > 0 {
		txt, red := ScrubSecrets(string(b))
		records = append(records, ArtifactRecord{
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
