package parsers

import (
	"bufio"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
)

// ParseClaudeCode extracts Claude Code CLI & IDE session logs, post-30-day residual history.jsonl,
// 7-day VS Code cache/sync-queue.json payloads, hooks, and MCP configs.
func ParseClaudeCode(root string) ([]ArtifactRecord, []Finding) {
	var records []ArtifactRecord
	var findings []Finding

	claudeDir := filepath.Join(root, ".claude")

	// 1. Active projects/<slug>/*.jsonl transcripts.
	if projMatches, _ := filepath.Glob(filepath.Join(claudeDir, "projects", "*", "*.jsonl")); len(projMatches) > 0 {
		for _, p := range projMatches {
			f, err := os.Open(p)
			if err != nil {
				continue
			}
			sc := bufio.NewScanner(f)
			sc.Buffer(make([]byte, 64*1024), 4*1024*1024)
			for sc.Scan() {
				txt, red := ScrubSecrets(sc.Text())
				if strings.TrimSpace(txt) == "" {
					continue
				}
				var obj struct {
					Timestamp string `json:"timestamp"`
					SessionID string `json:"sessionId"`
					Type      string `json:"type"`
					CWD       string `json:"cwd"`
				}
				_ = json.Unmarshal([]byte(txt), &obj)
				recType := "session_event"
				if obj.Type != "" {
					recType = obj.Type
				}
				records = append(records, ArtifactRecord{
					Timestamp:      obj.Timestamp,
					Agent:          "claude_code",
					ArtifactSource: "projects/*.jsonl",
					RecordType:     recType,
					SessionID:      obj.SessionID,
					CommandOrPath:  obj.CWD,
					MessagePreview: Preview(txt, 240),
					RedactedSecret: red,
					SourceFile:     p,
				})
				findings = append(findings, checkCommonTextIndicators("claude_code", p, txt)...)
			}
			_ = f.Close()
		}
	}

	// 2. Post-30-day residual ~/.claude/history.jsonl (survives 30-day transcript purge).
	histPath := filepath.Join(claudeDir, "history.jsonl")
	if f, err := os.Open(histPath); err == nil {
		sc := bufio.NewScanner(f)
		sc.Buffer(make([]byte, 64*1024), 2*1024*1024)
		for sc.Scan() {
			raw := sc.Text()
			var entry struct {
				Display   string `json:"display"`
				Project   string `json:"project"`
				SessionID string `json:"sessionId"`
				Timestamp any    `json:"timestamp"`
			}
			if json.Unmarshal([]byte(raw), &entry) != nil {
				continue
			}
			txt, red := ScrubSecrets(entry.Display)
			records = append(records, ArtifactRecord{
				Agent:          "claude_code",
				ArtifactSource: "history.jsonl (post-30d residual)",
				RecordType:     "prompt",
				SessionID:      entry.SessionID,
				CommandOrPath:  entry.Project,
				MessagePreview: Preview(txt, 240),
				RedactedSecret: red,
				SourceFile:     histPath,
			})
			findings = append(findings, checkCommonTextIndicators("claude_code", histPath, txt)...)
		}
		_ = f.Close()
	}

	// 3. 7-day VS Code cache/sync-queue.json retaining copies of deleted tasks.
	for _, sq := range []string{
		filepath.Join(claudeDir, "cache", "sync-queue.json"),
		filepath.Join(claudeDir, "sync-queue.json"),
	} {
		if b, err := os.ReadFile(sq); err == nil && len(b) > 0 {
			txt, red := ScrubSecrets(string(b))
			records = append(records, ArtifactRecord{
				Agent:          "claude_code",
				ArtifactSource: "cache/sync-queue.json (7d residual)",
				RecordType:     "carved_sync_queue",
				RecoveredDel:   true,
				MessagePreview: Preview(txt, 240),
				RedactedSecret: red,
				SourceFile:     sq,
			})
			findings = append(findings, checkCommonTextIndicators("claude_code", sq, txt)...)
		}
	}

	// 4. Hooks & MCP configs (.claude/settings.json, .mcp.json).
	for _, cfg := range []string{
		filepath.Join(claudeDir, "settings.json"),
		filepath.Join(claudeDir, "settings.local.json"),
		filepath.Join(root, ".mcp.json"),
		filepath.Join(root, ".claude.json"),
	} {
		if b, err := os.ReadFile(cfg); err == nil && len(b) > 0 {
			txt, red := ScrubSecrets(string(b))
			records = append(records, ArtifactRecord{
				Agent:          "claude_code",
				ArtifactSource: filepath.Base(cfg),
				RecordType:     "hooks_or_mcp_config",
				MessagePreview: Preview(txt, 240),
				RedactedSecret: red,
				SourceFile:     cfg,
			})
			findings = append(findings, checkCommonTextIndicators("claude_code", cfg, txt)...)
		}
	}

	return records, findings
}
