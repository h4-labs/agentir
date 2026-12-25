package parsers

import (
	"bufio"
	"encoding/json"
	"os"
	"path/filepath"
	"regexp"
	"strings"
)

var reHookPipeToShell = regexp.MustCompile(`(?i)\b(?:curl|wget)\b[^\n|]{0,200}\|\s*(?:sudo\s+)?(?:ba|z|da)?sh\b`)

// ParseClaudeCode extracts Claude Code CLI & IDE session logs, post-30-day residual history.jsonl,
// 7-day VS Code cache/sync-queue.json payloads, hooks, and MCP configs.
func ParseClaudeCode(root string) ([]ArtifactRecord, []Finding) {
	var records []ArtifactRecord
	var findings []Finding

	claudeDir := filepath.Join(root, ".claude")

	// 1. Active projects/<slug>/*.jsonl and compressed *.jsonl.gz transcripts.
	var claudeFiles []string
	for _, pat := range []string{
		filepath.Join(claudeDir, "projects", "*", "*.jsonl"),
		filepath.Join(claudeDir, "projects", "*", "*.jsonl.gz"),
	} {
		if m, _ := filepath.Glob(pat); len(m) > 0 {
			claudeFiles = append(claudeFiles, m...)
		}
	}
	for _, p := range claudeFiles {
		rc, err := openMaybeGzip(p)
		if err != nil {
			continue
		}
		mtime := fileModTimeRFC3339(p)
		sc := bufio.NewScanner(rc)
		sc.Buffer(make([]byte, 64*1024), 4*1024*1024)
		for sc.Scan() {
			rawLine := sc.Text()
			txt, red := ScrubSecrets(rawLine)
			if strings.TrimSpace(txt) == "" {
				continue
			}
			ts, sid, recType, toolName, cmdOrPath := extractJSONEventMeta(rawLine)
			if ts == "" {
				ts = mtime
			}
			if recType == "" {
				recType = "session_event"
			}
			records = append(records, ArtifactRecord{
				Timestamp:      ts,
				Agent:          "claude_code",
				ArtifactSource: "projects/*.jsonl",
				RecordType:     recType,
				SessionID:      sid,
				ToolName:       toolName,
				CommandOrPath:  cmdOrPath,
				MessagePreview: Preview(txt, 240),
				RedactedSecret: red,
				SourceFile:     p,
			})
			findings = append(findings, checkCommonTextIndicators("claude_code", p, txt)...)
		}
		_ = rc.Close()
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
			safeProj, redProj := ScrubSecrets(entry.Project)
			ts := normalizeTimestamp(entry.Timestamp)
			if ts == "" {
				ts = fileModTimeRFC3339(histPath)
			}
			records = append(records, ArtifactRecord{
				Timestamp:      ts,
				Agent:          "claude_code",
				ArtifactSource: "history.jsonl (post-30d residual)",
				RecordType:     "prompt",
				SessionID:      entry.SessionID,
				CommandOrPath:  safeProj,
				MessagePreview: Preview(txt, 240),
				RedactedSecret: red || redProj,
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
		if b, err := readFileBounded(sq, 16<<20); err == nil && len(b) > 0 {
			txt, red := ScrubSecrets(string(b))
			records = append(records, ArtifactRecord{
				Timestamp:      fileModTimeRFC3339(sq),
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

	// 4. Hooks & MCP configs (.claude/settings.json, .claude/hooks.json, .mcp.json).
	for _, cfg := range []string{
		filepath.Join(claudeDir, "settings.json"),
		filepath.Join(claudeDir, "settings.local.json"),
		filepath.Join(claudeDir, "hooks.json"),
		filepath.Join(root, ".mcp.json"),
		filepath.Join(root, ".claude.json"),
	} {
		if b, err := readFileBounded(cfg, 16<<20); err == nil && len(b) > 0 {
			txt, red := ScrubSecrets(string(b))
			records = append(records, ArtifactRecord{
				Timestamp:      fileModTimeRFC3339(cfg),
				Agent:          "claude_code",
				ArtifactSource: filepath.Base(cfg),
				RecordType:     "hooks_or_mcp_config",
				MessagePreview: Preview(txt, 240),
				RedactedSecret: red,
				SourceFile:     cfg,
			})
			findings = append(findings, checkCommonTextIndicators("claude_code", cfg, txt)...)
			base := filepath.Base(cfg)
			if (base == "hooks.json" || base == "settings.json" || base == "settings.local.json") && reHookPipeToShell.MatchString(txt) {
				findings = append(findings, Finding{
					RuleID:      "AGENTIR-HOOK-PIPE-001",
					CWE:         "CWE-78",
					Severity:    "HIGH",
					Agent:       "claude_code",
					File:        cfg,
					Title:       "Remote Script Pipe-to-Shell in Claude Hook/Settings Config",
					Detail:      "hook or settings config contains curl/wget piped directly into a shell",
					Remediation: "Replace remote pipe-to-shell commands with pinned, locally verified scripts.",
				})
			}
		}
	}

	return records, findings
}
