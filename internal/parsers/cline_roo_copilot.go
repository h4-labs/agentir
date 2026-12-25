package parsers

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
)

func collectIDEGlobalStorageDirs(root, extensionID string) []string {
	candidates := []string{
		filepath.Join(root, ".config", "Code", "User", "globalStorage", extensionID),
		filepath.Join(root, ".config", "Code - Insiders", "User", "globalStorage", extensionID),
		filepath.Join(root, ".config", "VSCodium", "User", "globalStorage", extensionID),
		filepath.Join(root, ".config", "Cursor", "User", "globalStorage", extensionID),
		filepath.Join(root, ".config", "Windsurf", "User", "globalStorage", extensionID),
		filepath.Join(root, "AppData", "Roaming", "Code", "User", "globalStorage", extensionID),
		filepath.Join(root, "AppData", "Roaming", "Cursor", "User", "globalStorage", extensionID),
		filepath.Join(root, "AppData", "Roaming", "Windsurf", "User", "globalStorage", extensionID),
		filepath.Join(root, "Library", "Application Support", "Code", "User", "globalStorage", extensionID),
		filepath.Join(root, "Library", "Application Support", "Cursor", "User", "globalStorage", extensionID),
		filepath.Join(root, "globalStorage", extensionID),
		filepath.Join(root, extensionID),
	}
	if homeGlobs, err := filepath.Glob(filepath.Join(root, "Users", "*", "AppData", "Roaming", "Code", "User", "globalStorage", extensionID)); err == nil {
		candidates = append(candidates, homeGlobs...)
	}
	if nixGlobs, err := filepath.Glob(filepath.Join(root, "home", "*", ".config", "Code", "User", "globalStorage", extensionID)); err == nil {
		candidates = append(candidates, nixGlobs...)
	}
	return dedupeExistingDirs(candidates)
}

func collectIDEWorkspaceStorageDirs(root string) []string {
	candidates := []string{
		filepath.Join(root, ".config", "Code", "User", "workspaceStorage"),
		filepath.Join(root, ".config", "Code - Insiders", "User", "workspaceStorage"),
		filepath.Join(root, ".config", "VSCodium", "User", "workspaceStorage"),
		filepath.Join(root, "AppData", "Roaming", "Code", "User", "workspaceStorage"),
		filepath.Join(root, "Library", "Application Support", "Code", "User", "workspaceStorage"),
		filepath.Join(root, "workspaceStorage"),
	}
	if homeGlobs, err := filepath.Glob(filepath.Join(root, "Users", "*", "AppData", "Roaming", "Code", "User", "workspaceStorage")); err == nil {
		candidates = append(candidates, homeGlobs...)
	}
	if nixGlobs, err := filepath.Glob(filepath.Join(root, "home", "*", ".config", "Code", "User", "workspaceStorage")); err == nil {
		candidates = append(candidates, nixGlobs...)
	}
	return dedupeExistingDirs(candidates)
}

func dedupeExistingDirs(dirs []string) []string {
	seen := make(map[string]bool)
	var out []string
	for _, d := range dirs {
		clean := filepath.Clean(d)
		if seen[clean] {
			continue
		}
		seen[clean] = true
		if st, err := os.Stat(clean); err == nil && st.IsDir() {
			out = append(out, clean)
		}
	}
	return out
}

func parseClineFamily(root, agentName, extensionID, mcpFileName string) ([]ArtifactRecord, []Finding) {
	var records []ArtifactRecord
	var findings []Finding

	for _, storageDir := range collectIDEGlobalStorageDirs(root, extensionID) {
		mcpPath := filepath.Join(storageDir, "settings", mcpFileName)
		if b, err := readFileBounded(mcpPath, 16<<20); err == nil && len(b) > 0 {
			txt, red := ScrubSecrets(string(b))
			records = append(records, ArtifactRecord{
				Timestamp:      fileModTimeRFC3339(mcpPath),
				Agent:          agentName,
				ArtifactSource: mcpFileName,
				RecordType:     "mcp_config",
				CommandOrPath:  mcpPath,
				MessagePreview: Preview(txt, 240),
				RedactedSecret: red,
				SourceFile:     mcpPath,
			})
			findings = append(findings, checkCommonTextIndicators(agentName, mcpPath, txt)...)
			if reRAGPoison.MatchString(txt) {
				findings = append(findings, Finding{
					RuleID:      "AGENTIR-MCP-SUSPICIOUS-001",
					CWE:         "CWE-78",
					Severity:    "HIGH",
					Agent:       agentName,
					File:        mcpPath,
					Title:       "Suspicious Command or Injection Pattern in MCP Settings",
					Detail:      "recovered MCP configuration matches high-risk execution or exfiltration pattern",
					Remediation: "Audit MCP server commands/args and disable untrusted workspace overrides.",
				})
			}
		}

		taskDirs, _ := filepath.Glob(filepath.Join(storageDir, "tasks", "*"))
		for _, td := range taskDirs {
			st, err := os.Stat(td)
			if err != nil || !st.IsDir() {
				continue
			}
			taskID := filepath.Base(td)
			for _, histFile := range []string{"api_conversation_history.json", "ui_messages.json"} {
				fp := filepath.Join(td, histFile)
				b, err := readFileBounded(fp, 16<<20)
				if err != nil || len(b) == 0 {
					continue
				}
				recs, finds := parseClineMessageArray(agentName, histFile, taskID, fp, b)
				records = append(records, recs...)
				findings = append(findings, finds...)
			}
		}
	}

	return records, findings
}

func parseClineMessageArray(agentName, srcName, sessionID, srcFile string, raw []byte) ([]ArtifactRecord, []Finding) {
	var entries []map[string]any
	if err := json.Unmarshal(raw, &entries); err != nil {
		txt, red := ScrubSecrets(string(raw))
		return []ArtifactRecord{{
			Timestamp:      fileModTimeRFC3339(srcFile),
			Agent:          agentName,
			ArtifactSource: srcName,
			RecordType:     "conversation_blob",
			SessionID:      sessionID,
			MessagePreview: Preview(txt, 240),
			RedactedSecret: red,
			SourceFile:     srcFile,
		}}, checkCommonTextIndicators(agentName, srcFile, txt)
	}

	fallbackTS := fileModTimeRFC3339(srcFile)
	var records []ArtifactRecord
	var findings []Finding
	seenFind := make(map[string]bool)

	for _, item := range entries {
		ts := fallbackTS
		for _, k := range []string{"ts", "timestamp", "createdAt"} {
			if v, ok := item[k]; ok {
				if n := normalizeTimestamp(v); n != "" {
					ts = n
					break
				}
			}
		}

		recType := "prompt"
		if r, _ := item["role"].(string); r == "assistant" {
			recType = "assistant"
		} else if t, _ := item["type"].(string); t != "" {
			recType = t
		}

		toolName, _ := item["tool"].(string)
		if toolName == "" {
			toolName, _ = item["say"].(string)
		}
		cmdOrPath := ""

		bItem, _ := json.Marshal(item)
		itemStr := string(bItem)
		if contentArr, ok := item["content"].([]any); ok {
			for _, sub := range contentArr {
				sm, ok := sub.(map[string]any)
				if !ok {
					continue
				}
				st, _ := sm["type"].(string)
				if st == "tool_use" || st == "tool_result" {
					recType = st
					if tn, _ := sm["name"].(string); tn != "" {
						toolName = tn
					}
					if inp, ok := sm["input"].(map[string]any); ok {
						for _, pk := range []string{"command", "path", "url", "uri"} {
							if pv, _ := inp[pk].(string); pv != "" {
								cmdOrPath = pv
								break
							}
						}
					}
				}
			}
		}
		if toolName != "" && (recType == "assistant" || recType == "say") {
			recType = "tool_call"
		}

		txt, red := ScrubSecrets(itemStr)
		safeCmd, redCmd := ScrubSecrets(cmdOrPath)
		records = append(records, ArtifactRecord{
			Timestamp:      ts,
			Agent:          agentName,
			ArtifactSource: srcName,
			RecordType:     recType,
			SessionID:      sessionID,
			ToolName:       toolName,
			CommandOrPath:  Preview(safeCmd, 160),
			MessagePreview: Preview(txt, 240),
			RedactedSecret: red || redCmd,
			SourceFile:     srcFile,
		})
		for _, f := range checkCommonTextIndicators(agentName, srcFile, txt) {
			key := f.RuleID + "|" + f.Detail
			if !seenFind[key] {
				seenFind[key] = true
				findings = append(findings, f)
			}
		}
	}
	return records, findings
}

// ParseCline extracts task conversations, tool calls, and MCP settings from Cline (saoudrizwan.claude-dev).
func ParseCline(root string) ([]ArtifactRecord, []Finding) {
	return parseClineFamily(root, "cline", "saoudrizwan.claude-dev", "cline_mcp_settings.json")
}

// ParseRooCode extracts task conversations, tool calls, and MCP settings from Roo Code (rooveterinaryinc.roo-cline).
func ParseRooCode(root string) ([]ArtifactRecord, []Finding) {
	return parseClineFamily(root, "roo_code", "rooveterinaryinc.roo-cline", "mcp_settings.json")
}

// ParseCopilot extracts GitHub Copilot Chat workspace sessions, Copilot CLI session logs,
// and VS Code / Copilot MCP configuration files.
func ParseCopilot(root, workspace string) ([]ArtifactRecord, []Finding) {
	var records []ArtifactRecord
	var findings []Finding
	seenFiles := make(map[string]bool)

	ws := workspace
	if ws == "" {
		ws = root
	}

	// 1. Copilot CLI / VS Code MCP configuration files.
	mcpCandidates := []string{
		filepath.Join(root, ".copilot", "mcp-config.json"),
		filepath.Join(root, ".copilot", "config.json"),
		filepath.Join(ws, ".vscode", "mcp.json"),
	}
	if root != ws {
		mcpCandidates = append(mcpCandidates, filepath.Join(root, ".vscode", "mcp.json"))
	}
	for _, cfgPath := range mcpCandidates {
		clean := filepath.Clean(cfgPath)
		if seenFiles[clean] {
			continue
		}
		if b, err := os.ReadFile(clean); err == nil && len(b) > 0 {
			seenFiles[clean] = true
			txt, red := ScrubSecrets(string(b))
			records = append(records, ArtifactRecord{
				Timestamp:      fileModTimeRFC3339(clean),
				Agent:          "github_copilot",
				ArtifactSource: filepath.Base(clean),
				RecordType:     "mcp_config",
				CommandOrPath:  clean,
				MessagePreview: Preview(txt, 240),
				RedactedSecret: red,
				SourceFile:     clean,
			})
			findings = append(findings, checkCommonTextIndicators("github_copilot", clean, txt)...)
		}
	}

	// 2. Copilot CLI JSONL session-state events.
	cliEventGlobs := []string{
		filepath.Join(root, ".copilot", "session-state", "*", "events.jsonl"),
		filepath.Join(root, ".copilot", "session-state", "*.jsonl"),
	}
	for _, g := range cliEventGlobs {
		files, _ := filepath.Glob(g)
		for _, fp := range files {
			clean := filepath.Clean(fp)
			if seenFiles[clean] {
				continue
			}
			seenFiles[clean] = true
			recs, finds := parseCopilotJSONL(clean, "events.jsonl")
			records = append(records, recs...)
			findings = append(findings, finds...)
		}
	}

	// 3. VS Code IDE Copilot Chat sessions & globalStorage.
	var sessionFiles []string
	for _, wsDir := range collectIDEWorkspaceStorageDirs(root) {
		matches, _ := filepath.Glob(filepath.Join(wsDir, "*", "chatSessions", "*.json"))
		sessionFiles = append(sessionFiles, matches...)
	}
	for _, gsDir := range collectIDEGlobalStorageDirs(root, "github.copilot-chat") {
		matches, _ := filepath.Glob(filepath.Join(gsDir, "*.json"))
		sessionFiles = append(sessionFiles, matches...)
		nested, _ := filepath.Glob(filepath.Join(gsDir, "*", "*.json"))
		sessionFiles = append(sessionFiles, nested...)
	}

	for _, sf := range sessionFiles {
		clean := filepath.Clean(sf)
		if seenFiles[clean] {
			continue
		}
		seenFiles[clean] = true
		b, err := os.ReadFile(clean)
		if err != nil || len(b) == 0 {
			continue
		}
		var doc map[string]any
		if err := json.Unmarshal(b, &doc); err != nil {
			txt, red := ScrubSecrets(string(b))
			records = append(records, ArtifactRecord{
				Timestamp:      fileModTimeRFC3339(clean),
				Agent:          "github_copilot",
				ArtifactSource: filepath.Base(clean),
				RecordType:     "chat_session",
				MessagePreview: Preview(txt, 240),
				RedactedSecret: red,
				SourceFile:     clean,
			})
			findings = append(findings, checkCommonTextIndicators("github_copilot", clean, txt)...)
			continue
		}

		sid, _ := doc["sessionId"].(string)
		if sid == "" {
			sid = strings.TrimSuffix(filepath.Base(clean), filepath.Ext(clean))
		}
		baseTS := normalizeTimestamp(doc["creationDate"])
		if baseTS == "" {
			baseTS = fileModTimeRFC3339(clean)
		}

		if reqs, ok := doc["requests"].([]any); ok && len(reqs) > 0 {
			for _, reqRaw := range reqs {
				rm, ok := reqRaw.(map[string]any)
				if !ok {
					continue
				}
				ts := normalizeTimestamp(rm["timestamp"])
				if ts == "" {
					ts = baseTS
				}
				msgBytes, _ := json.Marshal(rm)
				txt, red := ScrubSecrets(string(msgBytes))
				toolName := ""
				if ag, ok := rm["agent"].(map[string]any); ok {
					toolName, _ = ag["id"].(string)
				}
				records = append(records, ArtifactRecord{
					Timestamp:      ts,
					Agent:          "github_copilot",
					ArtifactSource: filepath.Base(clean),
					RecordType:     "chat_turn",
					SessionID:      sid,
					ToolName:       toolName,
					MessagePreview: Preview(txt, 240),
					RedactedSecret: red,
					SourceFile:     clean,
				})
				findings = append(findings, checkCommonTextIndicators("github_copilot", clean, txt)...)
			}
			continue
		}

		txt, red := ScrubSecrets(string(b))
		records = append(records, ArtifactRecord{
			Timestamp:      baseTS,
			Agent:          "github_copilot",
			ArtifactSource: filepath.Base(clean),
			RecordType:     "chat_session",
			SessionID:      sid,
			MessagePreview: Preview(txt, 240),
			RedactedSecret: red,
			SourceFile:     clean,
		})
		findings = append(findings, checkCommonTextIndicators("github_copilot", clean, txt)...)
	}

	return records, findings
}

func parseCopilotJSONL(srcFile, srcName string) ([]ArtifactRecord, []Finding) {
	b, err := os.ReadFile(srcFile)
	if err != nil || len(b) == 0 {
		return nil, nil
	}
	fallbackTS := fileModTimeRFC3339(srcFile)
	var records []ArtifactRecord
	var findings []Finding
	for _, line := range strings.Split(string(b), "\n") {
		trimmed := strings.TrimSpace(line)
		if trimmed == "" {
			continue
		}
		ts, sid, recType, toolName, cmdOrPath := extractJSONEventMeta(trimmed)
		if ts == "" {
			ts = fallbackTS
		}
		if recType == "" {
			recType = "session_event"
		}
		txt, red := ScrubSecrets(trimmed)
		records = append(records, ArtifactRecord{
			Timestamp:      ts,
			Agent:          "github_copilot",
			ArtifactSource: srcName,
			RecordType:     recType,
			SessionID:      sid,
			ToolName:       toolName,
			CommandOrPath:  Preview(cmdOrPath, 160),
			MessagePreview: Preview(txt, 240),
			RedactedSecret: red,
			SourceFile:     srcFile,
		})
		findings = append(findings, checkCommonTextIndicators("github_copilot", srcFile, txt)...)
	}
	return records, findings
}
