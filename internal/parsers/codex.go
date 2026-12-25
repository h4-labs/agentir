package parsers

import (
	"bufio"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"

	"github.com/h4-labs/agentir/internal/sqlitecarve"
)

// ParseCodex inspects $CODEX_HOME / ~/.codex artifacts dynamically:
// state_*.sqlite (never hardcoding state_5.sqlite), logs_*.sqlite, thread_history_*.sqlite,
// orphan -wal files, sessions/**/rollout-*.jsonl, archived_sessions/, and history.jsonl,
// plus anti-forensic cross-checking for deleted rollout transcripts.
func ParseCodex(root string) ([]ArtifactRecord, []Finding) {
	var records []ArtifactRecord
	var findings []Finding

	codexDir := filepath.Join(root, ".codex")
	if _, err := os.Stat(codexDir); err != nil {
		return nil, nil
	}

	knownThreadIDs := make(map[string]string) // id -> source file
	existingRollouts := make(map[string]bool) // filename or thread ID seen in rollout-*.jsonl

	// 1. Dynamic SQLite + orphan WAL discovery (handles 0-byte truncated DB + orphan -wal).
	sqliteGlobs := []string{
		filepath.Join(codexDir, "state_*.sqlite"),
		filepath.Join(codexDir, "logs_*.sqlite"),
		filepath.Join(codexDir, "thread_history_*.sqlite"),
	}
	dbSeen := make(map[string]bool)
	for _, pat := range sqliteGlobs {
		matches, _ := filepath.Glob(pat)
		walMatches, _ := filepath.Glob(pat + "-wal")
		for _, wm := range walMatches {
			base := strings.TrimSuffix(wm, "-wal")
			matches = append(matches, base)
		}
		for _, dbPath := range matches {
			if dbSeen[dbPath] {
				continue
			}
			dbSeen[dbPath] = true
			rows, _, err := sqlitecarve.ExtractAndCarve(dbPath, nil)
			if err != nil && len(rows) == 0 {
				continue
			}
			dbMtime := fileModTimeRFC3339(dbPath)
			for _, r := range rows {
				var cols []string
				sid := ""
				var ts, toolName string
				for idx, v := range r.Values {
					s := v.String()
					if s != "" {
						cols = append(cols, s)
						if idx == 0 && r.Table == "threads" && len(s) >= 8 && len(s) <= 64 && !strings.ContainsAny(s, " \t\n") {
							sid = s
							knownThreadIDs[sid] = dbPath
						}
						if t, _, _, tn, _ := extractJSONEventMeta(s); t != "" || tn != "" {
							if t != "" {
								ts = t
							}
							if tn != "" {
								toolName = tn
							}
						}
					}
				}
				if ts == "" {
					ts = dbMtime
				}
				joined, red := ScrubSecrets(strings.Join(cols, " | "))
				if joined == "" {
					continue
				}
				records = append(records, ArtifactRecord{
					Timestamp:      ts,
					Agent:          "codex",
					ArtifactSource: filepath.Base(dbPath) + " (" + r.Source + ")",
					RecordType:     "sqlite_thread_or_carved",
					SessionID:      sid,
					ToolName:       toolName,
					MessagePreview: Preview(joined, 240),
					RecoveredDel:   r.Deleted || r.Source == "orphan_wal",
					RedactedSecret: red,
					SourceFile:     dbPath,
				})
				findings = append(findings, checkCommonTextIndicators("codex", dbPath, joined)...)
			}
		}
	}

	// 2. Scan existing rollout-*.jsonl sessions and archived_sessions.
	for _, sessBase := range []string{
		filepath.Join(codexDir, "sessions"),
		filepath.Join(codexDir, "archived_sessions"),
	} {
		_ = filepath.Walk(sessBase, func(p string, info os.FileInfo, werr error) error {
			if werr != nil || info.IsDir() {
				return nil
			}
			lowName := strings.ToLower(info.Name())
			if !strings.HasSuffix(lowName, ".jsonl") && !strings.HasSuffix(lowName, ".jsonl.gz") {
				return nil
			}
			existingRollouts[strings.ToLower(p)] = true
			existingRollouts[lowName] = true
			rc, err := openMaybeGzip(p)
			if err != nil {
				return nil
			}
			defer rc.Close()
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
					Agent:          "codex",
					ArtifactSource: "rollout_jsonl",
					RecordType:     recType,
					SessionID:      sid,
					ToolName:       toolName,
					CommandOrPath:  cmdOrPath,
					MessagePreview: Preview(txt, 240),
					RedactedSecret: red,
					SourceFile:     p,
				})
				findings = append(findings, checkCommonTextIndicators("codex", p, txt)...)
			}
			return nil
		})
	}

	// 3. Parse residual ~/.codex/history/history.jsonl (plus legacy ~/.codex/history.jsonl).
	for _, hPath := range []string{
		filepath.Join(codexDir, "history", "history.jsonl"),
		filepath.Join(codexDir, "history.jsonl"),
	} {
		f, err := os.Open(hPath)
		if err != nil {
			continue
		}
		sc := bufio.NewScanner(f)
		sc.Buffer(make([]byte, 64*1024), 4*1024*1024)
		for sc.Scan() {
			line := sc.Bytes()
			var entry struct {
				SessionID string `json:"session_id"`
				TS        any    `json:"ts"`
				Text      string `json:"text"`
			}
			if json.Unmarshal(line, &entry) != nil {
				continue
			}
			if entry.SessionID != "" {
				knownThreadIDs[entry.SessionID] = hPath
			}
			txt, red := ScrubSecrets(entry.Text)
			ts := normalizeTimestamp(entry.TS)
			if ts == "" {
				ts = fileModTimeRFC3339(hPath)
			}
			records = append(records, ArtifactRecord{
				Timestamp:      ts,
				Agent:          "codex",
				ArtifactSource: "history.jsonl",
				RecordType:     "prompt",
				SessionID:      entry.SessionID,
				MessagePreview: Preview(txt, 240),
				RedactedSecret: red,
				SourceFile:     hPath,
			})
			findings = append(findings, checkCommonTextIndicators("codex", hPath, txt)...)
		}
		_ = f.Close()
	}

	// 4. Anti-forensics deletion cross-check: thread/session recorded in history/SQLite with no rollout JSONL.
	if len(knownThreadIDs) > 0 {
		for sid, src := range knownThreadIDs {
			lowSID := strings.ToLower(sid)
			matched := false
			for pathOrName := range existingRollouts {
				if strings.Contains(pathOrName, lowSID) {
					matched = true
					break
				}
			}
			if !matched {
				findings = append(findings, Finding{
					RuleID:      "AGENTIR-ANTIFORENSICS-001",
					CWE:         "CWE-778",
					Severity:    "HIGH",
					Agent:       "codex",
					File:        src,
					Title:       "Codex Session Transcript Missing for Recorded Thread ID",
					Detail:      "session_id " + sid + " exists in " + filepath.Base(src) + " without a matching sessions/**/rollout-*.jsonl transcript",
					Remediation: "Recover deleted rollout JSONL from backups, USN Journal, or SQLite WAL frames.",
				})
			}
		}
	}

	return records, findings
}
