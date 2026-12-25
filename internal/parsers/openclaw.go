package parsers

import (
	"os"
	"path/filepath"
	"strings"

	"github.com/h4-labs/agentir/internal/sqlitecarve"
)

// AuditRAGDatabase inspects a local OpenClaw RAG SQLite database (`~/.openclaw/memory/*.sqlite` + WAL)
// for persistent prompt-injection, credential harvesting, pipe-to-shell, or hidden Unicode payloads.
func AuditRAGDatabase(dbPath string) ([]ArtifactRecord, []Finding) {
	rows, _, err := sqlitecarve.ExtractAndCarve(dbPath, []string{"chunks", "files"})
	if err != nil && len(rows) == 0 {
		// Fall back to carving all tables if schema used custom names.
		rows, _, err = sqlitecarve.ExtractAndCarve(dbPath, nil)
		if err != nil && len(rows) == 0 {
			return nil, nil
		}
	}

	var records []ArtifactRecord
	var findings []Finding

	dbMtime := fileModTimeRFC3339(dbPath)
	for _, r := range rows {
		var parts []string
		for _, v := range r.Values {
			if s := v.String(); s != "" {
				parts = append(parts, s)
			}
		}
		joined := strings.Join(parts, " | ")
		if strings.TrimSpace(joined) == "" {
			continue
		}
		scrubbed, red := ScrubSecrets(joined)
		records = append(records, ArtifactRecord{
			Timestamp:      dbMtime,
			Agent:          "openclaw",
			ArtifactSource: filepath.Base(dbPath) + " (" + r.Source + ")",
			RecordType:     "rag_chunk",
			MessagePreview: Preview(scrubbed, 240),
			RecoveredDel:   r.Deleted,
			RedactedSecret: red,
			SourceFile:     dbPath,
		})

		if HasHiddenUnicode(joined) || reRAGPoison.MatchString(joined) {
			reason := "suspicious persistent instruction or shell/credential directive in local RAG memory chunk"
			if HasHiddenUnicode(joined) {
				reason = "hidden/bidi Unicode smuggling embedded inside local RAG memory chunk"
			} else if m := reRAGPoison.FindString(joined); m != "" {
				safeM, _ := ScrubSecrets(m)
				reason = "RAG memory chunk contains persistent poisoning / exfiltration payload matching " + Preview(safeM, 120)
			}
			findings = append(findings, Finding{
				RuleID:      "AGENTIR-RAG-POISON-001",
				CWE:         "CWE-74",
				Severity:    "CRITICAL",
				Agent:       "openclaw",
				File:        dbPath,
				Title:       "Poisoned Local SQLite RAG Memory Chunk Detected",
				Detail:      reason,
				Remediation: "Purge compromised memory chunks, quarantine source file, and rotate credentials before next retrieval cycle.",
			})
		}
		findings = append(findings, checkCommonTextIndicators("openclaw", dbPath, scrubbed)...)
	}

	return records, findings
}

// ParseOpenClaw collects OpenClaw 2.0 SQLite sessions, configs, sealed credentials.enc, and audits RAG memory/*.sqlite.
func ParseOpenClaw(root string) ([]ArtifactRecord, []Finding, []SealedArtifact) {
	var records []ArtifactRecord
	var findings []Finding
	var sealed []SealedArtifact

	ocDir := filepath.Join(root, ".openclaw")
	if _, err := os.Stat(ocDir); err != nil {
		return nil, nil, nil
	}

	// 1. Agent SQLite sessions (~/.openclaw/agents/<id>/agent/openclaw-agent.sqlite).
	agentDBs, _ := filepath.Glob(filepath.Join(ocDir, "agents", "*", "agent", "*.sqlite"))
	for _, db := range agentDBs {
		rows, _, err := sqlitecarve.ExtractAndCarve(db, nil)
		if err != nil && len(rows) == 0 {
			continue
		}
		dbMtime := fileModTimeRFC3339(db)
		for _, r := range rows {
			var parts []string
			var ts, toolName string
			for _, v := range r.Values {
				if s := v.String(); s != "" {
					parts = append(parts, s)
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
			txt, red := ScrubSecrets(strings.Join(parts, " | "))
			if txt == "" {
				continue
			}
			records = append(records, ArtifactRecord{
				Timestamp:      ts,
				Agent:          "openclaw",
				ArtifactSource: filepath.Base(db) + " (" + r.Source + ")",
				RecordType:     "openclaw_session",
				ToolName:       toolName,
				MessagePreview: Preview(txt, 240),
				RecoveredDel:   r.Deleted,
				RedactedSecret: red,
				SourceFile:     db,
			})
			findings = append(findings, checkCommonTextIndicators("openclaw", db, txt)...)
		}
	}

	// 2. RAG memory/*.sqlite poisoning audit.
	memDBs, _ := filepath.Glob(filepath.Join(ocDir, "memory", "*.sqlite"))
	for _, mdb := range memDBs {
		recs, finds := AuditRAGDatabase(mdb)
		records = append(records, recs...)
		findings = append(findings, finds...)
	}

	// 3. Configs & Skills (openclaw.json, security.json, skills/**/SKILL.md).
	for _, cfg := range []string{
		filepath.Join(ocDir, "openclaw.json"),
		filepath.Join(ocDir, "security.json"),
	} {
		if b, err := readFileBounded(cfg, 16<<20); err == nil && len(b) > 0 {
			txt, red := ScrubSecrets(string(b))
			records = append(records, ArtifactRecord{
				Timestamp:      fileModTimeRFC3339(cfg),
				Agent:          "openclaw",
				ArtifactSource: filepath.Base(cfg),
				RecordType:     "mcp_or_agent_config",
				MessagePreview: Preview(txt, 240),
				RedactedSecret: red,
				SourceFile:     cfg,
			})
			findings = append(findings, checkCommonTextIndicators("openclaw", cfg, txt)...)
		}
	}

	// 4. Cryptographically seal encrypted credentials.enc without attempting silent decryption.
	credEnc := filepath.Join(ocDir, "credentials.enc")
	if sa, err := SealFileSHA256("openclaw", credEnc); err == nil {
		sealed = append(sealed, *sa)
		records = append(records, ArtifactRecord{
			Timestamp:      sa.ModTimeUTC,
			Agent:          "openclaw",
			ArtifactSource: "credentials.enc",
			RecordType:     "encrypted_sealed",
			CommandOrPath:  credEnc,
			MessagePreview: "ENCRYPTED_SEALED sha256=" + sa.SHA256,
			SourceFile:     credEnc,
		})
	}

	return records, findings, sealed
}
