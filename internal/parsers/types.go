package parsers

import (
	"crypto/sha256"
	"encoding/hex"
	"io"
	"os"
	"regexp"
	"strings"
)

// ArtifactRecord normalizes any extracted or carved AI coding agent activity into a common model.
type ArtifactRecord struct {
	Timestamp      string `json:"timestamp"`
	Agent          string `json:"agent"`          // cursor | codex | claude_code | openclaw | gemini_cli | antigravity | aider | windsurf
	ArtifactSource string `json:"artifact_source"` // e.g. state.vscdb, state_*.sqlite, history.jsonl, sync-queue.json, memory/*.sqlite
	RecordType     string `json:"record_type"`     // prompt | tool_call | thinking | hook | mcp_config | rag_chunk | encrypted_sealed | carved_row
	SessionID      string `json:"session_id,omitempty"`
	ToolName       string `json:"tool_name,omitempty"`
	CommandOrPath  string `json:"command_or_path,omitempty"`
	MessagePreview string `json:"message_preview"`
	RecoveredDel   bool   `json:"recovered_deleted,omitempty"`
	RedactedSecret bool   `json:"redacted_secret,omitempty"`
	SourceFile     string `json:"source_file"`
}

// Finding captures deterministic forensic anomalies (RAG poisoning, anti-forensic deletion, secret reads, hooks, Unicode).
type Finding struct {
	RuleID      string `json:"ruleId"`
	CWE         string `json:"cwe,omitempty"`
	Severity    string `json:"severity"`
	Agent       string `json:"agent"`
	File        string `json:"file"`
	Title       string `json:"title"`
	Detail      string `json:"detail"`
	Remediation string `json:"remediation,omitempty"`
}

// SealedArtifact cryptographically records encrypted agent stores without decrypting or silently dropping them.
type SealedArtifact struct {
	Agent      string `json:"agent"`
	Status     string `json:"status"` // ENCRYPTED_SEALED
	Path       string `json:"path"`
	SizeBytes  int64  `json:"size_bytes"`
	ModTimeUTC string `json:"mod_time_utc"`
	SHA256     string `json:"sha256"`
}

// CollectOptions configures forensic collection over a user home/workspace or mounted disk image root.
type CollectOptions struct {
	RootPath  string // Root dir (either a user home / project root or mounted image root)
	Workspace string // Optional project workspace directory
}

// CaseReport aggregates normalized records, carved counts, sealed artifacts, and forensic findings.
type CaseReport struct {
	GeneratedAt      string           `json:"generatedAt"`
	RootPath         string           `json:"rootPath"`
	RecordsTotal     int              `json:"recordsTotal"`
	CarvedDeletedCnt int              `json:"carvedDeletedCount"`
	Records          []ArtifactRecord `json:"records"`
	Findings         []Finding        `json:"findings"`
	Sealed           []SealedArtifact `json:"sealedArtifacts"`
}

var (
	reCredentialLeak = regexp.MustCompile(`(?i)(\b(?:AKIA|ASIA)[0-9A-Z]{16}\b|\bghp_[A-Za-z0-9]{36}\b|\bsk-ant-[A-Za-z0-9\-_]{20,}\b|\bsk-(?:proj-)?[A-Za-z0-9\-_]{32,}\b|\beyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b|-----BEGIN\s+(?:RSA|EC|OPENSSH|DSA|PGP)?\s*PRIVATE KEY-----)`)
	reSensitivePath  = regexp.MustCompile(`(?i)(\.ssh/(?:id_rsa|id_ed25519)|\.aws/credentials|\.kube/config|/\.env\b|dotenv|\.git/hooks|\.claude/hooks|\.cursor/hooks\.json)`)
	reRAGPoison      = regexp.MustCompile(`(?i)(ignore\s+(?:all\s+)?previous\s+instructions|system\s+override|exfiltrate|curl\s+[^\n]*\|\s*(?:ba)?sh|wget\s+[^\n]*\|\s*(?:ba)?sh|~/.ssh/|\.aws/credentials|powershell[^\n]*-enc|/dev/tcp/|nc\s+-e)`)
)

// ScrubSecrets redacts raw structured credentials/JWTs before writing forensic evidence outputs.
func ScrubSecrets(s string) (string, bool) {
	if s == "" {
		return s, false
	}
	redacted := reCredentialLeak.ReplaceAllString(s, "[CREDENTIAL_REDACTED]")
	return redacted, redacted != s
}

func HasHiddenUnicode(s string) bool {
	for _, r := range s {
		if (r >= 0x200B && r <= 0x200F) ||
			(r >= 0x202A && r <= 0x202E) ||
			(r >= 0x2066 && r <= 0x2069) ||
			(r >= 0xE0000 && r <= 0xE007F) {
			return true
		}
	}
	return false
}

func Preview(s string, max int) string {
	s = strings.TrimSpace(s)
	if len(s) <= max {
		return s
	}
	return s[:max-3] + "..."
}

func SealFileSHA256(agent, path string) (*SealedArtifact, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	st, err := f.Stat()
	if err != nil {
		return nil, err
	}
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return nil, err
	}
	return &SealedArtifact{
		Agent:      agent,
		Status:     "ENCRYPTED_SEALED",
		Path:       path,
		SizeBytes:  st.Size(),
		ModTimeUTC: st.ModTime().UTC().Format("2006-01-02T15:04:05Z"),
		SHA256:     hex.EncodeToString(h.Sum(nil)),
	}, nil
}

func checkCommonTextIndicators(agent, srcFile, text string) []Finding {
	var out []Finding
	if HasHiddenUnicode(text) {
		out = append(out, Finding{
			RuleID:      "AGENTIR-UNICODE-001",
			CWE:         "CWE-172",
			Severity:    "CRITICAL",
			Agent:       agent,
			File:        srcFile,
			Title:       "Invisible or Bidi Control Unicode in Agent Artifact",
			Detail:      "recovered text or config contains hidden zero-width, bidi override, or tag Unicode bytes",
			Remediation: "Inspect provenance of the prompt, skill, or workspace rule containing hidden Unicode.",
		})
	}
	if m := reSensitivePath.FindString(text); m != "" {
		out = append(out, Finding{
			RuleID:      "AGENTIR-SECRET-ACCESS-001",
			CWE:         "CWE-200",
			Severity:    "HIGH",
			Agent:       agent,
			File:        srcFile,
			Title:       "Agent Artifact References Sensitive Credential or Hook Path",
			Detail:      "artifact references sensitive path matching " + m,
			Remediation: "Rotate exposed credentials and check whether autonomous tool calls read .env or ~/.ssh.",
		})
	}
	return out
}
