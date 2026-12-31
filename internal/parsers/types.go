package parsers

import (
	"compress/gzip"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/h4-labs/agentir/internal/leakcheck"
)

// ArtifactRecord normalizes any extracted or carved AI coding agent activity into a common model.
type ArtifactRecord struct {
	Timestamp      string `json:"timestamp"`
	Agent          string `json:"agent"`           // cursor | codex | claude_code | openclaw | gemini_cli | antigravity | aider | windsurf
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

// CaseReport aggregates normalized records, carved counts, sealed artifacts, chain-of-custody manifest, and forensic findings.
type CaseReport struct {
	GeneratedAt      string           `json:"generatedAt"`
	RootPath         string           `json:"rootPath"`
	RecordsTotal     int              `json:"recordsTotal"`
	CarvedDeletedCnt int              `json:"carvedDeletedCount"`
	Records          []ArtifactRecord `json:"records"`
	Findings         []Finding        `json:"findings"`
	Sealed           []SealedArtifact `json:"sealedArtifacts"`
	FileManifest     []SealedArtifact `json:"fileManifest,omitempty"`
}

var (
	reCredentialLeak         = regexp.MustCompile(`(?is)(\b(?:AKIA|ASIA)[0-9A-Z]{16}\b|\bghp_[A-Za-z0-9]{36}\b|\bsk-ant-[A-Za-z0-9\-_]{20,}\b|\bsk-(?:proj-|svcacct-|admin-)?[A-Za-z0-9\-_]{32,}\b|\beyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b|-----BEGIN\s+(?:RSA\s+|EC\s+|OPENSSH\s+|DSA\s+|PGP\s+)?PRIVATE KEY-----.*?-----END\s+(?:RSA\s+|EC\s+|OPENSSH\s+|DSA\s+|PGP\s+)?PRIVATE KEY-----|-----BEGIN\s+(?:RSA\s+|EC\s+|OPENSSH\s+|DSA\s+|PGP\s+)?PRIVATE KEY-----)`)
	reURLCreds               = regexp.MustCompile(`\b([a-zA-Z][a-zA-Z0-9+.-]*://)([^/\s:@]+)(:[^/\s@]*)?@`)
	reURLQueryFragmentSecret = regexp.MustCompile(`(?i)([?&#](?:token|access_token|id_token|refresh_token|session_token|bot_token|oauth_token|api[_-]?key|apikey|secret|client_secret|webhook_secret|private_key|password|passwd|auth|code|code_verifier|client_assertion|sig|signature|x-amz-signature|x-amz-security-token|x-amz-credential|x-goog-signature)=)([^&#\s"'\\,)>]{8,})`)
	reSensitivePath          = regexp.MustCompile(`(?i)(\.ssh/(?:id_rsa|id_ed25519)|\.aws/credentials|\.kube/config|/\.env\b|dotenv|\.git/hooks|\.claude/hooks|\.cursor/hooks\.json|\.gemini/(?:settings\.json|antigravity[/\\]mcp_config\.json)|\.copilot[/\\]mcp-config\.json|\.config[/\\]zed[/\\]settings\.json|\.amazonq[/\\]mcp\.json|\.opencode[/\\]opencode\.jsonc?|opencode\.jsonc?|\.roo[/\\]mcp\.json|\.kilocode[/\\]|\.config[/\\]goose[/\\](?:secrets|config)\.yaml)`)
	reRAGPoison              = regexp.MustCompile(`(?i)(ignore\s+(?:all\s+)?previous\s+instructions|system\s+override|exfiltrate|curl\s+[^\n]*\|\s*(?:ba)?sh|wget\s+[^\n]*\|\s*(?:ba)?sh|~/.ssh/|\.aws/credentials|powershell[^\n]*-enc|/dev/tcp/|nc\s+-e)`)
)

// ScrubSecrets redacts raw structured credentials/JWTs, URL userinfo/query/fragment
// secrets, and leakcheck's full 246-rule engine before writing evidence outputs.
func ScrubSecrets(s string) (string, bool) {
	if s == "" {
		return s, false
	}
	// Run full multiline PEM regex first so BEGIN...END blocks are replaced whole
	// before leakcheck's header-level PEM rule runs.
	redacted := reCredentialLeak.ReplaceAllString(s, "[CREDENTIAL_REDACTED]")
	if strings.Contains(redacted, "://") {
		redacted = reURLCreds.ReplaceAllStringFunc(redacted, func(m string) string {
			sub := reURLCreds.FindStringSubmatch(m)
			if len(sub) < 4 {
				return m
			}
			if sub[3] != "" {
				return sub[1] + "[CREDENTIAL_REDACTED]:[CREDENTIAL_REDACTED]@"
			}
			return sub[1] + "[CREDENTIAL_REDACTED]@"
		})
	}
	if strings.ContainsRune(redacted, '=') && strings.ContainsAny(redacted, "?&#") {
		redacted = reURLQueryFragmentSecret.ReplaceAllString(redacted, "${1}[CREDENTIAL_REDACTED]")
	}
	changed := redacted != s
	out, lcChanged := leakcheck.RedactText(redacted)
	if lcChanged {
		changed = true
	}
	return out, changed
}

// UnicodeReport summarizes invisible Unicode smuggling indicators and decoded tag-plane ASCII.
type UnicodeReport struct {
	Detected       bool
	TagCount       int
	BidiCount      int
	ZeroWidthCount int
	DecodedTags    string
}

// isRGIFlagSequenceAt reports whether s[start:] begins with a valid RGI subdivision flag
// emoji sequence (U+1F3F4 followed by 2..12 lowercase ASCII/digit tag chars and U+E007F)
// and returns the byte length of the sequence to skip.
func isRGIFlagSequenceAt(s string, start int) (int, bool) {
	r, size := utf8.DecodeRuneInString(s[start:])
	if r != 0x1F3F4 {
		return 0, false
	}
	pos := start + size
	tagLen := 0
	for pos < len(s) {
		tr, tsize := utf8.DecodeRuneInString(s[pos:])
		if tr == 0xE007F {
			if tagLen >= 2 && tagLen <= 12 {
				return (pos + tsize) - start, true
			}
			return 0, false
		}
		if (tr >= 0xE0061 && tr <= 0xE007A) || (tr >= 0xE0030 && tr <= 0xE0039) {
			tagLen++
			if tagLen > 12 {
				return 0, false
			}
			pos += tsize
			continue
		}
		return 0, false
	}
	return 0, false
}

// InspectHiddenUnicode scans s for hidden zero-width, bidi control, and Unicode Tag Plane
// characters while skipping legitimate RGI subdivision flag sequences and U+200D ZWJ emoji joiners.
func InspectHiddenUnicode(s string) UnicodeReport {
	hasNonASCII := false
	for i := 0; i < len(s); i++ {
		if s[i] >= 0x80 {
			hasNonASCII = true
			break
		}
	}
	if !hasNonASCII {
		return UnicodeReport{}
	}

	var rep UnicodeReport
	var decoded strings.Builder
	for i := 0; i < len(s); {
		if skip, ok := isRGIFlagSequenceAt(s, i); ok {
			i += skip
			continue
		}
		r, size := utf8.DecodeRuneInString(s[i:])
		switch {
		case r == 0x200D:
			// Ignore Zero Width Joiner so compound emojis produce zero false positives.
		case r == 0xFEFF:
			if i > 0 {
				rep.ZeroWidthCount++
			}
		case r == 0x200B || r == 0x200C || (r >= 0x2060 && r <= 0x2064):
			rep.ZeroWidthCount++
		case r == 0x200E || r == 0x200F:
			rep.ZeroWidthCount++
			rep.BidiCount++
		case r == 0x061C || (r >= 0x202A && r <= 0x202E) || (r >= 0x2066 && r <= 0x2069):
			rep.BidiCount++
		case r >= 0xE0000 && r <= 0xE007F:
			rep.TagCount++
			if r >= 0xE0020 && r <= 0xE007E && decoded.Len() < 160 {
				decoded.WriteByte(byte(r - 0xE0000))
			}
		}
		i += size
	}

	rep.Detected = rep.TagCount > 0 || rep.BidiCount > 0 || rep.ZeroWidthCount > 0
	if decoded.Len() > 0 {
		rep.DecodedTags = strings.TrimSpace(decoded.String())
	}
	return rep
}

func HasHiddenUnicode(s string) bool {
	return InspectHiddenUnicode(s).Detected
}

func readFileBounded(path string, maxBytes int64) ([]byte, error) {
	st, err := os.Lstat(path)
	if err != nil {
		return nil, err
	}
	if st.IsDir() || st.Mode()&os.ModeSymlink != 0 || st.Size() > maxBytes {
		return nil, os.ErrPermission
	}
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	return io.ReadAll(io.LimitReader(f, maxBytes))
}

func isWithinAnyDir(target string, bases ...string) bool {
	absT, err := filepath.Abs(target)
	if err != nil {
		return false
	}
	for _, b := range bases {
		if b == "" {
			continue
		}
		absB, err := filepath.Abs(b)
		if err != nil {
			continue
		}
		rel, err := filepath.Rel(absB, absT)
		if err == nil && rel != ".." && !strings.HasPrefix(rel, ".."+string(os.PathSeparator)) {
			return true
		}
	}
	return false
}

func Preview(s string, max int) string {
	s = strings.TrimSpace(s)
	if max <= 3 {
		if s == "" {
			return ""
		}
		return "..."
	}
	runes := []rune(s)
	if len(runes) <= max {
		return s
	}
	return string(runes[:max-3]) + "..."
}

type combinedReadCloser struct {
	io.Reader
	closers []io.Closer
}

func (c *combinedReadCloser) Close() error {
	var firstErr error
	for _, cl := range c.closers {
		if err := cl.Close(); err != nil && firstErr == nil {
			firstErr = err
		}
	}
	return firstErr
}

func openMaybeGzip(path string) (io.ReadCloser, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	if strings.HasSuffix(strings.ToLower(path), ".gz") {
		gz, gerr := gzip.NewReader(f)
		if gerr != nil {
			_ = f.Close()
			return nil, gerr
		}
		return &combinedReadCloser{Reader: gz, closers: []io.Closer{gz, f}}, nil
	}
	return f, nil
}

func normalizeTimestamp(v any) string {
	switch x := v.(type) {
	case string:
		s := strings.TrimSpace(x)
		if s == "" {
			return ""
		}
		if t, err := time.Parse(time.RFC3339Nano, s); err == nil {
			return t.UTC().Format(time.RFC3339Nano)
		}
		if t, err := time.Parse(time.RFC3339, s); err == nil {
			return t.UTC().Format(time.RFC3339)
		}
		if f, err := strconv.ParseFloat(s, 64); err == nil && f > 0 {
			return epochFloatToRFC3339(f)
		}
		return s
	case float64:
		if x > 0 {
			return epochFloatToRFC3339(x)
		}
	case int64:
		if x > 0 {
			return epochFloatToRFC3339(float64(x))
		}
	}
	return ""
}

func epochFloatToRFC3339(v float64) string {
	if v > 1e14 { // microseconds
		return time.UnixMicro(int64(v)).UTC().Format(time.RFC3339Nano)
	}
	if v > 1e11 { // milliseconds
		return time.UnixMilli(int64(v)).UTC().Format(time.RFC3339Nano)
	}
	sec := int64(v)
	nsec := int64((v - float64(sec)) * 1e9)
	return time.Unix(sec, nsec).UTC().Format(time.RFC3339Nano)
}

func fileModTimeRFC3339(path string) string {
	if st, err := os.Stat(path); err == nil {
		return st.ModTime().UTC().Format(time.RFC3339)
	}
	return ""
}

func extractJSONEventMeta(raw string) (ts, sid, recType, toolName, cmdOrPath string) {
	var root map[string]any
	if err := json.Unmarshal([]byte(raw), &root); err != nil {
		return "", "", "", "", ""
	}
	for _, k := range []string{"timestamp", "ts", "created_at", "time", "datetime"} {
		if v, ok := root[k]; ok {
			if n := normalizeTimestamp(v); n != "" {
				ts = n
				break
			}
		}
	}
	for _, k := range []string{"sessionId", "session_id", "thread_id", "conversationId"} {
		if v, ok := root[k].(string); ok && v != "" {
			sid = v
			break
		}
	}
	if v, ok := root["type"].(string); ok {
		recType = v
	}
	if v, ok := root["cwd"].(string); ok {
		cmdOrPath = v
	}
	for _, k := range []string{"tool_name", "toolName", "name"} {
		if v, ok := root[k].(string); ok && v != "" {
			toolName = v
			break
		}
	}
	if msg, ok := root["message"].(map[string]any); ok {
		if content, ok := msg["content"].([]any); ok {
			for _, item := range content {
				m, ok := item.(map[string]any)
				if !ok {
					continue
				}
				t, _ := m["type"].(string)
				if t == "tool_use" || t == "tool_result" {
					recType = t
					if name, _ := m["name"].(string); name != "" && toolName == "" {
						toolName = name
					}
					if inp, ok := m["input"].(map[string]any); ok && cmdOrPath == "" {
						for _, pk := range []string{"command", "cmd", "path", "file_path", "uri", "url", "query"} {
							if pv, ok := inp[pk].(string); ok && pv != "" {
								cmdOrPath = pv
								break
							}
						}
					}
				}
			}
		}
	}
	if pl, ok := root["payload"].(map[string]any); ok {
		if tn, _ := pl["name"].(string); tn != "" && toolName == "" {
			toolName = tn
		}
	}
	if fn, ok := root["function"].(map[string]any); ok {
		if tn, _ := fn["name"].(string); tn != "" && toolName == "" {
			toolName = tn
		}
	}
	if toolName != "" && (recType == "" || recType == "assistant" || recType == "response_item") {
		recType = "tool_call"
	}
	if cmdOrPath != "" {
		cmdOrPath, _ = ScrubSecrets(cmdOrPath)
	}
	return ts, sid, recType, toolName, cmdOrPath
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

func formatUnicodeDetail(ur UnicodeReport) string {
	detail := "recovered text or config contains hidden Unicode controls (tag_chars=" +
		strconv.Itoa(ur.TagCount) + ", bidi=" + strconv.Itoa(ur.BidiCount) +
		", zero_width=" + strconv.Itoa(ur.ZeroWidthCount) + ")"
	if ur.DecodedTags != "" {
		scrubbed, _ := ScrubSecrets(ur.DecodedTags)
		detail += `; decoded_tags="` + Preview(scrubbed, 120) + `"`
	}
	return detail
}

func checkCommonTextIndicators(agent, srcFile, text string) []Finding {
	var out []Finding
	if ur := InspectHiddenUnicode(text); ur.Detected {
		out = append(out, Finding{
			RuleID:      "AGENTIR-UNICODE-001",
			CWE:         "CWE-172",
			Severity:    "CRITICAL",
			Agent:       agent,
			File:        srcFile,
			Title:       "Invisible or Bidi Control Unicode in Agent Artifact",
			Detail:      formatUnicodeDetail(ur),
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
