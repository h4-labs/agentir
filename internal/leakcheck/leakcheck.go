package leakcheck

import (
	"bufio"
	"compress/gzip"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"time"

	"github.com/h4-labs/agentir/internal/sqlitecarve"
)

const maxTextFileBytes = 32 << 20 // 32 MiB cap per text log/config

// StorageLayer labels where an exposure survived on disk.
const (
	LayerLiveText           = "LIVE_TEXT"
	LayerAllowedForeverRule = "ALLOWED_FOREVER_RULE"
	LayerLiveSQLite         = "LIVE_SQLITE"
	LayerDeletedFreeblock   = "DELETED_SQLITE_FREEBLOCK"
	LayerDeletedUnallocated = "DELETED_SQLITE_UNALLOCATED"
	LayerDeletedFreelist    = "DELETED_SQLITE_FREELIST"
	LayerDeletedWALHistory  = "DELETED_WAL_HISTORY"
	LayerOrphanWAL          = "ORPHAN_WAL"
	LayerRollbackJournal    = "ROLLBACK_JOURNAL"
	LayerDeletedRow         = "DELETED_SQLITE_ROW"
)

// SecretRule defines one high-precision credential detector and its rotation page.
type SecretRule struct {
	Kind      string
	Severity  string // CRITICAL | HIGH | MEDIUM
	Regex     *regexp.Regexp
	MaskLen   int
	RotateURL string
	Group     int // capture group containing the secret (0 = whole match)
}

// DefaultRules covers major AI provider, cloud, VCS, payment, and auth tokens seen in 2026 agent logs.
// Rules avoid \b on the left because "_" is a word char in RE2, which would miss tokens
// embedded in identifiers or filenames (e.g. "KEY_ghp_...", "drop_AKIA...").
var DefaultRules = []SecretRule{
	{
		Kind:      "anthropic_api_key",
		Severity:  "CRITICAL",
		Regex:     regexp.MustCompile(`(?:^|[^A-Za-z0-9])(sk-ant-(?:api03|admin01)-[A-Za-z0-9\-_]{24,}|sk-ant-[A-Za-z0-9\-_]{24,})`),
		MaskLen:   10,
		RotateURL: "https://console.anthropic.com/settings/keys",
		Group:     1,
	},
	{
		Kind:      "openai_project_key",
		Severity:  "CRITICAL",
		Regex:     regexp.MustCompile(`(?:^|[^A-Za-z0-9])(sk-(?:proj|svcacct|admin)-[A-Za-z0-9\-_]{24,})`),
		MaskLen:   10,
		RotateURL: "https://platform.openai.com/api-keys",
		Group:     1,
	},
	{
		Kind:      "openrouter_api_key",
		Severity:  "CRITICAL",
		Regex:     regexp.MustCompile(`(?:^|[^A-Za-z0-9])(sk-or-v1-[A-Za-z0-9]{32,})`),
		MaskLen:   10,
		RotateURL: "https://openrouter.ai/settings/keys",
		Group:     1,
	},
	{
		Kind:      "groq_api_key",
		Severity:  "CRITICAL",
		Regex:     regexp.MustCompile(`(?:^|[^A-Za-z0-9])(gsk_[A-Za-z0-9]{32,})`),
		MaskLen:   8,
		RotateURL: "https://console.groq.com/keys",
		Group:     1,
	},
	{
		Kind:      "fireworks_api_key",
		Severity:  "CRITICAL",
		Regex:     regexp.MustCompile(`(?:^|[^A-Za-z0-9])(fw_[A-Za-z0-9]{20,})`),
		MaskLen:   7,
		RotateURL: "https://fireworks.ai/account/api-keys",
		Group:     1,
	},
	{
		Kind:      "openai_api_key",
		Severity:  "CRITICAL",
		Regex:     regexp.MustCompile(`(?:^|[^A-Za-z0-9])(sk-[A-Za-z0-9]{32,})`),
		MaskLen:   7,
		RotateURL: "https://platform.openai.com/api-keys",
		Group:     1,
	},
	{
		Kind:      "aws_access_key_id",
		Severity:  "CRITICAL",
		Regex:     regexp.MustCompile(`(?:^|[^A-Za-z0-9])((?:AKIA|ASIA)[0-9A-Z]{16})(?:[^A-Za-z0-9]|$)`),
		MaskLen:   8,
		RotateURL: "https://console.aws.amazon.com/iam/home#/security_credentials",
		Group:     1,
	},
	{
		Kind:      "github_fine_pat",
		Severity:  "CRITICAL",
		Regex:     regexp.MustCompile(`(?:^|[^A-Za-z0-9])(github_pat_[A-Za-z0-9_]{30,})`),
		MaskLen:   14,
		RotateURL: "https://github.com/settings/tokens",
		Group:     1,
	},
	{
		Kind:      "github_pat",
		Severity:  "CRITICAL",
		Regex:     regexp.MustCompile(`(?:^|[^A-Za-z0-9])(gh[pousr]_[A-Za-z0-9]{30,})`),
		MaskLen:   8,
		RotateURL: "https://github.com/settings/tokens",
		Group:     1,
	},
	{
		Kind:      "gitlab_pat",
		Severity:  "CRITICAL",
		Regex:     regexp.MustCompile(`(?:^|[^A-Za-z0-9])(glpat-[A-Za-z0-9\-_]{20,})`),
		MaskLen:   9,
		RotateURL: "https://gitlab.com/-/user_settings/personal_access_tokens",
		Group:     1,
	},
	{
		Kind:      "google_api_key",
		Severity:  "HIGH",
		Regex:     regexp.MustCompile(`(?:^|[^A-Za-z0-9])(AIza[0-9A-Za-z\-_]{35})`),
		MaskLen:   8,
		RotateURL: "https://console.cloud.google.com/apis/credentials",
		Group:     1,
	},
	{
		Kind:      "huggingface_token",
		Severity:  "HIGH",
		Regex:     regexp.MustCompile(`(?:^|[^A-Za-z0-9])(hf_[A-Za-z0-9]{30,})`),
		MaskLen:   7,
		RotateURL: "https://huggingface.co/settings/tokens",
		Group:     1,
	},
	{
		Kind:      "stripe_live_key",
		Severity:  "CRITICAL",
		Regex:     regexp.MustCompile(`(?:^|[^A-Za-z0-9])((?:sk|rk)_live_[A-Za-z0-9]{24,})`),
		MaskLen:   10,
		RotateURL: "https://dashboard.stripe.com/apikeys",
		Group:     1,
	},
	{
		Kind:      "slack_token",
		Severity:  "HIGH",
		Regex:     regexp.MustCompile(`(?:^|[^A-Za-z0-9])(xox[baprs]-[0-9A-Za-z\-]{18,})`),
		MaskLen:   8,
		RotateURL: "https://api.slack.com/apps",
		Group:     1,
	},
	{
		Kind:      "npm_token",
		Severity:  "CRITICAL",
		Regex:     regexp.MustCompile(`(?:^|[^A-Za-z0-9])(npm_[A-Za-z0-9]{32,})`),
		MaskLen:   7,
		RotateURL: "https://www.npmjs.com/settings/~/tokens",
		Group:     1,
	},
	{
		Kind:      "pypi_token",
		Severity:  "CRITICAL",
		Regex:     regexp.MustCompile(`(?:^|[^A-Za-z0-9])(pypi-[A-Za-z0-9\-_]{32,})`),
		MaskLen:   8,
		RotateURL: "https://pypi.org/manage/account/",
		Group:     1,
	},
	{
		Kind:      "sendgrid_api_key",
		Severity:  "HIGH",
		Regex:     regexp.MustCompile(`(?:^|[^A-Za-z0-9])(SG\.[A-Za-z0-9\-_]{16,}\.[A-Za-z0-9\-_]{24,})`),
		MaskLen:   7,
		RotateURL: "https://app.sendgrid.com/settings/api_keys",
		Group:     1,
	},
	{
		Kind:      "private_key_pem",
		Severity:  "CRITICAL",
		Regex:     regexp.MustCompile(`-----BEGIN (?:RSA |EC |OPENSSH |DSA |PGP )?PRIVATE KEY-----`),
		MaskLen:   20,
		RotateURL: "Rotate the corresponding SSH/TLS key and revoke authorized_keys/certs",
	},
	{
		Kind:      "jwt",
		Severity:  "MEDIUM",
		Regex:     regexp.MustCompile(`\beyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b`),
		MaskLen:   10,
		RotateURL: "Revoke active session / refresh token in the issuing IdP or IDE",
	},
	{
		Kind:      "xai_api_key",
		Severity:  "CRITICAL",
		Regex:     regexp.MustCompile(`(?:^|[^A-Za-z0-9])(xai-[A-Za-z0-9]{40,})`),
		MaskLen:   8,
		RotateURL: "https://console.x.ai/",
		Group:     1,
	},
	{
		Kind:      "cloudflare_account_token",
		Severity:  "CRITICAL",
		Regex:     regexp.MustCompile(`(?:^|[^A-Za-z0-9])(cfat_[A-Za-z0-9_-]{30,})`),
		MaskLen:   9,
		RotateURL: "https://dash.cloudflare.com/profile/api-tokens",
		Group:     1,
	},
	{
		Kind:      "cloudflare_user_token",
		Severity:  "CRITICAL",
		Regex:     regexp.MustCompile(`(?:^|[^A-Za-z0-9])(cfut_[A-Za-z0-9_-]{30,})`),
		MaskLen:   9,
		RotateURL: "https://dash.cloudflare.com/profile/api-tokens",
		Group:     1,
	},
	{
		Kind:      "supabase_access_token",
		Severity:  "CRITICAL",
		Regex:     regexp.MustCompile(`(?:^|[^A-Za-z0-9])(sbp_[0-9a-f]{40})(?:[^0-9a-f]|$)`),
		MaskLen:   8,
		RotateURL: "https://supabase.com/dashboard/account/tokens",
		Group:     1,
	},
	{
		Kind:      "supabase_secret_key",
		Severity:  "CRITICAL",
		Regex:     regexp.MustCompile(`(?:^|[^A-Za-z0-9])(sb_secret_[A-Za-z0-9_-]{24,})`),
		MaskLen:   14,
		RotateURL: "https://supabase.com/dashboard",
		Group:     1,
	},
	{
		Kind:      "vercel_token",
		Severity:  "CRITICAL",
		Regex:     regexp.MustCompile(`(?:^|[^A-Za-z0-9])(vcp_[A-Za-z0-9]{24,})`),
		MaskLen:   8,
		RotateURL: "https://vercel.com/account/settings/tokens",
		Group:     1,
	},
	{
		Kind:      "replicate_api_token",
		Severity:  "CRITICAL",
		Regex:     regexp.MustCompile(`(?:^|[^A-Za-z0-9])(r8_[A-Za-z0-9]{30,})`),
		MaskLen:   7,
		RotateURL: "https://replicate.com/account/api-tokens",
		Group:     1,
	},
	{
		Kind:      "pinecone_api_key",
		Severity:  "CRITICAL",
		Regex:     regexp.MustCompile(`(?:^|[^A-Za-z0-9])(pcsk_[A-Za-z0-9_-]{40,})`),
		MaskLen:   9,
		RotateURL: "https://app.pinecone.io/",
		Group:     1,
	},
	{
		Kind:      "tavily_api_key",
		Severity:  "HIGH",
		Regex:     regexp.MustCompile(`(?:^|[^A-Za-z0-9])(tvly-[A-Za-z0-9_-]{24,})`),
		MaskLen:   9,
		RotateURL: "https://app.tavily.com/",
		Group:     1,
	},
	{
		Kind:      "cerebras_api_key",
		Severity:  "CRITICAL",
		Regex:     regexp.MustCompile(`(?:^|[^A-Za-z0-9])(csk-[A-Za-z0-9]{40,})`),
		MaskLen:   8,
		RotateURL: "https://cloud.cerebras.ai/",
		Group:     1,
	},
	{
		Kind:      "together_api_key",
		Severity:  "CRITICAL",
		Regex:     regexp.MustCompile(`(?:^|[^A-Za-z0-9])(tgp_v1_[A-Za-z0-9_-]{32,})`),
		MaskLen:   11,
		RotateURL: "https://api.together.ai/settings/api-keys",
		Group:     1,
	},
	{
		Kind:      "wandb_api_key",
		Severity:  "CRITICAL",
		Regex:     regexp.MustCompile(`(?:^|[^A-Za-z0-9])(wandb_v1_[A-Za-z0-9]{32,})`),
		MaskLen:   13,
		RotateURL: "https://wandb.ai/authorize",
		Group:     1,
	},
	{
		Kind:      "neon_api_key",
		Severity:  "CRITICAL",
		Regex:     regexp.MustCompile(`(?:^|[^A-Za-z0-9])(napi_[A-Za-z0-9]{50,})`),
		MaskLen:   9,
		RotateURL: "https://console.neon.tech/app/settings/api-keys",
		Group:     1,
	},
	{
		Kind:      "voyage_api_key",
		Severity:  "HIGH",
		Regex:     regexp.MustCompile(`(?:^|[^A-Za-z0-9])(pa-[A-Za-z0-9_-]{36,})`),
		MaskLen:   7,
		RotateURL: "https://dash.voyageai.com/api-keys",
		Group:     1,
	},
}

// Exposure represents one redacted credential occurrence on disk.
type Exposure struct {
	Kind        string `json:"kind"`
	Severity    string `json:"severity"`
	Fingerprint string `json:"fingerprint"` // sha256(secret)[:12]
	Mask        string `json:"mask"`        // safe prefix + redaction marker only
	RotateURL   string `json:"rotateUrl"`
	Agent       string `json:"agent"`
	Layer       string `json:"layer"`
	DeletedOnly bool   `json:"deletedOrSidecar"`
	SourceFile  string `json:"sourceFile"`
	ContextHint string `json:"contextHint,omitempty"` // key/table/rule name, never raw secret
}

// KeySummary groups all exposures sharing the same secret fingerprint.
type KeySummary struct {
	Fingerprint string   `json:"fingerprint"`
	Kind        string   `json:"kind"`
	Severity    string   `json:"severity"`
	Mask        string   `json:"mask"`
	RotateURL   string   `json:"rotateUrl"`
	Count       int      `json:"count"`
	Agents      []string `json:"agents"`
	Layers      []string `json:"layers"`
	Files       []string `json:"files"`
	GitStatus   string   `json:"gitStatus,omitempty"` // STILL_IN_GIT_HEAD | REMOVED_FROM_GIT_BUT_IN_AGENT | AGENT_ONLY
}

// VacuumAction provides a non-destructive remediation command for a SQLite store holding deleted secrets.
type VacuumAction struct {
	Agent      string `json:"agent"`
	DBPath     string `json:"dbPath"`
	HasSidecar bool   `json:"hasSidecar"`
	Command    string `json:"command"`
	Note       string `json:"note"`
}

// SkippedTarget records a discovered file or SQLite DB that could not be inspected.
type SkippedTarget struct {
	Agent  string `json:"agent"`
	Path   string `json:"path"`
	Reason string `json:"reason"`
}

// Report aggregates zero-leak credential exposures across all discovered AI coding agents.
type Report struct {
	GeneratedAt         string          `json:"generatedAt"`
	RootPath            string          `json:"rootPath"`
	RepoChecked         string          `json:"repoChecked,omitempty"`
	GitHistoryTruncated bool            `json:"gitHistoryTruncated,omitempty"`
	RulesLoaded         int             `json:"rulesLoaded"`
	ElapsedMs           int64           `json:"elapsedMs"`
	FilesScanned        int             `json:"filesScanned"`
	SQLiteDBsScanned    int             `json:"sqliteDbsScanned"`
	SkippedTargets      []SkippedTarget `json:"skippedTargets,omitempty"`
	TotalExposures      int             `json:"totalExposures"`
	UniqueKeys          int             `json:"uniqueKeys"`
	DeletedOnlyKeys     int             `json:"deletedOnlyKeys"`
	ByLayer             map[string]int  `json:"byLayer"`
	Keys                []KeySummary    `json:"keys"`
	Exposures           []Exposure      `json:"exposures"`
	VacuumPlan          []VacuumAction  `json:"vacuumPlan"`
	PermissiveRules     []string        `json:"permissiveRules,omitempty"`
}

// Match holds a single validated, non-placeholder secret finding (internal only; never serialized raw).
type Match struct {
	Kind        string
	Severity    string
	Fingerprint string
	Mask        string
	RotateURL   string
}

var placeholderSubstrings = []string{
	"your_api_key", "your-api-key", "your_token", "example", "placeholder",
	"redacted", "dummy", "changeme", "insert_", "replace_me", "<api", "<token",
	"0000000000", "1111111111", "xxxxxxxxxx", "aaaaaaaaaa", "test_key", "fake_key",
}

func isPlaceholder(secret string) bool {
	if strings.Contains(secret, "PRIVATE KEY-----") {
		return false
	}
	low := strings.ToLower(secret)
	for _, p := range placeholderSubstrings {
		if strings.Contains(low, p) {
			return true
		}
	}
	// Reject trivially low-entropy synthetic filler after prefix (e.g., repeated single char).
	body := secret
	if idx := strings.LastIndexAny(secret, "-_."); idx >= 0 && idx+1 < len(secret) {
		body = secret[idx+1:]
	}
	uniq := make(map[rune]bool, len(body))
	for _, r := range body {
		uniq[r] = true
	}
	return len(body) >= 12 && len(uniq) <= 3
}

func maskSecret(secret string, keep int) string {
	if strings.Contains(secret, "PRIVATE KEY-----") {
		return "-----BEGIN ... PRIVATE KEY-----"
	}
	if keep < 4 {
		keep = 4
	}
	if keep > len(secret)/2 {
		keep = len(secret) / 2
	}
	return secret[:keep] + "...[REDACTED]"
}

func fingerprintSecret(secret string) string {
	sum := sha256.Sum256([]byte(secret))
	return hex.EncodeToString(sum[:])[:12]
}

func shannonEntropy(s string) float64 {
	if len(s) == 0 {
		return 0
	}
	var counts [256]int
	for i := 0; i < len(s); i++ {
		counts[s[i]]++
	}
	n := float64(len(s))
	var ent float64
	for _, c := range counts {
		if c == 0 {
			continue
		}
		p := float64(c) / n
		ent -= p * math.Log2(p)
	}
	return ent
}

func matchesAnyKeyword(lowText string, kws []string) bool {
	if len(kws) == 0 {
		return true
	}
	for _, kw := range kws {
		if strings.Contains(lowText, kw) {
			return true
		}
	}
	return false
}

// TotalRuleCount returns the combined number of built-in AI-provider rules and RE2-compiled Gitleaks rules.
func TotalRuleCount() int {
	return len(DefaultRules) + len(CommunityRules)
}

func findRuleSpans(text string, re *regexp.Regexp, group int) [][2]int {
	var out [][2]int
	pos := 0
	for pos < len(text) {
		loc := re.FindStringSubmatchIndex(text[pos:])
		if loc == nil {
			break
		}
		idx := group
		if idx*2+1 >= len(loc) || loc[idx*2] < 0 {
			idx = 0
		}
		s, e := pos+loc[idx*2], pos+loc[idx*2+1]
		if e <= pos {
			pos++
			continue
		}
		out = append(out, [2]int{s, e})
		pos = e
	}
	return out
}

func findRuleMatches(text string, re *regexp.Regexp, group int) []string {
	spans := findRuleSpans(text, re, group)
	out := make([]string, 0, len(spans))
	for _, sp := range spans {
		out = append(out, text[sp[0]:sp[1]])
	}
	return out
}

// ScanText scans text using built-in 2026 AI-provider rules plus 218 keyword-prefiltered
// Gitleaks (MIT) rules via a single-pass ASCII Aho-Corasick gate with Shannon entropy
// validation, without ever returning raw secret bytes.
func ScanText(text string) []Match {
	if len(text) < 16 {
		return nil
	}
	defIdx, comIdx := rulePrefilter.matchRules(text)
	if len(defIdx) == 0 && len(comIdx) == 0 {
		return nil
	}
	var out []Match
	var seen map[string]bool
	addMatch := func(m Match) {
		if seen == nil {
			seen = make(map[string]bool, 4)
		}
		if seen[m.Fingerprint] {
			return
		}
		seen[m.Fingerprint] = true
		out = append(out, m)
	}
	for _, ri := range defIdx {
		rule := DefaultRules[ri]
		for _, sec := range findRuleMatches(text, rule.Regex, rule.Group) {
			if sec == "" || isPlaceholder(sec) {
				continue
			}
			addMatch(Match{
				Kind:        rule.Kind,
				Severity:    rule.Severity,
				Fingerprint: fingerprintSecret(sec),
				Mask:        maskSecret(sec, rule.MaskLen),
				RotateURL:   rule.RotateURL,
			})
		}
	}
	for _, ri := range comIdx {
		rule := CommunityRules[ri]
		locs := rule.Regex.FindAllStringSubmatch(text, -1)
		for _, m := range locs {
			idx := rule.SecretGroup
			if idx >= len(m) {
				idx = 0
			}
			sec := m[idx]
			if sec == "" && idx > 0 {
				// Alternation rules (e.g. atlassian-api-token, kubernetes-secret-yaml, sourcegraph-access-token)
				// capture the secret in the first non-empty subgroup.
				for gi := 1; gi < len(m); gi++ {
					if m[gi] != "" {
						sec = m[gi]
						break
					}
				}
			}
			if idx == 0 {
				sec = strings.TrimRight(sec, "\"'`;\r\n\t ")
			}
			if len(sec) < 12 || isPlaceholder(sec) {
				continue
			}
			if rule.Entropy > 0 && shannonEntropy(sec) < rule.Entropy {
				continue
			}
			addMatch(Match{
				Kind:        rule.Kind,
				Severity:    rule.Severity,
				Fingerprint: fingerprintSecret(sec),
				Mask:        maskSecret(sec, 8),
				RotateURL:   rule.RotateURL,
			})
		}
	}
	return out
}

// RedactText replaces matched secret spans across DefaultRules and CommunityRules
// (respecting capture group bounds, placeholder filtering, and entropy thresholds)
// with [CREDENTIAL_REDACTED] while preserving surrounding text structure.
func RedactText(text string) (string, bool) {
	if len(text) < 16 {
		return text, false
	}
	defIdx, comIdx := rulePrefilter.matchRules(text)
	if len(defIdx) == 0 && len(comIdx) == 0 {
		return text, false
	}
	type span struct{ start, end int }
	var spans []span
	addSpan := func(s, e int, sec string, entropy float64) {
		if s < 0 || e <= s || e > len(text) || len(sec) < 12 || isPlaceholder(sec) {
			return
		}
		if entropy > 0 && shannonEntropy(sec) < entropy {
			return
		}
		spans = append(spans, span{start: s, end: e})
	}
	for _, ri := range defIdx {
		rule := DefaultRules[ri]
		for _, sp := range findRuleSpans(text, rule.Regex, rule.Group) {
			addSpan(sp[0], sp[1], text[sp[0]:sp[1]], 0)
		}
	}
	for _, ri := range comIdx {
		rule := CommunityRules[ri]
		for _, loc := range rule.Regex.FindAllStringSubmatchIndex(text, -1) {
			idx := rule.SecretGroup
			if idx*2+1 >= len(loc) {
				idx = 0
			}
			s, e := loc[idx*2], loc[idx*2+1]
			if (s < 0 || e <= s) && idx > 0 {
				for gi := 1; gi*2+1 < len(loc); gi++ {
					if loc[gi*2] >= 0 && loc[gi*2+1] > loc[gi*2] {
						s, e = loc[gi*2], loc[gi*2+1]
						idx = gi
						break
					}
				}
			}
			if s >= 0 && e > s {
				sec := text[s:e]
				if idx == 0 {
					trimmed := strings.TrimRight(sec, "\"'`;\r\n\t ")
					e = s + len(trimmed)
					sec = trimmed
				}
				addSpan(s, e, sec, rule.Entropy)
			}
		}
	}
	if len(spans) == 0 {
		return text, false
	}
	sort.Slice(spans, func(i, j int) bool {
		if spans[i].start != spans[j].start {
			return spans[i].start < spans[j].start
		}
		return spans[i].end > spans[j].end
	})
	merged := spans[:0]
	for _, sp := range spans {
		if len(merged) == 0 || sp.start > merged[len(merged)-1].end {
			merged = append(merged, sp)
		} else if sp.end > merged[len(merged)-1].end {
			merged[len(merged)-1].end = sp.end
		}
	}
	var b strings.Builder
	b.Grow(len(text))
	pos := 0
	for _, sp := range merged {
		b.WriteString(text[pos:sp.start])
		b.WriteString("[CREDENTIAL_REDACTED]")
		pos = sp.end
	}
	b.WriteString(text[pos:])
	return b.String(), true
}

// CompareWithGitRepo checks whether secret fingerprints found in AI coding agent stores
// still exist in HEAD or previously existed in git history (removed from git, surviving in agents).
// Runs read-only git commands, streams log diffs without unbounded buffering, and never stores raw secrets.
func CompareWithGitRepo(rep *Report, repoDir string) error {
	if repoDir == "" || rep == nil {
		return nil
	}
	absRepo, err := filepath.Abs(repoDir)
	if err == nil {
		repoDir = absRepo
	}
	if _, err := os.Stat(repoDir); err != nil {
		return fmt.Errorf("git repo path: %w", err)
	}
	if err := exec.Command("git", "-C", repoDir, "rev-parse", "--git-dir").Run(); err != nil {
		return fmt.Errorf("%s is not a valid git repository: %w", repoDir, err)
	}
	rep.RepoChecked = repoDir
	if len(rep.Keys) == 0 {
		return nil
	}

	headFPs := make(map[string]bool)
	grepCmd := exec.Command("git", "-C", repoDir, "grep", "--no-textconv", "-I", "-h", "-e", ".")
	grepOut, err := grepCmd.StdoutPipe()
	if err != nil {
		return fmt.Errorf("git grep pipe: %w", err)
	}
	if err := grepCmd.Start(); err != nil {
		return fmt.Errorf("git grep start: %w", err)
	}
	if err := scanReaderLinesBounded(grepOut, func(line string) {
		for _, m := range ScanText(line) {
			headFPs[m.Fingerprint] = true
		}
	}); err != nil {
		_ = grepCmd.Process.Kill()
		_ = grepCmd.Wait()
		return fmt.Errorf("git grep scan: %w", err)
	}
	if gerr := grepCmd.Wait(); gerr != nil {
		var ee *exec.ExitError
		// git grep exits 1 when there are zero matches (e.g. empty repo).
		if !errors.As(gerr, &ee) || ee.ExitCode() != 1 {
			return fmt.Errorf("git grep: %w", gerr)
		}
	}

	histFPs := make(map[string]bool)
	const maxGitCommits = 500
	logCmd := exec.Command("git", "-C", repoDir, "log", "-n", fmt.Sprintf("%d", maxGitCommits+1), "-p", "--no-color", "--no-ext-diff", "--no-textconv")
	logOut, err := logCmd.StdoutPipe()
	if err != nil {
		return fmt.Errorf("git log pipe: %w", err)
	}
	if err := logCmd.Start(); err != nil {
		return fmt.Errorf("git log start: %w", err)
	}
	commitCount := 0
	if err := scanReaderLinesBounded(logOut, func(line string) {
		if strings.HasPrefix(line, "commit ") {
			commitCount++
			if commitCount > maxGitCommits {
				rep.GitHistoryTruncated = true
				return
			}
		}
		if commitCount > maxGitCommits {
			return
		}
		if len(line) == 0 || (line[0] != '+' && line[0] != '-') {
			return
		}
		for _, m := range ScanText(line) {
			histFPs[m.Fingerprint] = true
		}
	}); err != nil {
		_ = logCmd.Process.Kill()
		_ = logCmd.Wait()
		return fmt.Errorf("git log scan: %w", err)
	}
	if lerr := logCmd.Wait(); lerr != nil {
		return fmt.Errorf("git log: %w", lerr)
	}

	for i := range rep.Keys {
		fp := rep.Keys[i].Fingerprint
		switch {
		case headFPs[fp]:
			rep.Keys[i].GitStatus = "STILL_IN_GIT_HEAD"
		case histFPs[fp]:
			rep.Keys[i].GitStatus = "REMOVED_FROM_GIT_BUT_IN_AGENT"
		default:
			rep.Keys[i].GitStatus = "AGENT_ONLY"
		}
	}
	return nil
}

type targetItem struct {
	agent string
	path  string
	isDB  bool
}

// ScanRoot inspects all supported AI coding agent stores under root and returns a redacted Report.
func ScanRoot(root string) (*Report, error) {
	start := time.Now()
	if root == "" {
		h, err := os.UserHomeDir()
		if err != nil {
			return nil, err
		}
		root = h
	}
	absRoot, err := filepath.Abs(root)
	if err == nil {
		root = absRoot
	}

	items := discoverTargets(root)
	rep := &Report{
		GeneratedAt: time.Now().UTC().Format(time.RFC3339),
		RootPath:    root,
		RulesLoaded: TotalRuleCount(),
		ByLayer:     map[string]int{},
		Keys:        []KeySummary{},
		Exposures:   []Exposure{},
		VacuumPlan:  []VacuumAction{},
	}

	seenExp := make(map[string]bool)
	vacuumAdded := make(map[string]bool)
	addExposure := func(e Exposure) {
		key := e.Fingerprint + "|" + e.Agent + "|" + e.Layer + "|" + e.SourceFile
		if seenExp[key] {
			return
		}
		seenExp[key] = true
		rep.Exposures = append(rep.Exposures, e)
		rep.ByLayer[e.Layer]++
	}

	for _, it := range items {
		if it.isDB {
			rows, walSnap, cerr := sqlitecarve.ExtractAndCarve(it.path, nil)
			if cerr != nil {
				if errors.Is(cerr, sqlitecarve.ErrEmptyDB) {
					if st, serr := os.Stat(it.path); serr == nil && st.Size() == 0 {
						continue
					}
				}
				rep.SkippedTargets = append(rep.SkippedTargets, SkippedTarget{
					Agent:  it.agent,
					Path:   it.path,
					Reason: cerr.Error(),
				})
				if len(rows) == 0 {
					continue
				}
			}
			rep.SQLiteDBsScanned++
			dbDirty := false
			hasSidecar := walSnap != nil && len(walSnap.AllFrames) > 0
			if _, err := os.Stat(it.path + "-journal"); err == nil {
				hasSidecar = true
			}
			for _, r := range rows {
				layer := mapSQLiteLayer(r.Source, r.Deleted)
				isDel := layer != LayerLiveSQLite
				hint := r.Table
				if len(r.Values) > 0 {
					k0 := r.Values[0].String()
					if strings.HasPrefix(k0, "cursorAuth/") {
						addExposure(Exposure{
							Kind:        "cursor_auth_session",
							Severity:    "HIGH",
							Fingerprint: fingerprintSecret(it.path + "|" + k0),
							Mask:        k0 + "=[REDACTED]",
							RotateURL:   "https://www.cursor.com/settings",
							Agent:       it.agent,
							Layer:       layer,
							DeletedOnly: isDel,
							SourceFile:  it.path,
							ContextHint: hint,
						})
					}
					if hint == "" && len(k0) > 0 && len(k0) <= 48 && !strings.ContainsAny(k0, "\r\n") {
						hint = k0
					}
				}
				for _, v := range r.Values {
					txt := v.String()
					if txt == "" {
						continue
					}
					for _, m := range ScanText(txt) {
						addExposure(Exposure{
							Kind:        m.Kind,
							Severity:    m.Severity,
							Fingerprint: m.Fingerprint,
							Mask:        m.Mask,
							RotateURL:   m.RotateURL,
							Agent:       it.agent,
							Layer:       layer,
							DeletedOnly: isDel,
							SourceFile:  it.path,
							ContextHint: hint,
						})
						if isDel {
							dbDirty = true
						}
					}
				}
			}
			if dbDirty && !vacuumAdded[it.path] {
				vacuumAdded[it.path] = true
				mainSt, mainErr := os.Stat(it.path)
				isOrphanMain := mainErr != nil || mainSt.Size() == 0
				var cmd, note string
				if isOrphanMain && hasSidecar {
					cmd = fmt.Sprintf(`# Orphan sidecar only (main DB is 0 bytes): back up then remove "%s-wal" / "%s-journal"`, it.path, it.path)
					note = "Rotate the exposed key first. Close the IDE/agent, then delete the orphan sidecar file(s) manually after backing up."
				} else {
					cmd = fmt.Sprintf(`sqlite3 "%s" "PRAGMA secure_delete = ON; VACUUM;"`, it.path)
					note = "Rewrites DB pages and zeroes freed space. Close the IDE/agent first and back up before running."
					if hasSidecar {
						note += " Also checkpoint/remove -wal or -journal sidecars after rotating keys."
					}
				}
				rep.VacuumPlan = append(rep.VacuumPlan, VacuumAction{
					Agent:      it.agent,
					DBPath:     it.path,
					HasSidecar: hasSidecar,
					Command:    cmd,
					Note:       note,
				})
			}
			continue
		}

		if strings.EqualFold(filepath.Base(it.path), "settings.local.json") {
			if err := scanClaudeSettingsLocal(it.agent, it.path, rep, addExposure); err != nil {
				rep.SkippedTargets = append(rep.SkippedTargets, SkippedTarget{
					Agent:  it.agent,
					Path:   it.path,
					Reason: err.Error(),
				})
			} else {
				rep.FilesScanned++
			}
			continue
		}
		if err := scanTextFile(it.agent, it.path, addExposure); err != nil {
			rep.SkippedTargets = append(rep.SkippedTargets, SkippedTarget{
				Agent:  it.agent,
				Path:   it.path,
				Reason: err.Error(),
			})
		} else {
			rep.FilesScanned++
		}
	}

	buildKeySummaries(rep)
	rep.TotalExposures = len(rep.Exposures)
	rep.UniqueKeys = len(rep.Keys)
	rep.ElapsedMs = time.Since(start).Milliseconds()
	return rep, nil
}

func mapSQLiteLayer(src string, deleted bool) string {
	switch src {
	case "freeblock":
		return LayerDeletedFreeblock
	case "unallocated":
		return LayerDeletedUnallocated
	case "freelist":
		return LayerDeletedFreelist
	case "wal_history":
		return LayerDeletedWALHistory
	case "orphan_wal":
		return LayerOrphanWAL
	case "rollback_journal":
		return LayerRollbackJournal
	default:
		if deleted {
			return LayerDeletedRow
		}
		return LayerLiveSQLite
	}
}

func scanTextFile(agent, path string, add func(Exposure)) error {
	f, err := os.Open(path)
	if err != nil {
		return err
	}
	defer f.Close()
	var src io.Reader = f
	if strings.HasSuffix(strings.ToLower(path), ".gz") {
		gz, gerr := gzip.NewReader(f)
		if gerr != nil {
			return fmt.Errorf("gzip open %s: %w", path, gerr)
		}
		defer gz.Close()
		src = io.LimitReader(gz, 64<<20)
	}
	// Scan normal lines individually (prevents cross-line keyword contamination
	// such as "sourcegraph" in a doc line triggering a 40-hex commit SHA elsewhere)
	// and fall back to 4 KiB overlap windows only for oversized single lines
	// (>256 KiB, e.g., JSONL records with base64 screenshots) so arbitrarily long
	// lines never hit bufio.Scanner ErrTooLong or silently truncate the file.
	const (
		chunkSize = 256 * 1024
		overlap   = 4 * 1024
	)
	r := bufio.NewReaderSize(src, chunkSize)
	var (
		carryBuf   []byte
		windowBuf  []byte
		inLongLine bool
	)
	emitWindow := func(w []byte) {
		for _, m := range ScanText(string(w)) {
			add(Exposure{
				Kind:        m.Kind,
				Severity:    m.Severity,
				Fingerprint: m.Fingerprint,
				Mask:        m.Mask,
				RotateURL:   m.RotateURL,
				Agent:       agent,
				Layer:       LayerLiveText,
				SourceFile:  path,
			})
		}
	}
	for {
		frag, rerr := r.ReadSlice('\n')
		if len(frag) > 0 {
			if !inLongLine && rerr == nil || (!inLongLine && errors.Is(rerr, io.EOF)) {
				emitWindow(frag)
			} else {
				windowBuf = append(windowBuf[:0], carryBuf...)
				windowBuf = append(windowBuf, frag...)
				emitWindow(windowBuf)
				if errors.Is(rerr, bufio.ErrBufferFull) {
					inLongLine = true
					start := 0
					if len(windowBuf) > overlap {
						start = len(windowBuf) - overlap
					}
					carryBuf = append(carryBuf[:0], windowBuf[start:]...)
				} else {
					inLongLine = false
					carryBuf = carryBuf[:0]
				}
			}
		} else if !errors.Is(rerr, bufio.ErrBufferFull) {
			inLongLine = false
			carryBuf = carryBuf[:0]
		}
		if rerr != nil {
			if errors.Is(rerr, bufio.ErrBufferFull) {
				continue
			}
			if errors.Is(rerr, io.EOF) {
				return nil
			}
			return rerr
		}
	}
}

func scanReaderLinesBounded(src io.Reader, emit func(string)) error {
	const chunkSize = 256 * 1024
	const overlap = 4 * 1024
	r := bufio.NewReaderSize(src, chunkSize)
	var carryBuf, windowBuf []byte
	inLongLine := false
	for {
		frag, rerr := r.ReadSlice('\n')
		if len(frag) > 0 {
			if !inLongLine && (rerr == nil || errors.Is(rerr, io.EOF)) {
				emit(string(frag))
			} else {
				windowBuf = append(windowBuf[:0], carryBuf...)
				windowBuf = append(windowBuf, frag...)
				emit(string(windowBuf))
				if errors.Is(rerr, bufio.ErrBufferFull) {
					inLongLine = true
					start := 0
					if len(windowBuf) > overlap {
						start = len(windowBuf) - overlap
					}
					carryBuf = append(carryBuf[:0], windowBuf[start:]...)
				} else {
					inLongLine = false
					carryBuf = carryBuf[:0]
				}
			}
		} else if !errors.Is(rerr, bufio.ErrBufferFull) {
			inLongLine = false
			carryBuf = carryBuf[:0]
		}
		if rerr != nil {
			if errors.Is(rerr, bufio.ErrBufferFull) {
				continue
			}
			if errors.Is(rerr, io.EOF) {
				return nil
			}
			return rerr
		}
	}
}

func scanClaudeSettingsLocal(agent, path string, rep *Report, add func(Exposure)) error {
	f, err := os.Open(path)
	if err != nil {
		return err
	}
	defer f.Close()
	b, err := io.ReadAll(io.LimitReader(f, maxTextFileBytes+1))
	if err != nil {
		return err
	}
	if len(b) > maxTextFileBytes {
		return fmt.Errorf("settings file exceeds %d-byte limit", maxTextFileBytes)
	}
	if len(b) == 0 {
		return nil
	}
	allowFPs := make(map[string]bool)
	var cfg struct {
		Permissions struct {
			Allow []string `json:"allow"`
		} `json:"permissions"`
	}
	if json.Unmarshal(b, &cfg) == nil && len(cfg.Permissions.Allow) > 0 {
		for _, rule := range cfg.Permissions.Allow {
			matches := ScanText(rule)
			for _, m := range matches {
				allowFPs[m.Fingerprint] = true
				add(Exposure{
					Kind:        m.Kind,
					Severity:    m.Severity,
					Fingerprint: m.Fingerprint,
					Mask:        m.Mask,
					RotateURL:   m.RotateURL,
					Agent:       agent,
					Layer:       LayerAllowedForeverRule,
					SourceFile:  path,
					ContextHint: "permissions.allow",
				})
			}
			low := strings.ToLower(rule)
			if strings.Contains(low, "curl ") || strings.Contains(low, "wget ") || strings.Contains(low, ".env") || strings.Contains(low, "rm -rf") || strings.Contains(low, "ssh ") {
				scrubbed, _ := RedactText(rule)
				if len(scrubbed) > 120 {
					scrubbed = scrubbed[:120] + "..."
				}
				rep.PermissiveRules = append(rep.PermissiveRules, scrubbed)
			}
		}
	}
	// Also scan fields outside permissions.allow without double-counting allow-rule hits.
	for _, m := range ScanText(string(b)) {
		if allowFPs[m.Fingerprint] {
			continue
		}
		add(Exposure{
			Kind:        m.Kind,
			Severity:    m.Severity,
			Fingerprint: m.Fingerprint,
			Mask:        m.Mask,
			RotateURL:   m.RotateURL,
			Agent:       agent,
			Layer:       LayerLiveText,
			SourceFile:  path,
		})
	}
	return nil
}

func buildKeySummaries(rep *Report) {
	type agg struct {
		ks      KeySummary
		agents  map[string]bool
		layers  map[string]bool
		files   map[string]bool
		hasLive bool
	}
	groups := make(map[string]*agg)
	for _, e := range rep.Exposures {
		a, ok := groups[e.Fingerprint]
		if !ok {
			a = &agg{
				ks: KeySummary{
					Fingerprint: e.Fingerprint,
					Kind:        e.Kind,
					Severity:    e.Severity,
					Mask:        e.Mask,
					RotateURL:   e.RotateURL,
				},
				agents: map[string]bool{},
				layers: map[string]bool{},
				files:  map[string]bool{},
			}
			groups[e.Fingerprint] = a
		}
		a.ks.Count++
		a.agents[e.Agent] = true
		a.layers[e.Layer] = true
		a.files[e.SourceFile] = true
		if !e.DeletedOnly {
			a.hasLive = true
		}
	}
	rep.DeletedOnlyKeys = 0
	for _, a := range groups {
		a.ks.Agents = sortedKeys(a.agents)
		a.ks.Layers = sortedKeys(a.layers)
		a.ks.Files = sortedKeys(a.files)
		if !a.hasLive {
			rep.DeletedOnlyKeys++
		}
		rep.Keys = append(rep.Keys, a.ks)
	}
	sevRank := map[string]int{"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2}
	sort.Slice(rep.Keys, func(i, j int) bool {
		ri, rj := sevRank[rep.Keys[i].Severity], sevRank[rep.Keys[j].Severity]
		if ri != rj {
			return ri < rj
		}
		if rep.Keys[i].Count != rep.Keys[j].Count {
			return rep.Keys[i].Count > rep.Keys[j].Count
		}
		return rep.Keys[i].Fingerprint < rep.Keys[j].Fingerprint
	})
}

func sortedKeys(m map[string]bool) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

func discoverTargets(root string) []targetItem {
	var out []targetItem
	seen := make(map[string]bool)
	add := func(agent, path string, isDB bool) {
		if path == "" || seen[path] {
			return
		}
		if _, err := os.Stat(path); err != nil {
			// Still accept 0-byte/missing main DB when an orphan -wal or -journal sidecar exists.
			if !isDB {
				return
			}
			_, werr := os.Stat(path + "-wal")
			_, jerr := os.Stat(path + "-journal")
			if werr != nil && jerr != nil {
				return
			}
		}
		seen[path] = true
		out = append(out, targetItem{agent: agent, path: path, isDB: isDB})
	}
	addGlob := func(agent, pat string, isDB bool) {
		matches, _ := filepath.Glob(pat)
		for _, m := range matches {
			if isDB {
				m = strings.TrimSuffix(m, "-wal")
				m = strings.TrimSuffix(m, "-journal")
			}
			add(agent, m, isDB)
		}
	}

	// Cursor IDE & CLI
	for _, p := range []string{
		filepath.Join(root, "User", "globalStorage", "state.vscdb"),
		filepath.Join(root, ".config", "Cursor", "User", "globalStorage", "state.vscdb"),
		filepath.Join(root, "Library", "Application Support", "Cursor", "User", "globalStorage", "state.vscdb"),
		filepath.Join(root, "AppData", "Roaming", "Cursor", "User", "globalStorage", "state.vscdb"),
		filepath.Join(root, ".cursor", "state.vscdb"),
	} {
		add("cursor", p, true)
	}
	for _, ws := range []string{
		filepath.Join(root, "User", "workspaceStorage"),
		filepath.Join(root, ".config", "Cursor", "User", "workspaceStorage"),
		filepath.Join(root, "Library", "Application Support", "Cursor", "User", "workspaceStorage"),
		filepath.Join(root, "AppData", "Roaming", "Cursor", "User", "workspaceStorage"),
	} {
		addGlob("cursor", filepath.Join(ws, "*", "state.vscdb"), true)
	}
	addGlob("cursor", filepath.Join(root, ".cursor", "chats", "*", "*", "store.db"), true)
	addGlob("cursor", filepath.Join(root, ".cursor", "chats", "*", "*", "store.db-wal"), true)
	addGlob("cursor", filepath.Join(root, ".cursor", "chats", "*", "*", "store.db-journal"), true)
	add("cursor", filepath.Join(root, ".cursor", "mcp.json"), false)
	add("cursor", filepath.Join(root, ".cursor", "hooks.json"), false)

	// Claude Code (incl. gzipped/archived sub-session JSONL)
	addGlob("claude_code", filepath.Join(root, ".claude", "projects", "*", "*.jsonl"), false)
	addGlob("claude_code", filepath.Join(root, ".claude", "projects", "*", "*.jsonl.gz"), false)
	addGlob("claude_code", filepath.Join(root, ".claude", "projects", "*", "*", "*.jsonl"), false)
	addGlob("claude_code", filepath.Join(root, ".claude", "projects", "*", "*", "*.jsonl.gz"), false)
	add("claude_code", filepath.Join(root, ".claude", "history.jsonl"), false)
	add("claude_code", filepath.Join(root, ".claude", "cache", "sync-queue.json"), false)
	add("claude_code", filepath.Join(root, ".claude", "settings.json"), false)
	add("claude_code", filepath.Join(root, ".claude", "settings.local.json"), false)
	add("claude_code", filepath.Join(root, ".claude", "hooks.json"), false)
	add("claude_code", filepath.Join(root, ".claude.json"), false)
	add("claude_code", filepath.Join(root, ".mcp.json"), false)

	// OpenAI Codex (including orphan -wal sidecars)
	for _, base := range []string{"state_*.sqlite", "logs_*.sqlite", "thread_history_*.sqlite"} {
		addGlob("codex", filepath.Join(root, ".codex", base), true)
		addGlob("codex", filepath.Join(root, ".codex", base+"-wal"), true)
		addGlob("codex", filepath.Join(root, ".codex", base+"-journal"), true)
	}
	addGlob("codex", filepath.Join(root, ".codex", "sessions", "*.jsonl"), false)
	addGlob("codex", filepath.Join(root, ".codex", "sessions", "*", "*.jsonl"), false)
	addGlob("codex", filepath.Join(root, ".codex", "sessions", "*", "*", "*", "*.jsonl"), false)
	addGlob("codex", filepath.Join(root, ".codex", "archived_sessions", "*.jsonl"), false)
	add("codex", filepath.Join(root, ".codex", "history.jsonl"), false)
	add("codex", filepath.Join(root, ".codex", "config.toml"), false)
	add("codex", filepath.Join(root, ".codex", "auth.json"), false)

	// OpenCode
	for _, d := range []string{
		filepath.Join(root, ".local", "share", "opencode"),
		filepath.Join(root, "AppData", "Local", "opencode"),
		filepath.Join(root, "Library", "Application Support", "opencode"),
	} {
		add("opencode", filepath.Join(d, "opencode.db"), true)
		addGlob("opencode", filepath.Join(d, "*.db"), true)
		addGlob("opencode", filepath.Join(d, "*.db-journal"), true)
		addGlob("opencode", filepath.Join(d, "*.db-wal"), true)
	}
	addGlob("opencode", filepath.Join(root, ".config", "opencode", "*.json"), false)

	// Cline & Roo Code
	for _, ide := range []string{
		filepath.Join(root, ".config", "Code", "User", "globalStorage"),
		filepath.Join(root, "AppData", "Roaming", "Code", "User", "globalStorage"),
		filepath.Join(root, "Library", "Application Support", "Code", "User", "globalStorage"),
		filepath.Join(root, ".config", "Cursor", "User", "globalStorage"),
		filepath.Join(root, "Library", "Application Support", "Cursor", "User", "globalStorage"),
		filepath.Join(root, "AppData", "Roaming", "Cursor", "User", "globalStorage"),
	} {
		addGlob("cline", filepath.Join(ide, "saoudrizwan.claude-dev", "tasks", "*", "*.json"), false)
		add("cline", filepath.Join(ide, "saoudrizwan.claude-dev", "settings", "cline_mcp_settings.json"), false)
		addGlob("roo_code", filepath.Join(ide, "rooveterinaryinc.roo-cline", "tasks", "*", "*.json"), false)
		add("roo_code", filepath.Join(ide, "rooveterinaryinc.roo-cline", "settings", "mcp_settings.json"), false)
	}

	// Copilot, Gemini, Antigravity, Kiro, Trae, Amazon Q, Goose, Continue, Amp, Zed, Windsurf, OpenClaw
	addGlob("copilot", filepath.Join(root, ".copilot", "session-state", "*", "*.jsonl"), false)
	add("copilot", filepath.Join(root, ".copilot", "mcp-config.json"), false)
	add("copilot", filepath.Join(root, ".vscode", "mcp.json"), false)
	for _, codeRoot := range []string{
		filepath.Join(root, ".config", "Code", "User"),
		filepath.Join(root, "Library", "Application Support", "Code", "User"),
		filepath.Join(root, "AppData", "Roaming", "Code", "User"),
	} {
		addGlob("copilot", filepath.Join(codeRoot, "workspaceStorage", "*", "chatSessions", "*.json"), false)
		addGlob("copilot", filepath.Join(codeRoot, "globalStorage", "github.copilot-chat", "*.json"), false)
		addGlob("copilot", filepath.Join(codeRoot, "globalStorage", "github.copilot-chat", "*", "*.json"), false)
	}
	addGlob("gemini_cli", filepath.Join(root, ".gemini", "tmp", "*", "chats", "*.json"), false)
	add("gemini_cli", filepath.Join(root, ".gemini", "settings.json"), false)
	for _, agCfg := range []string{
		filepath.Join(root, ".gemini", "config", "mcp_config.json"),
		filepath.Join(root, ".gemini", "antigravity", "mcp_config.json"),
		filepath.Join(root, ".agents", "mcp_config.json"),
	} {
		add("antigravity", agCfg, false)
	}
	add("kiro", filepath.Join(root, ".kiro", "settings", "mcp.json"), false)
	for _, kDB := range []string{
		filepath.Join(root, "AppData", "Roaming", "Kiro", "User", "globalStorage", "state.vscdb"),
		filepath.Join(root, "Library", "Application Support", "Kiro", "User", "globalStorage", "state.vscdb"),
		filepath.Join(root, ".config", "Kiro", "User", "globalStorage", "state.vscdb"),
	} {
		add("kiro", kDB, true)
	}
	add("trae", filepath.Join(root, ".trae", "mcp.json"), false)
	for _, tDB := range []string{
		filepath.Join(root, "AppData", "Roaming", "Trae", "User", "globalStorage", "state.vscdb"),
		filepath.Join(root, "Library", "Application Support", "Trae", "User", "globalStorage", "state.vscdb"),
		filepath.Join(root, ".config", "Trae", "User", "globalStorage", "state.vscdb"),
	} {
		add("trae", tDB, true)
	}
	addGlob("amazonq", filepath.Join(root, ".aws", "amazonq", "*.json"), false)
	addGlob("amazonq", filepath.Join(root, ".aws", "amazonq", "history", "*"), false)
	for _, qDir := range []string{
		filepath.Join(root, ".local", "share", "amazon-q"),
		filepath.Join(root, "Library", "Application Support", "amazon-q"),
		filepath.Join(root, "AppData", "Local", "amazon-q"),
		filepath.Join(root, ".aws", "amazonq"),
	} {
		add("amazonq", filepath.Join(qDir, "data.sqlite3"), true)
		addGlob("amazonq", filepath.Join(qDir, "*.db"), true)
	}
	for _, gd := range []string{
		filepath.Join(root, ".config", "goose"),
		filepath.Join(root, "AppData", "Roaming", "Block", "goose", "config"),
		filepath.Join(root, "Library", "Application Support", "goose"),
	} {
		add("goose", filepath.Join(gd, "config.yaml"), false)
		add("goose", filepath.Join(gd, "secrets.yaml"), false)
	}
	for _, gs := range []string{
		filepath.Join(root, ".local", "share", "goose", "sessions", "sessions.db"),
		filepath.Join(root, "AppData", "Roaming", "Block", "goose", "data", "sessions", "sessions.db"),
		filepath.Join(root, "Library", "Application Support", "Block", "goose", "sessions", "sessions.db"),
	} {
		add("goose", gs, true)
	}
	addGlob("continue", filepath.Join(root, ".continue", "sessions", "*.json"), false)
	addGlob("continue", filepath.Join(root, ".continue", "sessions", "*.jsonl"), false)
	add("continue", filepath.Join(root, ".continue", "config.json"), false)
	add("continue", filepath.Join(root, ".continue", "config.yaml"), false)
	addGlob("amp", filepath.Join(root, ".config", "amp", "*.json"), false)
	for _, ampDir := range []string{
		filepath.Join(root, ".local", "share", "amp"),
		filepath.Join(root, "AppData", "Local", "amp"),
	} {
		addGlob("amp", filepath.Join(ampDir, "*.json"), false)
		addGlob("amp", filepath.Join(ampDir, "*.jsonl"), false)
		addGlob("amp", filepath.Join(ampDir, "threads", "*.json"), false)
	}
	addGlob("aider", filepath.Join(root, ".aider*.history*"), false)
	add("aider", filepath.Join(root, ".aider.conf.yml"), false)
	for _, zdir := range []string{
		filepath.Join(root, ".config", "zed"),
		filepath.Join(root, ".local", "share", "zed"),
		filepath.Join(root, "Library", "Application Support", "Zed"),
		filepath.Join(root, "AppData", "Roaming", "Zed"),
	} {
		addGlob("zed", filepath.Join(zdir, "*.json"), false)
		addGlob("zed", filepath.Join(zdir, "db", "*", "*.sqlite"), true)
	}
	addGlob("windsurf", filepath.Join(root, ".codeium", "windsurf", "mcp_config.json"), false)
	for _, wsDB := range []string{
		filepath.Join(root, ".config", "Windsurf", "User", "globalStorage", "state.vscdb"),
		filepath.Join(root, "Library", "Application Support", "Windsurf", "User", "globalStorage", "state.vscdb"),
		filepath.Join(root, "AppData", "Roaming", "Windsurf", "User", "globalStorage", "state.vscdb"),
	} {
		add("windsurf", wsDB, true)
	}
	addGlob("openclaw", filepath.Join(root, ".openclaw", "*.sqlite"), true)
	addGlob("openclaw", filepath.Join(root, ".openclaw", "memory", "*.sqlite"), true)

	return out
}
