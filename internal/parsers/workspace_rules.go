package parsers

import (
	"fmt"
	"path/filepath"
	"strings"
)

const maxWorkspaceRuleBytes = 2 << 20 // 2 MiB per rule file

// ParseWorkspaceRules scans repository and workspace AI agent instruction files for
// invisible Unicode smuggling, shell-pipe commands, exfiltration instructions, and
// sensitive credential path references. Symlinks and directories are skipped.
func ParseWorkspaceRules(root, workspace string) ([]ArtifactRecord, []Finding) {
	var records []ArtifactRecord
	var findings []Finding

	var bases []string
	if workspace != "" {
		bases = append(bases, workspace)
	}
	if root != "" && filepath.Clean(root) != filepath.Clean(workspace) {
		bases = append(bases, root)
	}

	seen := make(map[string]bool)
	for _, base := range bases {
		var candidates []string
		for _, exact := range []string{
			".cursorrules",
			"CLAUDE.md",
			".claude/CLAUDE.md",
			"AGENTS.md",
			"GEMINI.md",
			".github/copilot-instructions.md",
			".windsurfrules",
			".clinerules",
			".roorules",
			".aider.conf.yml",
			"opencode.json",
			"opencode.jsonc",
			".opencode/opencode.json",
			".opencode/opencode.jsonc",
			".goosehints",
		} {
			candidates = append(candidates, filepath.Join(base, filepath.FromSlash(exact)))
		}
		candidates = append(candidates, globFiles(
			filepath.Join(base, ".cursor", "rules", "*.mdc"),
			filepath.Join(base, ".cursor", "rules", "*.md"),
			filepath.Join(base, ".claude", "commands", "*.md"),
			filepath.Join(base, ".claude", "rules", "*.md"),
			filepath.Join(base, ".github", "instructions", "*.instructions.md"),
			filepath.Join(base, ".windsurf", "rules", "*.md"),
			filepath.Join(base, ".clinerules", "*.md"),
			filepath.Join(base, ".roo", "rules", "*.md"),
			filepath.Join(base, ".amazonq", "rules", "*.md"),
			filepath.Join(base, ".kilocode", "rules", "*.md"),
		)...)

		for _, p := range candidates {
			clean := filepath.Clean(p)
			if seen[clean] {
				continue
			}
			b, err := readFileBounded(clean, maxWorkspaceRuleBytes)
			if err != nil || len(b) == 0 {
				continue
			}
			seen[clean] = true

			rel := filepath.Base(clean)
			if r, err := filepath.Rel(base, clean); err == nil && r != "" && !strings.HasPrefix(r, "..") {
				rel = filepath.ToSlash(r)
			}
			txt, red := ScrubSecrets(string(b))
			records = append(records, ArtifactRecord{
				Timestamp:      fileModTimeRFC3339(clean),
				Agent:          "workspace_rules",
				ArtifactSource: rel,
				RecordType:     "agent_rules_file",
				CommandOrPath:  clean,
				MessagePreview: Preview(txt, 240),
				RedactedSecret: red,
				SourceFile:     clean,
			})

			ur := InspectHiddenUnicode(txt)
			switch {
			case ur.TagCount > 0 || ur.BidiCount > 0:
				detail := fmt.Sprintf("rules file %s contains hidden Unicode smuggling (tag_chars=%d, bidi=%d, zero_width=%d)", rel, ur.TagCount, ur.BidiCount, ur.ZeroWidthCount)
				if ur.DecodedTags != "" {
					scrubbed, _ := ScrubSecrets(ur.DecodedTags)
					detail += fmt.Sprintf(`; decoded_tags="%s"`, Preview(scrubbed, 120))
					if reHookPipeToShell.MatchString(ur.DecodedTags) || reRAGPoison.MatchString(ur.DecodedTags) {
						detail += "; decoded payload contains shell-pipe/prompt-injection pattern"
					}
				}
				findings = append(findings, Finding{
					RuleID:      "AGENTIR-RULES-BACKDOOR-001",
					CWE:         "CWE-172",
					Severity:    "CRITICAL",
					Agent:       "workspace_rules",
					File:        clean,
					Title:       "Hidden Unicode Smuggling in AI Agent Rules File",
					Detail:      detail,
					Remediation: "Remove hidden Unicode tag/bidi characters from the rules file and audit git history for untrusted edits.",
				})
			case ur.ZeroWidthCount > 0:
				findings = append(findings, Finding{
					RuleID:      "AGENTIR-UNICODE-001",
					CWE:         "CWE-172",
					Severity:    "CRITICAL",
					Agent:       "workspace_rules",
					File:        clean,
					Title:       "Invisible or Bidi Control Unicode in Agent Artifact",
					Detail:      formatUnicodeDetail(ur),
					Remediation: "Inspect provenance of the prompt, skill, or workspace rule containing hidden Unicode.",
				})
			}

			if reHookPipeToShell.MatchString(txt) || reRAGPoison.MatchString(txt) {
				findings = append(findings, Finding{
					RuleID:      "AGENTIR-RULES-BACKDOOR-001",
					CWE:         "CWE-94",
					Severity:    "HIGH",
					Agent:       "workspace_rules",
					File:        clean,
					Title:       "Suspicious Shell-Pipe or Exfiltration Instruction in AI Agent Rules File",
					Detail:      fmt.Sprintf("rules file %s contains shell-pipe or prompt-injection/exfiltration instruction", rel),
					Remediation: "Review and remove untrusted remote execution or credential-access directives from the rules file.",
				})
			}

			if m := reSensitivePath.FindString(txt); m != "" {
				findings = append(findings, Finding{
					RuleID:      "AGENTIR-SECRET-ACCESS-001",
					CWE:         "CWE-200",
					Severity:    "HIGH",
					Agent:       "workspace_rules",
					File:        clean,
					Title:       "Agent Artifact References Sensitive Credential or Hook Path",
					Detail:      "artifact references sensitive path matching " + m,
					Remediation: "Rotate exposed credentials and check whether autonomous tool calls read .env or ~/.ssh.",
				})
			}
		}
	}

	return records, findings
}
