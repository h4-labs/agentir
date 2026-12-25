package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"strings"

	"github.com/h4-labs/agentir/internal/leakcheck"
)

func runLeakCheck(args []string) int {
	fs := flag.NewFlagSet("leakcheck", flag.ContinueOnError)
	root := fs.String("root", "", "User home or evidence root directory (default: current user home)")
	repo := fs.String("repo", "", "Optional git repository path to correlate agent leaks against git HEAD/history")
	format := fs.String("format", "text", "Output format: text, markdown, json, sarif, or attest")
	outPath := fs.String("out", "", "Optional output file path")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	fmtLow := strings.ToLower(strings.TrimSpace(*format))
	switch fmtLow {
	case "", "text", "markdown", "md", "json", "sarif", "attest":
	default:
		fmt.Fprintf(os.Stderr, "agentir leakcheck: invalid --format %q (expected text, markdown, json, sarif, or attest)\n", *format)
		return 2
	}

	rep, err := leakcheck.ScanRoot(*root)
	if err != nil {
		fmt.Fprintf(os.Stderr, "agentir leakcheck: %v\n", err)
		return 3
	}
	if *repo != "" {
		if err := leakcheck.CompareWithGitRepo(rep, *repo); err != nil {
			fmt.Fprintf(os.Stderr, "agentir leakcheck: --repo: %v\n", err)
			return 3
		}
	}

	var rendered string
	switch strings.ToLower(*format) {
	case "json":
		b, err := json.MarshalIndent(rep, "", "  ")
		if err != nil {
			fmt.Fprintf(os.Stderr, "agentir leakcheck: encode json: %v\n", err)
			return 3
		}
		rendered = string(b) + "\n"
	case "sarif":
		b, err := rep.ToSARIF(version)
		if err != nil {
			fmt.Fprintf(os.Stderr, "agentir leakcheck: encode sarif: %v\n", err)
			return 3
		}
		rendered = string(b)
	case "attest":
		verdict := "CLEAN"
		switch {
		case rep.UniqueKeys > 0 || len(rep.PermissiveRules) > 0:
			verdict = "NON_CLEAN"
		case (rep.FilesScanned == 0 && rep.SQLiteDBsScanned == 0) || len(rep.SkippedTargets) > 0 || rep.GitHistoryTruncated:
			verdict = "INCOMPLETE"
		}
		fps := make([]string, 0, len(rep.Keys))
		for _, k := range rep.Keys {
			fps = append(fps, k.Fingerprint)
		}
		att := map[string]any{
			"schema":              "agentir.leakcheck.attestation/v1",
			"version":             version,
			"generatedAt":         rep.GeneratedAt,
			"rootPath":            rep.RootPath,
			"repoChecked":         rep.RepoChecked,
			"gitHistoryTruncated": rep.GitHistoryTruncated,
			"rulesLoaded":         rep.RulesLoaded,
			"filesScanned":        rep.FilesScanned,
			"sqliteDbsScanned":    rep.SQLiteDBsScanned,
			"skippedTargetCount":  len(rep.SkippedTargets),
			"uniqueKeys":          rep.UniqueKeys,
			"deletedOnlyKeys":     rep.DeletedOnlyKeys,
			"permissiveRuleCount": len(rep.PermissiveRules),
			"fingerprints":        fps,
			"vacuumPending":       len(rep.VacuumPlan),
			"clean":               verdict == "CLEAN",
			"verdict":             verdict,
		}
		b, err := json.MarshalIndent(att, "", "  ")
		if err != nil {
			fmt.Fprintf(os.Stderr, "agentir leakcheck: encode attestation: %v\n", err)
			return 3
		}
		rendered = string(b) + "\n"
	case "markdown", "md":
		rendered = renderLeakCheckMarkdown(rep)
	case "text", "":
		rendered = renderLeakCheckText(rep)
	default:
		fmt.Fprintf(os.Stderr, "agentir leakcheck: invalid --format %q (expected text, markdown, json, sarif, or attest)\n", *format)
		return 2
	}

	if *outPath != "" {
		if err := os.WriteFile(*outPath, []byte(rendered), 0600); err != nil {
			fmt.Fprintf(os.Stderr, "agentir leakcheck: write output: %v\n", err)
			return 3
		}
	}
	fmt.Print(rendered)
	if rep.UniqueKeys > 0 {
		return 1
	}
	return 0
}

func renderLeakCheckText(rep *leakcheck.Report) string {
	var b strings.Builder
	fmt.Fprintf(&b, "agentir %s leakcheck (offline, %d rules incl. Gitleaks MIT, zero raw secrets printed)\n", version, rep.RulesLoaded)
	fmt.Fprintf(&b, "Root: %s\n", rep.RootPath)
	if rep.RepoChecked != "" {
		fmt.Fprintf(&b, "Git repo checked: %s\n", rep.RepoChecked)
	}
	fmt.Fprintf(&b, "Scanned: %d text files, %d SQLite DBs in %d ms\n", rep.FilesScanned, rep.SQLiteDBsScanned, rep.ElapsedMs)
	fmt.Fprintf(&b, "Found: %d unique key(s) across %d exposure(s) (%d deleted/sidecar-only)\n",
		rep.UniqueKeys, rep.TotalExposures, rep.DeletedOnlyKeys)

	if rep.UniqueKeys == 0 && len(rep.PermissiveRules) == 0 {
		b.WriteString("\nNo exposed credentials found in discovered AI coding agent stores.\n")
		return b.String()
	}

	if len(rep.Keys) > 0 {
		b.WriteString("\nEXPOSED KEYS (grouped by SHA-256 fingerprint):\n")
		for _, k := range rep.Keys {
			gitTag := ""
			if k.GitStatus != "" {
				gitTag = "  git:" + k.GitStatus
			}
			fmt.Fprintf(&b, "  [%s] %s  fp:%s  %s%s\n", k.Severity, k.Kind, k.Fingerprint, k.Mask, gitTag)
			fmt.Fprintf(&b, "    hits: %d  agents: %s\n", k.Count, strings.Join(k.Agents, ", "))
			fmt.Fprintf(&b, "    layers: %s\n", strings.Join(k.Layers, ", "))
			fmt.Fprintf(&b, "    rotate: %s\n", k.RotateURL)
			for _, f := range k.Files {
				fmt.Fprintf(&b, "    file: %s\n", f)
			}
		}
	}

	if len(rep.PermissiveRules) > 0 {
		b.WriteString("\nPERMISSIVE ALLOW-FOREVER RULES (.claude/settings.local.json):\n")
		for _, r := range rep.PermissiveRules {
			fmt.Fprintf(&b, "  - %s\n", r)
		}
	}

	if len(rep.VacuumPlan) > 0 {
		b.WriteString("\nNON-DESTRUCTIVE SCRUB PLAN (run manually after rotating keys & closing IDE):\n")
		for _, v := range rep.VacuumPlan {
			fmt.Fprintf(&b, "  - [%s] %s\n", v.Agent, v.Command)
			fmt.Fprintf(&b, "    %s\n", v.Note)
		}
	}
	return b.String()
}

func escMDCell(s string) string {
	s = strings.ReplaceAll(s, "\r", " ")
	s = strings.ReplaceAll(s, "\n", " ")
	s = strings.ReplaceAll(s, "`", "'")
	return strings.ReplaceAll(s, "|", "\\|")
}

func renderLeakCheckMarkdown(rep *leakcheck.Report) string {
	var b strings.Builder
	fmt.Fprintf(&b, "# agentir leakcheck Report\n\n")
	fmt.Fprintf(&b, "- **Root:** `%s`\n", escMDCell(rep.RootPath))
	fmt.Fprintf(&b, "- **Scanned:** %d text files, %d SQLite DBs (%d ms)\n", rep.FilesScanned, rep.SQLiteDBsScanned, rep.ElapsedMs)
	fmt.Fprintf(&b, "- **Unique Keys:** **%d** (**%d** total exposures, **%d** deleted/sidecar-only)\n\n",
		rep.UniqueKeys, rep.TotalExposures, rep.DeletedOnlyKeys)

	if len(rep.Keys) > 0 {
		b.WriteString("| Severity | Kind | Fingerprint | Mask | Hits | Layers | Rotate |\n")
		b.WriteString("|---|---|---|---|---:|---|---|\n")
		for _, k := range rep.Keys {
			fmt.Fprintf(&b, "| %s | `%s` | `%s` | `%s` | %d | `%s` | %s |\n",
				escMDCell(k.Severity), escMDCell(k.Kind), escMDCell(k.Fingerprint), escMDCell(k.Mask), k.Count, escMDCell(strings.Join(k.Layers, ", ")), escMDCell(k.RotateURL))
		}
	}
	if len(rep.VacuumPlan) > 0 {
		b.WriteString("\n## Manual Scrub Plan\n\n```bash\n")
		for _, v := range rep.VacuumPlan {
			fmt.Fprintf(&b, "%s\n", v.Command)
		}
		b.WriteString("```\n")
	}
	return b.String()
}
