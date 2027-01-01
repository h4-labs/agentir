package main

import (
	"bytes"
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/h4-labs/agentir/internal/parsers"
	"github.com/h4-labs/agentir/internal/reconcile"
	"github.com/h4-labs/agentir/internal/report"
	"github.com/h4-labs/agentir/internal/sqlitecarve"
	"github.com/h4-labs/agentir/internal/telemetry"
)

var version = "0.14.0"

func main() {
	telemetry.ProductVersion = version
	if len(os.Args) < 2 {
		usage()
		os.Exit(2)
	}
	switch os.Args[1] {
	case "leakcheck":
		os.Exit(runLeakCheck(os.Args[2:]))
	case "self-audit":
		os.Exit(runSelfAudit(os.Args[2:]))
	case "demo":
		os.Exit(runDemo(os.Args[2:]))
	case "collect":
		os.Exit(runCollect(os.Args[2:]))
	case "carve-sqlite":
		os.Exit(runCarveSQLite(os.Args[2:]))
	case "audit-rag":
		os.Exit(runAuditRAG(os.Args[2:]))
	case "verify-chain":
		os.Exit(runVerifyChain(os.Args[2:]))
	case "reconcile":
		os.Exit(runReconcile(os.Args[2:]))
	case "report":
		os.Exit(runReport(os.Args[2:]))
	case "diff":
		os.Exit(runDiff(os.Args[2:]))
	case "version", "-v", "--version":
		fmt.Printf("agentir %s\n", version)
	case "help", "-h", "--help":
		usage()
	default:
		fmt.Fprintf(os.Stderr, "unknown subcommand %q\n", os.Args[1])
		usage()
		os.Exit(2)
	}
}

func usage() {
	fmt.Fprintln(os.Stderr, `agentir — Offline DFIR parser, SQLite WAL/freelist/journal carver, and RAG poisoning auditor for AI coding agents

Usage:
  agentir leakcheck [flags]                      Zero-leak API key/token exposure scan across live & deleted agent stores
  agentir self-audit [flags]                     Fast offline workstation security scorecard (<5s)
  agentir demo [--json] [--html <file>]          Run offline synthetic multi-agent DFIR demo
  agentir collect [flags]                        Collect, carve, redact secrets, and hunt across 17 groups (19 AI coding agents)
  agentir reconcile --wire <f> --endpoint <f>    Correlate agenttap wire OCSF against endpoint CaseReport
  agentir report --case <f> [--reconcile <f>]    Render zero-CDN interactive HTML DFIR dossier
  agentir diff <base.json> <head.json> [flags]   Compare two CaseReport JSON snapshots (summary|json|md|svg)
  agentir carve-sqlite --db <file> [flags]       Read-only B-Tree, freelist, unallocated, WAL, and -journal SQLite carver
  agentir audit-rag --db <memory.sqlite>         Audit OpenClaw/agent local SQLite RAG memory for prompt poisoning
  agentir verify-chain --ocsf <file>             Verify record_integrity SHA-256 / HMAC chain
  agentir version                                Print version`)
}

func runCollect(args []string) int {
	fs := flag.NewFlagSet("collect", flag.ContinueOnError)
	root := fs.String("root", "", "User home or mounted disk image root directory (default: current user home)")
	workspace := fs.String("workspace", "", "Optional project workspace root for Aider/MCP artifacts")
	ocsfOut := fs.String("ocsf", "", "Write chained OCSF 1.3+ JSONL telemetry (agenttap compatible)")
	tsOut := fs.String("timesketch", "", "Write Timesketch JSONL timeline")
	sarifOut := fs.String("sarif", "", "Write SARIF 2.1.0 findings report")
	hmacKey := fs.String("hmac-key", "", "Optional HMAC-SHA256 witness key for OCSF record_integrity chain")
	jsonOut := fs.String("out", "", "Write full CaseReport JSON to path")
	format := fs.String("format", "markdown", "Stdout summary format: markdown or json")
	if err := fs.Parse(args); err != nil {
		return 2
	}

	rep := parsers.CollectAll(parsers.CollectOptions{
		RootPath:  *root,
		Workspace: *workspace,
	})

	if *ocsfOut != "" {
		f, err := os.OpenFile(*ocsfOut, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0600)
		if err != nil {
			fmt.Fprintf(os.Stderr, "agentir collect: open ocsf: %v\n", err)
			return 1
		}
		err = telemetry.WriteCaseReportOCSF(f, rep, []byte(*hmacKey))
		if cerr := f.Close(); err == nil {
			err = cerr
		}
		if err != nil {
			fmt.Fprintf(os.Stderr, "agentir collect: write ocsf: %v\n", err)
			return 1
		}
	}
	if *tsOut != "" {
		f, err := os.OpenFile(*tsOut, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0600)
		if err != nil {
			fmt.Fprintf(os.Stderr, "agentir collect: open timesketch: %v\n", err)
			return 1
		}
		err = telemetry.WriteTimesketchJSONL(f, rep)
		if cerr := f.Close(); err == nil {
			err = cerr
		}
		if err != nil {
			fmt.Fprintf(os.Stderr, "agentir collect: write timesketch: %v\n", err)
			return 1
		}
	}
	if *sarifOut != "" {
		sb, err := telemetry.ToSARIF(rep, version)
		if err != nil {
			fmt.Fprintf(os.Stderr, "agentir collect: sarif: %v\n", err)
			return 1
		}
		if err := os.WriteFile(*sarifOut, sb, 0644); err != nil {
			fmt.Fprintf(os.Stderr, "agentir collect: write sarif: %v\n", err)
			return 1
		}
	}

	if *jsonOut != "" {
		jb, err := json.MarshalIndent(rep, "", "  ")
		if err != nil {
			fmt.Fprintf(os.Stderr, "agentir collect: encode report: %v\n", err)
			return 1
		}
		if err := os.WriteFile(*jsonOut, append(jb, '\n'), 0600); err != nil {
			fmt.Fprintf(os.Stderr, "agentir collect: write report: %v\n", err)
			return 1
		}
	}

	if strings.EqualFold(*format, "json") {
		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", "  ")
		if err := enc.Encode(rep); err != nil {
			fmt.Fprintf(os.Stderr, "agentir collect: write stdout: %v\n", err)
			return 1
		}
	} else {
		fmt.Printf("# agentir Forensic Triage Report\n\n")
		fmt.Printf("- **Root:** `%s`\n", rep.RootPath)
		fmt.Printf("- **Records Collected:** %d (**Carved Deleted / WAL:** %d)\n", rep.RecordsTotal, rep.CarvedDeletedCnt)
		fmt.Printf("- **Sealed Encrypted Stores:** %d\n", len(rep.Sealed))
		fmt.Printf("- **Forensic Findings:** %d\n\n", len(rep.Findings))
		for _, f := range rep.Findings {
			fmt.Printf("- [%s] `%s` (%s) `%s`: %s\n", f.Severity, f.RuleID, f.Agent, filepath.Base(f.File), f.Detail)
		}
	}
	if len(rep.Findings) > 0 {
		return 1
	}
	return 0
}

func runCarveSQLite(args []string) int {
	fs := flag.NewFlagSet("carve-sqlite", flag.ContinueOnError)
	dbPath := fs.String("db", "", "Path to SQLite3 database (also inspects <db>-wal read-only)")
	table := fs.String("table", "", "Optional comma-separated table names to extract")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if *dbPath == "" {
		fmt.Fprintln(os.Stderr, "carve-sqlite requires --db <file>")
		return 2
	}
	var tables []string
	if *table != "" {
		for _, t := range strings.Split(*table, ",") {
			if st := strings.TrimSpace(t); st != "" {
				tables = append(tables, st)
			}
		}
	}
	rows, snap, err := sqlitecarve.ExtractAndCarve(*dbPath, tables)
	if err != nil && len(rows) == 0 {
		fmt.Fprintf(os.Stderr, "agentir carve-sqlite: %v\n", err)
		return 1
	}
	out := map[string]any{
		"database":   *dbPath,
		"wal_frames": 0,
		"row_count":  len(rows),
		"rows":       rows,
	}
	if snap != nil {
		out["wal_frames"] = snap.FrameCount
	}
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetIndent("", "  ")
	if err := enc.Encode(out); err != nil {
		fmt.Fprintf(os.Stderr, "agentir carve-sqlite: encode: %v\n", err)
		return 1
	}
	if _, err := os.Stdout.Write(buf.Bytes()); err != nil {
		fmt.Fprintf(os.Stderr, "agentir carve-sqlite: write stdout: %v\n", err)
		return 1
	}
	return 0
}

func runAuditRAG(args []string) int {
	fs := flag.NewFlagSet("audit-rag", flag.ContinueOnError)
	dbPath := fs.String("db", "", "Path to SQLite RAG memory database (e.g. ~/.openclaw/memory/agent1.sqlite)")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if *dbPath == "" {
		fmt.Fprintln(os.Stderr, "audit-rag requires --db <file>")
		return 2
	}
	recs, findings := parsers.AuditRAGDatabase(*dbPath)
	out := map[string]any{
		"database":      *dbPath,
		"chunks_parsed": len(recs),
		"findings":      findings,
	}
	enc := json.NewEncoder(os.Stdout)
	enc.SetIndent("", "  ")
	if err := enc.Encode(out); err != nil {
		fmt.Fprintf(os.Stderr, "agentir audit-rag: write stdout: %v\n", err)
		return 1
	}
	if len(findings) > 0 {
		return 1
	}
	return 0
}

func runVerifyChain(args []string) int {
	fs := flag.NewFlagSet("verify-chain", flag.ContinueOnError)
	ocsfPath := fs.String("ocsf", "", "OCSF JSONL path")
	hmacKey := fs.String("hmac-key", "", "Optional HMAC witness key")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if *ocsfPath == "" {
		fmt.Fprintln(os.Stderr, "verify-chain requires --ocsf <file>")
		return 2
	}
	f, err := os.Open(*ocsfPath)
	if err != nil {
		fmt.Fprintf(os.Stderr, "agentir verify-chain: %v\n", err)
		return 1
	}
	defer f.Close()
	n, ok, failures := telemetry.VerifyOCSFChain(f, []byte(*hmacKey))
	enc := json.NewEncoder(os.Stdout)
	enc.SetIndent("", "  ")
	if err := enc.Encode(map[string]any{
		"events":   n,
		"valid":    ok,
		"failures": failures,
	}); err != nil {
		fmt.Fprintf(os.Stderr, "agentir verify-chain: write stdout: %v\n", err)
		return 1
	}
	if !ok {
		return 1
	}
	return 0
}

func runReconcile(args []string) int {
	fs := flag.NewFlagSet("reconcile", flag.ContinueOnError)
	wirePath := fs.String("wire", "", "Path to agenttap wire OCSF JSONL log")
	endpointPath := fs.String("endpoint", "", "Path to agentir CaseReport JSON file")
	hmacKey := fs.String("hmac-key", "", "Optional HMAC-SHA256 key for wire OCSF verification")
	outPath := fs.String("out", "", "Optional output file for JSON discrepancy report")
	strict := fs.Bool("strict", false, "Exit non-zero if any discrepancy or chain tamper is detected")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if *wirePath == "" || *endpointPath == "" {
		fmt.Fprintln(os.Stderr, "reconcile requires --wire <ocsf.jsonl> and --endpoint <case.json>")
		return 2
	}

	wf, err := os.Open(*wirePath)
	if err != nil {
		fmt.Fprintf(os.Stderr, "agentir reconcile: open wire: %v\n", err)
		return 1
	}
	defer wf.Close()

	eb, err := os.ReadFile(*endpointPath)
	if err != nil {
		fmt.Fprintf(os.Stderr, "agentir reconcile: read endpoint: %v\n", err)
		return 1
	}
	var caseRep parsers.CaseReport
	if err := json.Unmarshal(eb, &caseRep); err != nil {
		fmt.Fprintf(os.Stderr, "agentir reconcile: parse endpoint CaseReport: %v\n", err)
		return 1
	}

	rep, err := reconcile.Reconcile(wf, []byte(*hmacKey), &caseRep)
	if err != nil {
		fmt.Fprintf(os.Stderr, "agentir reconcile: %v\n", err)
		return 1
	}

	jb, err := json.MarshalIndent(rep, "", "  ")
	if err != nil {
		fmt.Fprintf(os.Stderr, "agentir reconcile: encode report: %v\n", err)
		return 1
	}
	jb = append(jb, '\n')
	if *outPath != "" {
		if err := os.WriteFile(*outPath, jb, 0600); err != nil {
			fmt.Fprintf(os.Stderr, "agentir reconcile: write output: %v\n", err)
			return 1
		}
	}
	if _, err := os.Stdout.Write(jb); err != nil {
		fmt.Fprintf(os.Stderr, "agentir reconcile: write stdout: %v\n", err)
		return 1
	}
	if *strict && (!rep.WireChainValid || len(rep.Discrepancies) > 0) {
		return 3
	}
	return 0
}

func runReport(args []string) int {
	fs := flag.NewFlagSet("report", flag.ContinueOnError)
	casePath := fs.String("case", "", "Path to agentir CaseReport JSON file")
	reconPath := fs.String("reconcile", "", "Optional path to agentir reconcile Report JSON file")
	outPath := fs.String("out", "", "Optional output path for HTML DFIR dossier (stdout if omitted)")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if *casePath == "" {
		fmt.Fprintln(os.Stderr, "report requires --case <case.json>")
		return 2
	}

	cb, err := os.ReadFile(*casePath)
	if err != nil {
		fmt.Fprintf(os.Stderr, "agentir report: read case: %v\n", err)
		return 1
	}
	var caseRep parsers.CaseReport
	if err := json.Unmarshal(cb, &caseRep); err != nil {
		fmt.Fprintf(os.Stderr, "agentir report: parse CaseReport: %v\n", err)
		return 1
	}

	var reconRep *reconcile.Report
	if *reconPath != "" {
		rb, err := os.ReadFile(*reconPath)
		if err != nil {
			fmt.Fprintf(os.Stderr, "agentir report: read reconcile: %v\n", err)
			return 1
		}
		var rr reconcile.Report
		if err := json.Unmarshal(rb, &rr); err != nil {
			fmt.Fprintf(os.Stderr, "agentir report: parse reconcile Report: %v\n", err)
			return 1
		}
		reconRep = &rr
	}

	htmlOut, err := report.RenderHTML(&caseRep, reconRep, version)
	if err != nil {
		fmt.Fprintf(os.Stderr, "agentir report: render: %v\n", err)
		return 1
	}
	if *outPath != "" {
		if err := os.WriteFile(*outPath, []byte(htmlOut), 0600); err != nil {
			fmt.Fprintf(os.Stderr, "agentir report: write output: %v\n", err)
			return 1
		}
		return 0
	}
	if _, err := os.Stdout.WriteString(htmlOut); err != nil {
		fmt.Fprintf(os.Stderr, "agentir report: write stdout: %v\n", err)
		return 1
	}
	return 0
}
