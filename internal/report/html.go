package report

import (
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"fmt"
	"html/template"
	"strings"

	"github.com/h4-labs/agentir/internal/parsers"
	"github.com/h4-labs/agentir/internal/reconcile"
)

const dossierInlineScript = `(function(){
  var q = document.getElementById('q');
  var sev = document.getElementById('sev');
  var ag = document.getElementById('agent');
  function apply(){
    var term = (q.value || '').toLowerCase();
    var s = sev.value;
    var a = ag.value;
    var rows = document.querySelectorAll('.filter-row');
    for (var i = 0; i < rows.length; i++) {
      var r = rows[i];
      var rSev = r.getAttribute('data-sev') || '';
      var rAg = r.getAttribute('data-agent') || '';
      var txt = (r.textContent || '').toLowerCase();
      var okQ = !term || txt.indexOf(term) !== -1;
      var okS = (s === 'all') || (rSev === s);
      var okA = (a === 'all') || (rAg === a);
      r.style.display = (okQ && okS && okA) ? '' : 'none';
    }
  }
  q.addEventListener('input', apply);
  sev.addEventListener('change', apply);
  ag.addEventListener('change', apply);
})();`

var dossierCSPAttr = func() template.HTMLAttr {
	sum := sha256.Sum256([]byte(dossierInlineScript))
	csp := "default-src 'none'; style-src 'unsafe-inline'; script-src 'sha256-" +
		base64.StdEncoding.EncodeToString(sum[:]) +
		"'; base-uri 'none'; form-action 'none';"
	return template.HTMLAttr(`content="` + csp + `"`)
}()

type htmlTemplateData struct {
	CSPAttr          template.HTMLAttr
	InlineScript     template.JS
	Version          string
	GeneratedAt      string
	RootPath         string
	RecordsTotal     int
	CarvedDeletedCnt int
	FindingsCount    int
	SealedCount      int
	ManifestCount    int
	HasReconcile     bool
	Recon            reconcile.Report
	DiscrepancyCount int
	Agents           []string
	Findings         []parsers.Finding
	Records          []parsers.ArtifactRecord
	Manifest         []parsers.SealedArtifact
}

var dossierTmpl = template.Must(template.New("dossier").Funcs(template.FuncMap{
	"lower": strings.ToLower,
}).Parse(`<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta http-equiv="Content-Security-Policy" {{.CSPAttr}}>
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>agentir DFIR Dossier — {{.RootPath}}</title>
<style>
:root{--bg:#0d1117;--panel:#161b22;--border:#30363d;--fg:#e6edf3;--muted:#8b949e;--crit:#f85149;--high:#db6d28;--med:#d29922;--low:#58a6ff;--ok:#3fb950;--accent:#79c0ff}
*{box-sizing:border-box}
body{margin:0;padding:24px;font-family:ui-sans-serif,system-ui,-apple-system,Segoe UI,Roboto,sans-serif;background:var(--bg);color:var(--fg);line-height:1.45}
header{display:flex;flex-wrap:wrap;justify-content:space-between;align-items:baseline;gap:12px;border-bottom:1px solid var(--border);padding-bottom:16px;margin-bottom:20px}
h1{margin:0;font-size:1.35rem}
.meta{color:var(--muted);font-size:.86rem}
.grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(165px,1fr));gap:12px;margin-bottom:22px}
.card{background:var(--panel);border:1px solid var(--border);border-radius:8px;padding:12px 14px}
.card .label{color:var(--muted);font-size:.78rem;text-transform:uppercase;letter-spacing:.04em}
.card .val{font-size:1.45rem;font-weight:700;margin-top:4px}
section{background:var(--panel);border:1px solid var(--border);border-radius:8px;padding:16px;margin-bottom:18px}
h2{margin:0 0 12px 0;font-size:1.05rem;color:var(--accent)}
.controls{display:flex;flex-wrap:wrap;gap:10px;margin-bottom:12px;align-items:center}
input,select{background:var(--bg);color:var(--fg);border:1px solid var(--border);border-radius:6px;padding:7px 10px;font-size:.88rem}
input{min-width:260px;flex:1}
table{width:100%;border-collapse:collapse;font-size:.84rem}
th,td{text-align:left;padding:8px 10px;border-bottom:1px solid var(--border);vertical-align:top;word-break:break-word}
th{color:var(--muted);font-weight:600;white-space:nowrap}
code{font-family:ui-monospace,SFMono-Regular,Menlo,Consolas,monospace;font-size:.8rem;background:#0b0f14;padding:1px 5px;border-radius:4px}
.badge{display:inline-block;padding:2px 7px;border-radius:999px;font-size:.74rem;font-weight:600;border:1px solid transparent}
.sev-critical{background:rgba(248,81,73,.15);color:var(--crit);border-color:rgba(248,81,73,.4)}
.sev-high{background:rgba(219,109,40,.15);color:var(--high);border-color:rgba(219,109,40,.4)}
.sev-medium{background:rgba(210,153,34,.15);color:var(--med);border-color:rgba(210,153,34,.4)}
.sev-low{background:rgba(88,166,255,.15);color:var(--low);border-color:rgba(88,166,255,.4)}
.tag-carved{background:rgba(248,81,73,.18);color:#ffa198;border-color:rgba(248,81,73,.45)}
.tag-redact{background:rgba(210,153,34,.18);color:#f2cc60;border-color:rgba(210,153,34,.45)}
.tag-ok{background:rgba(63,185,80,.15);color:var(--ok);border-color:rgba(63,185,80,.4)}
.empty{color:var(--muted);font-style:italic}
</style>
</head>
<body>
<header>
  <div>
    <h1>agentir Offline DFIR Dossier</h1>
    <div class="meta">Version {{.Version}} &middot; Root: <code>{{.RootPath}}</code></div>
  </div>
  <div class="meta">Generated UTC: <code>{{.GeneratedAt}}</code></div>
</header>

<div class="grid">
  <div class="card"><div class="label">Collected Records</div><div class="val">{{.RecordsTotal}}</div></div>
  <div class="card"><div class="label">Carved Deleted Rows</div><div class="val">{{.CarvedDeletedCnt}}</div></div>
  <div class="card"><div class="label">Forensic Findings</div><div class="val">{{.FindingsCount}}</div></div>
  <div class="card"><div class="label">Encrypted Sealed</div><div class="val">{{.SealedCount}}</div></div>
  <div class="card"><div class="label">Manifest Files (SHA-256)</div><div class="val">{{.ManifestCount}}</div></div>
  {{if .HasReconcile}}<div class="card"><div class="label">Wire/Host Discrepancies</div><div class="val">{{.DiscrepancyCount}}</div></div>{{end}}
</div>

<div class="controls">
  <input id="q" type="search" placeholder="Filter findings, carved rows, tools, hashes, or paths...">
  <select id="sev">
    <option value="all">All Severities</option>
    <option value="critical">CRITICAL</option>
    <option value="high">HIGH</option>
    <option value="medium">MEDIUM</option>
    <option value="low">LOW</option>
  </select>
  <select id="agent">
    <option value="all">All Agents</option>
    {{range .Agents}}<option value="{{.}}">{{.}}</option>{{end}}
  </select>
</div>

<section>
  <h2>Forensic Findings ({{.FindingsCount}})</h2>
  {{if .Findings}}
  <table>
    <thead><tr><th>Severity</th><th>Rule / CWE</th><th>Agent</th><th>Title &amp; Detail</th><th>Artifact</th></tr></thead>
    <tbody>
    {{range .Findings}}
      <tr class="filter-row" data-sev="{{lower .Severity}}" data-agent="{{lower .Agent}}">
        <td><span class="badge sev-{{lower .Severity}}">{{.Severity}}</span></td>
        <td><code>{{.RuleID}}</code>{{if .CWE}}<br><small>{{.CWE}}</small>{{end}}</td>
        <td><code>{{.Agent}}</code></td>
        <td><strong>{{.Title}}</strong><br>{{.Detail}}</td>
        <td><code>{{.File}}</code></td>
      </tr>
    {{end}}
    </tbody>
  </table>
  {{else}}<p class="empty">No deterministic forensic anomalies flagged in collected records.</p>{{end}}
</section>

{{if .HasReconcile}}
<section>
  <h2>Cross-Layer Reconciliation (agenttap Wire OCSF vs Endpoint)</h2>
  <p class="meta">
    Wire Events: <code>{{.Recon.WireEventsTotal}}</code> &middot;
    Wire Blocked: <code>{{.Recon.WireBlockedTotal}}</code> &middot;
    Wire Violations: <code>{{.Recon.WireViolationsTotal}}</code> &middot;
    Chain Integrity: {{if .Recon.WireChainValid}}<span class="badge tag-ok">VALID</span>{{else}}<span class="badge sev-critical">TAMPERED</span>{{end}} &middot;
    Endpoint Live Tools: <code>{{.Recon.EndpointLiveTools}}</code> &middot;
    Endpoint Carved: <code>{{.Recon.EndpointCarved}}</code>
  </p>
  {{if .Recon.Discrepancies}}
  <table>
    <thead><tr><th>Severity</th><th>Rule</th><th>Tool / Session</th><th>Wire / Endpoint</th><th>Detail</th></tr></thead>
    <tbody>
    {{range .Recon.Discrepancies}}
      <tr class="filter-row" data-sev="{{lower .Severity}}" data-agent="reconcile">
        <td><span class="badge sev-{{lower .Severity}}">{{.Severity}}</span></td>
        <td><code>{{.RuleID}}</code>{{if .WireRuleID}}<br><small>{{.WireRuleID}}</small>{{end}}</td>
        <td><code>{{.ToolName}}</code>{{if .SessionID}}<br><small>{{.SessionID}}</small>{{end}}</td>
        <td>{{if .WireEventTime}}<code>{{.WireEventTime}}</code><br>{{end}}<code>{{.EndpointSource}}</code>{{if .EndpointCorroborated}}<br><span class="badge tag-carved">ENDPOINT_CORROBORATED</span>{{end}}{{if .CarvedCorroborated}}<br><span class="badge tag-carved">CARVED_CORROBORATED</span>{{end}}</td>
        <td>{{.Detail}}{{if .CarvedEvidence}}<br><code>{{.CarvedEvidence}}</code>{{end}}</td>
      </tr>
    {{end}}
    </tbody>
  </table>
  {{else}}<p class="empty">Zero wire-vs-endpoint discrepancies detected.</p>{{end}}
</section>
{{end}}

<section>
  <h2>Collected &amp; Carved Timeline ({{.RecordsTotal}})</h2>
  {{if .Records}}
  <table>
    <thead><tr><th>Timestamp</th><th>Agent</th><th>Source / Type</th><th>Tool / Target</th><th>Preview</th></tr></thead>
    <tbody>
    {{range .Records}}
      <tr class="filter-row" data-sev="info" data-agent="{{lower .Agent}}">
        <td><code>{{.Timestamp}}</code></td>
        <td><code>{{.Agent}}</code></td>
        <td><code>{{.ArtifactSource}}</code><br><small>{{.RecordType}}</small>{{if .RecoveredDel}} <span class="badge tag-carved">RECOVERED_DELETED</span>{{end}}{{if .RedactedSecret}} <span class="badge tag-redact">REDACTED_SECRET</span>{{end}}</td>
        <td>{{if .ToolName}}<code>{{.ToolName}}</code><br>{{end}}<code>{{.CommandOrPath}}</code></td>
        <td>{{.MessagePreview}}</td>
      </tr>
    {{end}}
    </tbody>
  </table>
  {{else}}<p class="empty">No agent artifacts recovered from target root.</p>{{end}}
</section>

<section>
  <h2>Chain-of-Custody &amp; Sealed Stores ({{.ManifestCount}})</h2>
  {{if .Manifest}}
  <table>
    <thead><tr><th>Agent</th><th>Status</th><th>Size (Bytes)</th><th>ModTime (UTC)</th><th>SHA-256</th><th>Path</th></tr></thead>
    <tbody>
    {{range .Manifest}}
      <tr class="filter-row" data-sev="info" data-agent="{{lower .Agent}}">
        <td><code>{{.Agent}}</code></td>
        <td><code>{{.Status}}</code></td>
        <td>{{.SizeBytes}}</td>
        <td><code>{{.ModTimeUTC}}</code></td>
        <td><code>{{.SHA256}}</code></td>
        <td><code>{{.Path}}</code></td>
      </tr>
    {{end}}
    </tbody>
  </table>
  {{else}}<p class="empty">No files inventoried in SHA-256 manifest.</p>{{end}}
</section>

<script>{{.InlineScript}}</script>
</body>
</html>
`))

// RenderHTML renders a zero-CDN, XSS-escaped interactive HTML DFIR dossier combining
// endpoint CaseReport evidence and optional cross-layer agenttap reconciliation.
func RenderHTML(caseRep *parsers.CaseReport, reconRep *reconcile.Report, toolVersion string) (string, error) {
	if caseRep == nil {
		return "", fmt.Errorf("report: nil CaseReport")
	}
	if toolVersion == "" {
		toolVersion = "dev"
	}

	agentSeen := make(map[string]bool)
	var agents []string
	for _, r := range caseRep.Records {
		a := strings.ToLower(strings.TrimSpace(r.Agent))
		if a != "" && !agentSeen[a] {
			agentSeen[a] = true
			agents = append(agents, a)
		}
	}
	for _, f := range caseRep.Findings {
		a := strings.ToLower(strings.TrimSpace(f.Agent))
		if a != "" && !agentSeen[a] {
			agentSeen[a] = true
			agents = append(agents, a)
		}
	}

	manifest := caseRep.FileManifest
	if len(manifest) == 0 && len(caseRep.Sealed) > 0 {
		manifest = caseRep.Sealed
	}

	data := htmlTemplateData{
		CSPAttr:          dossierCSPAttr,
		InlineScript:     template.JS(dossierInlineScript),
		Version:          toolVersion,
		GeneratedAt:      caseRep.GeneratedAt,
		RootPath:         caseRep.RootPath,
		RecordsTotal:     caseRep.RecordsTotal,
		CarvedDeletedCnt: caseRep.CarvedDeletedCnt,
		FindingsCount:    len(caseRep.Findings),
		SealedCount:      len(caseRep.Sealed),
		ManifestCount:    len(manifest),
		Agents:           agents,
		Findings:         caseRep.Findings,
		Records:          caseRep.Records,
		Manifest:         manifest,
	}
	if reconRep != nil {
		data.HasReconcile = true
		data.Recon = *reconRep
		data.DiscrepancyCount = len(reconRep.Discrepancies)
	}

	var buf bytes.Buffer
	if err := dossierTmpl.Execute(&buf, data); err != nil {
		return "", err
	}
	return buf.String(), nil
}
