package reconcile

import (
	"bufio"
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"strings"
	"time"

	"github.com/h4-labs/agentir/internal/parsers"
	"github.com/h4-labs/agentir/internal/telemetry"
)

// Discrepancy captures a cross-layer forensic divergence between agenttap wire OCSF
// telemetry and agentir disk/WAL/freeblock endpoint artifacts.
type Discrepancy struct {
	RuleID               string `json:"ruleId"`
	WireRuleID           string `json:"wireRuleId,omitempty"`
	Severity             string `json:"severity"`
	ToolName             string `json:"toolName,omitempty"`
	SessionID            string `json:"sessionId,omitempty"`
	WireEventTime        string `json:"wireEventTime,omitempty"`
	EndpointSource       string `json:"endpointSource,omitempty"`
	EndpointCorroborated bool   `json:"endpointCorroborated,omitempty"`
	CarvedCorroborated   bool   `json:"carvedCorroborated,omitempty"`
	CarvedEvidence       string `json:"carvedEvidence,omitempty"`
	Detail               string `json:"detail"`
}

// Report summarizes cryptographic wire-vs-endpoint correlation.
type Report struct {
	GeneratedAt         string        `json:"generatedAt"`
	WireEventsTotal     int           `json:"wireEventsTotal"`
	WireBlockedTotal    int           `json:"wireBlockedTotal,omitempty"`
	WireViolationsTotal int           `json:"wireViolationsTotal,omitempty"`
	WireChainValid      bool          `json:"wireChainValid"`
	WireChainFailures   []string      `json:"wireChainFailures,omitempty"`
	EndpointLiveTools   int           `json:"endpointLiveTools"`
	EndpointCarved      int           `json:"endpointCarvedRecords"`
	MatchedTools        []string      `json:"matchedTools,omitempty"`
	Discrepancies       []Discrepancy `json:"discrepancies"`
}

// Reconcile cross-checks an agenttap wire OCSF JSONL stream against an agentir CaseReport.
func Reconcile(wireStream io.Reader, hmacKey []byte, endpoint *parsers.CaseReport) (Report, error) {
	rep := Report{
		GeneratedAt:   time.Now().UTC().Format(time.RFC3339),
		Discrepancies: []Discrepancy{},
	}
	if endpoint == nil {
		return rep, fmt.Errorf("reconcile: nil endpoint CaseReport")
	}

	const maxWireBytes = 256 << 20
	wireBytes, err := io.ReadAll(io.LimitReader(wireStream, maxWireBytes+1))
	if err != nil {
		return rep, err
	}
	if len(wireBytes) > maxWireBytes {
		return rep, fmt.Errorf("reconcile: wire OCSF stream exceeds %d-byte limit", maxWireBytes)
	}

	total, valid, failures := telemetry.VerifyOCSFChain(bytes.NewReader(wireBytes), hmacKey)
	rep.WireEventsTotal = total
	rep.WireChainValid = valid
	rep.WireChainFailures = failures
	if !valid {
		rep.Discrepancies = append(rep.Discrepancies, Discrepancy{
			RuleID:   "RECON-CHAIN-TAMPER",
			Severity: "CRITICAL",
			Detail:   fmt.Sprintf("wire OCSF integrity verification failed: %s", strings.Join(failures, "; ")),
		})
	}

	type wireCall struct {
		ToolName  string
		SessionID string
		TimeISO   string
		Blocked   bool
	}
	type wireViolation struct {
		RuleID    string
		Severity  string
		Title     string
		Detail    string
		ToolName  string
		SessionID string
		TimeISO   string
		Blocked   bool
	}
	var wireCalls []wireCall
	var wireViolations []wireViolation
	wireByTool := make(map[string]wireCall)
	wireCountByTool := make(map[string]int)
	nonBlockedWireCountByTool := make(map[string]int)
	nonBlockedWireFirst := make(map[string]wireCall)

	br := bufio.NewReaderSize(bytes.NewReader(wireBytes), 1024*1024)
	for {
		line, rerr := br.ReadBytes('\n')
		if len(line) > 0 {
			trimmed := strings.TrimSpace(string(line))
			if trimmed != "" {
				var ev telemetry.OCSFEvent
				if json.Unmarshal([]byte(trimmed), &ev) == nil {
					if ev.MCP.Blocked {
						rep.WireBlockedTotal++
					}
					tn := strings.TrimSpace(ev.MCP.ToolName)
					if tn == "" && ev.AICapability != nil {
						tn = strings.TrimSpace(ev.AICapability.Name)
					}
					if len(ev.Violations) > 0 {
						rep.WireViolationsTotal += len(ev.Violations)
						for _, v := range ev.Violations {
							wireViolations = append(wireViolations, wireViolation{
								RuleID:    strings.TrimSpace(v.RuleID),
								Severity:  strings.ToUpper(strings.TrimSpace(v.Severity)),
								Title:     v.Title,
								Detail:    v.Detail,
								ToolName:  tn,
								SessionID: ev.MCP.SessionID,
								TimeISO:   ev.TimeISO,
								Blocked:   ev.MCP.Blocked,
							})
						}
					}
					isCall := strings.Contains(ev.MCP.Method, "tools/call") || ev.MCP.EventType == "mcp.tool_call"
					isNonCall := ev.MCP.Method == "tools/list" || strings.Contains(ev.MCP.EventType, "response") || strings.Contains(ev.MCP.EventType, "list")
					if tn != "" && (isCall || (ev.AICapability != nil && !isNonCall)) {
						wc := wireCall{
							ToolName:  tn,
							SessionID: ev.MCP.SessionID,
							TimeISO:   ev.TimeISO,
							Blocked:   ev.MCP.Blocked,
						}
						wireCalls = append(wireCalls, wc)
						key := strings.ToLower(tn)
						wireCountByTool[key]++
						if _, exists := wireByTool[key]; !exists {
							wireByTool[key] = wc
						}
						if !wc.Blocked {
							nonBlockedWireCountByTool[key]++
							if _, exists := nonBlockedWireFirst[key]; !exists {
								nonBlockedWireFirst[key] = wc
							}
						}
					}
				}
			}
		}
		if rerr != nil {
			break
		}
	}

	var endpointUnicodeFiles []string
	var endpointSecretFiles []string
	for _, f := range endpoint.Findings {
		if f.RuleID == "AGENTIR-UNICODE-001" || f.RuleID == "AGENTIR-RULES-BACKDOOR-001" {
			endpointUnicodeFiles = append(endpointUnicodeFiles, f.File)
		}
		if strings.Contains(f.RuleID, "SECRET") || strings.Contains(f.RuleID, "CRED") || strings.Contains(f.RuleID, "LEAK") {
			endpointSecretFiles = append(endpointSecretFiles, f.File)
		}
	}

	liveByTool := make(map[string]parsers.ArtifactRecord)
	liveCountByTool := make(map[string]int)
	var carvedRecords []parsers.ArtifactRecord
	for _, r := range endpoint.Records {
		if r.RedactedSecret && r.SourceFile != "" {
			endpointSecretFiles = append(endpointSecretFiles, r.SourceFile)
		}
		if r.RecoveredDel {
			rep.EndpointCarved++
			carvedRecords = append(carvedRecords, r)
			continue
		}
		if r.ToolName != "" {
			rep.EndpointLiveTools++
			key := strings.ToLower(strings.TrimSpace(r.ToolName))
			liveCountByTool[key]++
			if _, exists := liveByTool[key]; !exists {
				liveByTool[key] = r
			}
		}
	}

	matchedSet := make(map[string]bool)
	for key, lr := range liveByTool {
		if _, seenOnWire := wireByTool[key]; seenOnWire {
			allowed := nonBlockedWireCountByTool[key]
			if allowed > 0 {
				matchedSet[lr.ToolName] = true
			}
			if liveCountByTool[key] > allowed {
				detail := fmt.Sprintf("live endpoint recorded %d call(s) to %q in %s but wire OCSF allowed only %d (possible proxy bypass)", liveCountByTool[key], lr.ToolName, lr.Agent, allowed)
				if wireCountByTool[key] > allowed {
					detail = fmt.Sprintf("live endpoint recorded %d call(s) to %q in %s while wire OCSF allowed %d (%d blocked; possible proxy bypass)", liveCountByTool[key], lr.ToolName, lr.Agent, allowed, wireCountByTool[key]-allowed)
				}
				rep.Discrepancies = append(rep.Discrepancies, Discrepancy{
					RuleID:         "RECON-SHADOW-001",
					Severity:       "HIGH",
					ToolName:       lr.ToolName,
					SessionID:      lr.SessionID,
					EndpointSource: lr.SourceFile,
					Detail:         detail,
				})
			}
			continue
		}
		rep.Discrepancies = append(rep.Discrepancies, Discrepancy{
			RuleID:         "RECON-SHADOW-001",
			Severity:       "HIGH",
			ToolName:       lr.ToolName,
			SessionID:      lr.SessionID,
			EndpointSource: lr.SourceFile,
			Detail:         fmt.Sprintf("live endpoint tool call %q in %s has no matching event in agenttap wire OCSF log (possible proxy bypass or unwrapped server)", lr.ToolName, lr.Agent),
		})
	}

	reportedPartialWipe := make(map[string]bool)
	for _, wc := range wireCalls {
		if wc.Blocked {
			continue
		}
		key := strings.ToLower(wc.ToolName)
		if _, onDisk := liveByTool[key]; onDisk {
			matchedSet[wc.ToolName] = true
			if nonBlockedWireCountByTool[key] > liveCountByTool[key] && !reportedPartialWipe[key] {
				reportedPartialWipe[key] = true
				firstWC := nonBlockedWireFirst[key]
				d := Discrepancy{
					RuleID:        "RECON-WIPE-001",
					Severity:      "CRITICAL",
					ToolName:      firstWC.ToolName,
					SessionID:     firstWC.SessionID,
					WireEventTime: firstWC.TimeISO,
					Detail:        fmt.Sprintf("wire OCSF recorded %d non-blocked call(s) to %q but live endpoint transcripts retain only %d (possible partial log wiping)", nonBlockedWireCountByTool[key], firstWC.ToolName, liveCountByTool[key]),
				}
				for i := range carvedRecords {
					cr := &carvedRecords[i]
					if strings.EqualFold(strings.TrimSpace(cr.ToolName), firstWC.ToolName) ||
						(len(key) >= 4 && containsWordBoundary(strings.ToLower(cr.MessagePreview), key)) {
						d.CarvedCorroborated = true
						d.EndpointSource = cr.SourceFile
						d.CarvedEvidence = fmt.Sprintf("%s: %s", cr.ArtifactSource, cr.MessagePreview)
						d.Detail = fmt.Sprintf("wire OCSF recorded %d non-blocked call(s) to %q vs %d live on disk AND corroborated by deleted carved record in %s", nonBlockedWireCountByTool[key], firstWC.ToolName, liveCountByTool[key], cr.ArtifactSource)
						break
					}
				}
				rep.Discrepancies = append(rep.Discrepancies, d)
			}
			continue
		}
		var ghost *parsers.ArtifactRecord
		for i := range carvedRecords {
			cr := &carvedRecords[i]
			if strings.EqualFold(strings.TrimSpace(cr.ToolName), wc.ToolName) ||
				(len(key) >= 4 && containsWordBoundary(strings.ToLower(cr.MessagePreview), key)) {
				ghost = cr
				break
			}
		}
		d := Discrepancy{
			RuleID:        "RECON-WIPE-001",
			Severity:      "CRITICAL",
			ToolName:      wc.ToolName,
			SessionID:     wc.SessionID,
			WireEventTime: wc.TimeISO,
			Detail:        fmt.Sprintf("wire OCSF tools/call %q at %s is missing from live endpoint transcripts (possible log wiping)", wc.ToolName, wc.TimeISO),
		}
		if ghost != nil {
			d.CarvedCorroborated = true
			d.EndpointSource = ghost.SourceFile
			d.CarvedEvidence = fmt.Sprintf("%s: %s", ghost.ArtifactSource, ghost.MessagePreview)
			d.Detail = fmt.Sprintf("wire OCSF tools/call %q missing from live disk transcripts AND corroborated by deleted carved record in %s", wc.ToolName, ghost.ArtifactSource)
		}
		rep.Discrepancies = append(rep.Discrepancies, d)
	}

	for _, wv := range wireViolations {
		key := strings.ToLower(strings.TrimSpace(wv.ToolName))
		switch wv.RuleID {
		case "MCP-ARG-SSRF-001":
			var liveMatched, carvedMatched bool
			var epSrc, carvedEv string
			if key != "" {
				if lr, ok := liveByTool[key]; ok {
					liveMatched = true
					epSrc = lr.SourceFile
				}
				for i := range carvedRecords {
					cr := &carvedRecords[i]
					if strings.EqualFold(strings.TrimSpace(cr.ToolName), wv.ToolName) ||
						(len(key) >= 4 && containsWordBoundary(strings.ToLower(cr.MessagePreview), key)) {
						carvedMatched = true
						if epSrc == "" {
							epSrc = cr.SourceFile
						}
						carvedEv = fmt.Sprintf("%s: %s", cr.ArtifactSource, cr.MessagePreview)
						break
					}
				}
			}
			sev := "HIGH"
			if !wv.Blocked || liveMatched || carvedMatched {
				sev = "CRITICAL"
			}
			state := "blocked on wire"
			if !wv.Blocked {
				state = "not blocked on wire"
			}
			detail := fmt.Sprintf("agenttap reported %s (%s): %s", wv.RuleID, state, wv.Detail)
			if liveMatched || carvedMatched {
				detail += " (corroborated by endpoint artifact)"
			}
			rep.Discrepancies = append(rep.Discrepancies, Discrepancy{
				RuleID:               "RECON-WIRE-SSRF-001",
				WireRuleID:           wv.RuleID,
				Severity:             sev,
				ToolName:             wv.ToolName,
				SessionID:            wv.SessionID,
				WireEventTime:        wv.TimeISO,
				EndpointSource:       epSrc,
				EndpointCorroborated: liveMatched,
				CarvedCorroborated:   carvedMatched,
				CarvedEvidence:       carvedEv,
				Detail:               detail,
			})
		case "MCP-RESP-UNI-001":
			corroborated := len(endpointUnicodeFiles) > 0
			epSrc := ""
			if corroborated {
				epSrc = endpointUnicodeFiles[0]
			}
			sev := "HIGH"
			if !wv.Blocked || corroborated {
				sev = "CRITICAL"
			}
			state := "blocked on wire"
			if !wv.Blocked {
				state = "sanitized/allowed on wire"
			}
			detail := fmt.Sprintf("agenttap reported %s (%s): %s", wv.RuleID, state, wv.Detail)
			if corroborated {
				detail += " (cross-layer corroborated by endpoint Unicode/rules finding)"
			}
			rep.Discrepancies = append(rep.Discrepancies, Discrepancy{
				RuleID:               "RECON-WIRE-UNICODE-001",
				WireRuleID:           wv.RuleID,
				Severity:             sev,
				ToolName:             wv.ToolName,
				SessionID:            wv.SessionID,
				WireEventTime:        wv.TimeISO,
				EndpointSource:       epSrc,
				EndpointCorroborated: corroborated,
				Detail:               detail,
			})
		case "MCP-2026-PROTO-001", "MCP-2026-PROTO-002":
			sev := "HIGH"
			if !wv.Blocked || wv.RuleID == "MCP-2026-PROTO-001" {
				sev = "CRITICAL"
			}
			state := "blocked on wire"
			if !wv.Blocked {
				state = "not blocked on wire"
			}
			detail := fmt.Sprintf("agenttap reported %s (%s): %s", wv.RuleID, state, wv.Detail)
			rep.Discrepancies = append(rep.Discrepancies, Discrepancy{
				RuleID:        "RECON-WIRE-DOWNGRADE-001",
				WireRuleID:    wv.RuleID,
				Severity:      sev,
				ToolName:      wv.ToolName,
				SessionID:     wv.SessionID,
				WireEventTime: wv.TimeISO,
				Detail:        detail,
			})
		case "MCP-2026-CACHE-001", "MCP-2026-CACHE-002":
			corroborated := wv.RuleID == "MCP-2026-CACHE-001" && len(endpointSecretFiles) > 0
			epSrc := ""
			if corroborated {
				epSrc = endpointSecretFiles[0]
			}
			sev := "HIGH"
			if wv.RuleID == "MCP-2026-CACHE-001" || !wv.Blocked || corroborated {
				sev = "CRITICAL"
			}
			state := "blocked on wire"
			if !wv.Blocked {
				state = "not blocked on wire"
			}
			detail := fmt.Sprintf("agenttap reported %s (%s): %s", wv.RuleID, state, wv.Detail)
			if corroborated {
				detail += " (cross-layer corroborated by endpoint secret/redaction finding)"
			}
			rep.Discrepancies = append(rep.Discrepancies, Discrepancy{
				RuleID:               "RECON-WIRE-CACHELEAK-001",
				WireRuleID:           wv.RuleID,
				Severity:             sev,
				ToolName:             wv.ToolName,
				SessionID:            wv.SessionID,
				WireEventTime:        wv.TimeISO,
				EndpointSource:       epSrc,
				EndpointCorroborated: corroborated,
				Detail:               detail,
			})
		default:
			if !wv.Blocked {
				sev := normalizeViolationSeverity(wv.Severity)
				detail := wv.Detail
				if wv.Title != "" && detail != "" {
					detail = wv.Title + ": " + detail
				} else if wv.Title != "" {
					detail = wv.Title
				}
				rep.Discrepancies = append(rep.Discrepancies, Discrepancy{
					RuleID:        "RECON-WIRE-VIOLATION-001",
					WireRuleID:    wv.RuleID,
					Severity:      sev,
					ToolName:      wv.ToolName,
					SessionID:     wv.SessionID,
					WireEventTime: wv.TimeISO,
					Detail:        detail,
				})
			}
		}
	}

	for t := range matchedSet {
		rep.MatchedTools = append(rep.MatchedTools, t)
	}
	return rep, nil
}

func normalizeViolationSeverity(s string) string {
	switch strings.ToUpper(strings.TrimSpace(s)) {
	case "CRITICAL", "HIGH", "MEDIUM", "LOW":
		return strings.ToUpper(strings.TrimSpace(s))
	default:
		return "HIGH"
	}
}

func containsWordBoundary(hay, needle string) bool {
	if needle == "" || len(needle) > len(hay) {
		return false
	}
	isIdent := func(b byte) bool {
		return (b >= 'a' && b <= 'z') || (b >= 'A' && b <= 'Z') || (b >= '0' && b <= '9') || b == '_' || b == '-'
	}
	idx := 0
	for idx <= len(hay)-len(needle) {
		pos := strings.Index(hay[idx:], needle)
		if pos < 0 {
			return false
		}
		start := idx + pos
		end := start + len(needle)
		leftOK := start == 0 || !isIdent(hay[start-1])
		rightOK := end == len(hay) || !isIdent(hay[end])
		if leftOK && rightOK {
			return true
		}
		idx = start + 1
	}
	return false
}
