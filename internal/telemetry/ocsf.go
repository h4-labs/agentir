package telemetry

import (
	"bufio"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/h4-labs/agentir/internal/parsers"
	"github.com/h4-labs/agentir/rules"
)

var ProductVersion = "0.12.0"

// Violation mirrors agenttap's deterministic violation block for unified OCSF ingestion.
type Violation struct {
	RuleID      string `json:"rule_id"`
	Severity    string `json:"severity"`
	Title       string `json:"title"`
	Detail      string `json:"detail"`
	Fingerprint string `json:"fingerprint,omitempty"`
}

// SigmaMatch matches agenttap's Sigma telemetry attachment.
type SigmaMatch struct {
	RuleID string   `json:"rule_id"`
	Title  string   `json:"title"`
	Level  string   `json:"level"`
	Tags   []string `json:"tags,omitempty"`
}

type OCSFAIAgent struct {
	Name       string `json:"name,omitempty"`
	Type       string `json:"type,omitempty"`
	SessionUID string `json:"session_uid,omitempty"`
}

type OCSFAICapability struct {
	TypeID                 int    `json:"type_id"`
	Type                   string `json:"type"`
	Name                   string `json:"name,omitempty"`
	TransportID            int    `json:"transport_id,omitempty"`
	Transport              string `json:"transport,omitempty"`
	IsReadOnly             *bool  `json:"is_readonly,omitempty"`
	IsDestructive          *bool  `json:"is_destructive,omitempty"`
	IsOpenWorld            *bool  `json:"is_open_world,omitempty"`
	InputSchemaFingerprint string `json:"input_schema_fingerprint,omitempty"`
	HintContradiction      bool   `json:"hint_contradiction,omitempty"`
}

type OCSFRecordIntegrity struct {
	ChainUID      string `json:"chain_uid"`
	Seq           uint64 `json:"seq"`
	PrevEventHash string `json:"prev_event_hash,omitempty"`
	EventHash     string `json:"event_hash"`
	HMACSHA256    string `json:"hmac_sha256,omitempty"`
}

type OCSFMetadata struct {
	Version string `json:"version"`
	Product struct {
		Name       string `json:"name"`
		VendorName string `json:"vendor_name"`
		Version    string `json:"version"`
	} `json:"product"`
}

type OCSFMCPContext struct {
	EventType         string `json:"event_type"`
	Transport         string `json:"transport"`
	Direction         string `json:"direction"`
	ProtocolVersion   string `json:"protocol_version,omitempty"`
	SessionID         string `json:"session_id,omitempty"`
	Method            string `json:"method,omitempty"`
	ToolName          string `json:"tool_name,omitempty"`
	TargetURI         string `json:"target_uri,omitempty"`
	RequestID         string `json:"request_id,omitempty"`
	Bytes             int    `json:"bytes"`
	Blocked           bool   `json:"blocked"`
	Redacted          bool   `json:"redacted"`
	Subject           string `json:"subject,omitempty"`
	Issuer            string `json:"issuer,omitempty"`
	ArgumentsRaw      string `json:"arguments_raw,omitempty"`
	SchemaFingerprint string `json:"schema_fingerprint,omitempty"`
	HintContradiction bool   `json:"hint_contradiction,omitempty"`
	IsReadOnly        *bool  `json:"is_readonly,omitempty"`
	IsDestructive     *bool  `json:"is_destructive,omitempty"`
	IsOpenWorld       *bool  `json:"is_open_world,omitempty"`
	TraceParent       string `json:"traceparent,omitempty"`
	AgentName         string `json:"agent_name,omitempty"`
	AgentType         string `json:"agent_type,omitempty"`
}

// OCSFEvent matches agenttap's exact OCSF 1.3+ schema & struct field layout for 100% hash-chain interoperability.
type OCSFEvent struct {
	Time            int64                `json:"time"`
	TimeISO         string               `json:"time_iso"`
	ClassUID        int                  `json:"class_uid"`
	ClassName       string               `json:"class_name"`
	CategoryUID     int                  `json:"category_uid"`
	ActivityName    string               `json:"activity_name"`
	SeverityID      int                  `json:"severity_id"`
	Severity        string               `json:"severity"`
	Action          string               `json:"action"`
	Profiles        []string             `json:"profiles,omitempty"`
	MessageTraceUID string               `json:"message_trace_uid,omitempty"`
	Metadata        OCSFMetadata         `json:"metadata"`
	MCP             OCSFMCPContext       `json:"mcp"`
	AIAgent         *OCSFAIAgent         `json:"ai_agent,omitempty"`
	AICapability    *OCSFAICapability    `json:"ai_capability,omitempty"`
	RecordIntegrity *OCSFRecordIntegrity `json:"record_integrity,omitempty"`
	Violations      []Violation          `json:"violations,omitempty"`
	SigmaMatches    []SigmaMatch         `json:"sigma_matches,omitempty"`
}

func CanonicalEventHash(ev OCSFEvent) string {
	ev.RecordIntegrity = nil
	b, _ := json.Marshal(ev)
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}

func ComputeEventHMAC(key []byte, chainUID string, seq uint64, prevHash, eventHash string) string {
	mac := hmac.New(sha256.New, key)
	_, _ = fmt.Fprintf(mac, "v1\x00%s\x00%d\x00%s\x00%s", chainUID, seq, prevHash, eventHash)
	return hex.EncodeToString(mac.Sum(nil))
}

type OCSFWriter struct {
	mu       sync.Mutex
	out      io.Writer
	chainUID string
	seq      uint64
	prevHash string
	hmacKey  []byte
}

func NewOCSFWriter(w io.Writer, hmacKey []byte) *OCSFWriter {
	var b [8]byte
	_, _ = rand.Read(b[:])
	return &OCSFWriter{
		out:      w,
		chainUID: "agentir-" + hex.EncodeToString(b[:]),
		hmacKey:  append([]byte(nil), hmacKey...),
	}
}

func (w *OCSFWriter) WriteEvent(ev OCSFEvent) error {
	w.mu.Lock()
	defer w.mu.Unlock()
	w.seq++
	ev.RecordIntegrity = nil
	eh := CanonicalEventHash(ev)
	ri := &OCSFRecordIntegrity{
		ChainUID:      w.chainUID,
		Seq:           w.seq,
		PrevEventHash: w.prevHash,
		EventHash:     eh,
	}
	if len(w.hmacKey) > 0 {
		ri.HMACSHA256 = ComputeEventHMAC(w.hmacKey, w.chainUID, w.seq, w.prevHash, eh)
	}
	ev.RecordIntegrity = ri
	w.prevHash = eh
	b, err := json.Marshal(ev)
	if err != nil {
		return err
	}
	b = append(b, '\n')
	_, err = w.out.Write(b)
	return err
}

// WriteCaseReportOCSF converts collected records and findings into chained OCSF 1.3+ JSONL events
// enriched with embedded Sigma v2 detections prior to cryptographic hash computation.
func WriteCaseReportOCSF(w io.Writer, rep *parsers.CaseReport, hmacKey []byte) error {
	eng, _ := LoadSigmaFS(rules.EmbeddedSigmaFS, "sigma/agentir")
	return WriteCaseReportOCSFWithSigma(w, rep, hmacKey, eng)
}

// WriteCaseReportOCSFWithSigma writes chained OCSF events evaluated against eng prior to hashing.
func WriteCaseReportOCSFWithSigma(w io.Writer, rep *parsers.CaseReport, hmacKey []byte, eng *SigmaEngine) error {
	ow := NewOCSFWriter(w, hmacKey)
	now := time.Now().UTC()

	for _, r := range rep.Records {
		evTime := parseEventTime(r.Timestamp, rep.GeneratedAt, now)
		act := actionFromRecord(r)
		ev := OCSFEvent{
			Time:         evTime.UnixMilli(),
			TimeISO:      evTime.Format(time.RFC3339Nano),
			ClassUID:     2004,
			ClassName:    "Detection Finding",
			CategoryUID:  2,
			ActivityName: "dfir." + r.RecordType,
			SeverityID:   1,
			Severity:     "Informational",
			Action:       act,
			Profiles:     []string{"ai_operation", "record_integrity"},
			MCP: OCSFMCPContext{
				EventType:    "mcp.tool_call",
				Transport:    "disk_forensics",
				Direction:    "endpoint->collector",
				SessionID:    r.SessionID,
				Method:       r.RecordType,
				ToolName:     r.ToolName,
				TargetURI:    r.SourceFile,
				Bytes:        len(r.MessagePreview),
				Redacted:     r.RedactedSecret,
				ArgumentsRaw: r.MessagePreview,
				AgentName:    r.Agent,
				AgentType:    "coding_agent",
			},
			AIAgent: &OCSFAIAgent{
				Name:       r.Agent,
				Type:       "coding_agent",
				SessionUID: r.SessionID,
			},
		}
		if eng != nil {
			redStr := "false"
			if r.RedactedSecret {
				redStr = "true"
			}
			delStr := "false"
			if r.RecoveredDel {
				delStr = "true"
			}
			matches := eng.Evaluate(map[string]string{
				"action":            act,
				"activity_name":     ev.ActivityName,
				"tool_name":         r.ToolName,
				"method":            r.RecordType,
				"arguments_raw":     r.MessagePreview + " " + r.CommandOrPath,
				"redacted_secret":   redStr,
				"recovered_deleted": delStr,
			})
			if len(matches) > 0 {
				ev.SigmaMatches = matches
				if ev.SeverityID < 3 {
					ev.SeverityID, ev.Severity = 3, "Medium"
				}
			}
		}
		ev.Metadata.Version = "1.3.0"
		ev.Metadata.Product.Name = "agentir"
		ev.Metadata.Product.VendorName = "h4-labs"
		ev.Metadata.Product.Version = ProductVersion
		if err := ow.WriteEvent(ev); err != nil {
			return err
		}
	}

	for _, f := range rep.Findings {
		evTime := parseEventTime("", rep.GeneratedAt, now)
		sevID, sevName := rankSev(f.Severity)
		ev := OCSFEvent{
			Time:         evTime.UnixMilli(),
			TimeISO:      evTime.Format(time.RFC3339Nano),
			ClassUID:     2004,
			ClassName:    "Detection Finding",
			CategoryUID:  2,
			ActivityName: "dfir.finding",
			SeverityID:   sevID,
			Severity:     sevName,
			Action:       "Detected",
			Profiles:     []string{"ai_operation", "record_integrity"},
			MCP: OCSFMCPContext{
				EventType:    "dfir.finding",
				Transport:    "disk_forensics",
				Direction:    "endpoint->collector",
				Method:       f.RuleID,
				TargetURI:    f.File,
				ArgumentsRaw: f.Detail,
				AgentName:    f.Agent,
				AgentType:    "coding_agent",
			},
			AIAgent: &OCSFAIAgent{
				Name: f.Agent,
				Type: "coding_agent",
			},
			Violations: []Violation{{
				RuleID:   f.RuleID,
				Severity: f.Severity,
				Title:    f.Title,
				Detail:   f.Detail,
			}},
		}
		if eng != nil {
			ev.SigmaMatches = eng.Evaluate(map[string]string{
				"action":          "Detected",
				"activity_name":   ev.ActivityName,
				"violation_rules": f.RuleID,
				"arguments_raw":   f.Detail + " " + f.File,
			})
		}
		ev.Metadata.Version = "1.3.0"
		ev.Metadata.Product.Name = "agentir"
		ev.Metadata.Product.VendorName = "h4-labs"
		ev.Metadata.Product.Version = ProductVersion
		if err := ow.WriteEvent(ev); err != nil {
			return err
		}
	}
	return nil
}

func parseEventTime(primaryTS, fallbackTS string, now time.Time) time.Time {
	for _, candidate := range []string{primaryTS, fallbackTS} {
		s := strings.TrimSpace(candidate)
		if s == "" {
			continue
		}
		if t, err := time.Parse(time.RFC3339Nano, s); err == nil {
			return t.UTC()
		}
		if t, err := time.Parse(time.RFC3339, s); err == nil {
			return t.UTC()
		}
	}
	return now
}

// WriteTimesketchJSONL emits normalized timeline rows consumable directly by Timesketch.
func WriteTimesketchJSONL(w io.Writer, rep *parsers.CaseReport) error {
	now := time.Now().UTC().Format(time.RFC3339)
	for _, r := range rep.Records {
		ts := r.Timestamp
		if ts == "" {
			ts = rep.GeneratedAt
		}
		if ts == "" {
			ts = now
		}
		row := map[string]any{
			"datetime":          ts,
			"timestamp_desc":    "Agent Artifact Activity",
			"message":           fmt.Sprintf("[%s:%s] %s", r.Agent, r.ArtifactSource, r.MessagePreview),
			"agent":             r.Agent,
			"artifact_source":   r.ArtifactSource,
			"record_type":       r.RecordType,
			"tool_name":         r.ToolName,
			"recovered_deleted": r.RecoveredDel,
			"redacted_secret":   r.RedactedSecret,
			"source_file":       r.SourceFile,
		}
		b, err := json.Marshal(row)
		if err != nil {
			return err
		}
		if _, err := w.Write(append(b, '\n')); err != nil {
			return err
		}
	}
	return nil
}

// ToSARIF exports CaseReport forensic findings as schema-valid SARIF 2.1.0.
func ToSARIF(rep *parsers.CaseReport, toolVersion string) ([]byte, error) {
	if toolVersion == "" {
		toolVersion = ProductVersion
	}
	seenRule := make(map[string]bool)
	var rules []map[string]any
	var results []map[string]any

	for _, f := range rep.Findings {
		if !seenRule[f.RuleID] {
			seenRule[f.RuleID] = true
			rules = append(rules, map[string]any{
				"id":               f.RuleID,
				"shortDescription": map[string]any{"text": f.Title},
				"properties": map[string]any{
					"tags": []string{"security", "dfir", "ai-agent"},
				},
			})
		}
		lvl := "warning"
		if strings.EqualFold(f.Severity, "CRITICAL") || strings.EqualFold(f.Severity, "HIGH") {
			lvl = "error"
		}
		var uriParts []string
		for i, seg := range strings.Split(strings.ReplaceAll(f.File, `\`, "/"), "/") {
			if i == 0 && len(seg) == 2 && seg[1] == ':' {
				uriParts = append(uriParts, seg)
				continue
			}
			uriParts = append(uriParts, url.PathEscape(seg))
		}
		results = append(results, map[string]any{
			"ruleId":  f.RuleID,
			"level":   lvl,
			"message": map[string]any{"text": f.Detail},
			"locations": []map[string]any{{
				"physicalLocation": map[string]any{
					"artifactLocation": map[string]any{"uri": strings.Join(uriParts, "/")},
				},
			}},
		})
	}
	if rules == nil {
		rules = []map[string]any{}
	}
	if results == nil {
		results = []map[string]any{}
	}
	doc := map[string]any{
		"$schema": "https://json.schemastore.org/sarif-2.1.0.json",
		"version": "2.1.0",
		"runs": []map[string]any{{
			"tool": map[string]any{
				"driver": map[string]any{
					"name":    "agentir",
					"version": toolVersion,
					"rules":   rules,
				},
			},
			"results": results,
		}},
	}
	b, err := json.MarshalIndent(doc, "", "  ")
	if err != nil {
		return nil, err
	}
	return append(b, '\n'), nil
}

// VerifyOCSFChain validates record_integrity linkage and optional HMAC witness signatures.
func VerifyOCSFChain(r io.Reader, hmacKey []byte) (int, bool, []string) {
	br := bufio.NewReaderSize(r, 1024*1024)
	type st struct {
		seq  uint64
		hash string
	}
	chains := make(map[string]*st)
	total := 0
	valid := true
	var failures []string

	for {
		line, err := br.ReadBytes('\n')
		if len(line) > 0 {
			trimmed := strings.TrimSpace(string(line))
			if trimmed != "" {
				var ev OCSFEvent
				if jerr := json.Unmarshal([]byte(trimmed), &ev); jerr != nil || ev.RecordIntegrity == nil {
					valid = false
					failures = append(failures, "invalid event or missing record_integrity")
				} else {
					total++
					ri := ev.RecordIntegrity
					c := chains[ri.ChainUID]
					if c == nil {
						if len(chains) > 0 {
							valid = false
							failures = append(failures, fmt.Sprintf("multiple chain_uid values in single log (unexpected %q)", ri.ChainUID))
						}
						c = &st{}
						chains[ri.ChainUID] = c
					}
					if ri.Seq <= c.seq || ri.Seq != c.seq+1 {
						valid = false
						failures = append(failures, fmt.Sprintf("chain sequence regression or gap at seq=%d (expected %d)", ri.Seq, c.seq+1))
					}
					if ri.PrevEventHash != c.hash || ri.EventHash != CanonicalEventHash(ev) {
						valid = false
						failures = append(failures, fmt.Sprintf("chain break or payload tamper at seq=%d", ri.Seq))
					}
					if len(hmacKey) > 0 && !hmac.Equal([]byte(ri.HMACSHA256), []byte(ComputeEventHMAC(hmacKey, ri.ChainUID, ri.Seq, ri.PrevEventHash, ri.EventHash))) {
						valid = false
						failures = append(failures, fmt.Sprintf("hmac mismatch at seq=%d", ri.Seq))
					}
					c.seq = ri.Seq
					c.hash = ri.EventHash
				}
			}
		}
		if err != nil {
			break
		}
	}
	if total == 0 {
		valid = false
		failures = append(failures, "empty OCSF log: zero events verified")
	}
	return total, valid, failures
}

func actionFromRecord(r parsers.ArtifactRecord) string {
	if r.RedactedSecret {
		return "Redacted"
	}
	if r.RecoveredDel {
		return "RecoveredDeleted"
	}
	return "Collected"
}

func rankSev(s string) (int, string) {
	switch strings.ToUpper(s) {
	case "CRITICAL":
		return 5, "Critical"
	case "HIGH":
		return 4, "High"
	case "MEDIUM":
		return 3, "Medium"
	case "LOW":
		return 2, "Low"
	default:
		return 1, "Informational"
	}
}
