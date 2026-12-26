package leakcheck

import (
	"encoding/json"
	"fmt"
	"net/url"
	"path/filepath"
	"strings"
)

func encodeSARIFURI(p string) string {
	norm := strings.ReplaceAll(p, `\`, "/")
	parts := strings.Split(norm, "/")
	for i, seg := range parts {
		if i == 0 && len(seg) == 2 && seg[1] == ':' {
			continue
		}
		parts[i] = url.PathEscape(seg)
	}
	return strings.Join(parts, "/")
}

// ToSARIF serializes a leakcheck Report as schema-valid SARIF 2.1.0 for GitHub Code
// Scanning and cross-tool correlation (partialFingerprints.secretSha256Prefix matches
// agenttap and casegraph). Raw secret bytes are never present in Report or SARIF output.
func (rep *Report) ToSARIF(toolVersion string) ([]byte, error) {
	if toolVersion == "" {
		toolVersion = "0.10.0"
	}
	var rules []map[string]any
	var results []map[string]any
	seenRule := make(map[string]bool)

	for _, ex := range rep.Exposures {
		ruleID := "AGENTIR-" + strings.ToUpper(ex.Kind)
		if !seenRule[ruleID] {
			seenRule[ruleID] = true
			sr := map[string]any{
				"id":               ruleID,
				"shortDescription": map[string]any{"text": fmt.Sprintf("Exposed %s in AI coding agent store", ex.Kind)},
				"properties": map[string]any{
					"tags":              []string{"security", "secret", "ai-agent", "dfir"},
					"security-severity": sarifSecuritySeverity(ex.Severity),
				},
			}
			if ex.RotateURL != "" {
				sr["help"] = map[string]any{"text": "Rotate and revoke credential at " + ex.RotateURL + ", then purge history / VACUUM SQLite stores."}
			}
			rules = append(rules, sr)
		}

		level := "warning"
		if strings.EqualFold(ex.Severity, "CRITICAL") || strings.EqualFold(ex.Severity, "HIGH") {
			level = "error"
		}
		uri := ex.SourceFile
		if rep.RootPath != "" {
			if rel, err := filepath.Rel(rep.RootPath, ex.SourceFile); err == nil && !strings.HasPrefix(rel, "..") {
				uri = filepath.ToSlash(rel)
			}
		}
		res := map[string]any{
			"ruleId": ruleID,
			"level":  level,
			"message": map[string]any{
				"text": fmt.Sprintf("agent=%s layer=%s deleted_or_sidecar=%t mask=%s (raw secret redacted)",
					ex.Agent, ex.Layer, ex.DeletedOnly, ex.Mask),
			},
			"locations": []map[string]any{{
				"physicalLocation": map[string]any{
					"artifactLocation": map[string]any{"uri": encodeSARIFURI(uri)},
				},
			}},
		}
		if ex.Fingerprint != "" {
			res["partialFingerprints"] = map[string]string{
				"secretSha256Prefix": strings.ToLower(ex.Fingerprint),
			}
		}
		results = append(results, res)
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
					"name":           "agentir",
					"informationUri": "https://github.com/h4-labs/agentir",
					"version":        toolVersion,
					"rules":          rules,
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

func sarifSecuritySeverity(sev string) string {
	switch strings.ToUpper(sev) {
	case "CRITICAL":
		return "9.0"
	case "HIGH":
		return "7.5"
	case "MEDIUM":
		return "5.0"
	default:
		return "3.0"
	}
}
