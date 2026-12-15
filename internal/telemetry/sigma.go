package telemetry

import (
	"embed"
	"io/fs"
	"sort"
	"strings"
)

// Minimal self-contained Sigma v2 evaluator (zero external YAML deps) over embedded DFIR rules.

type SigmaRule struct {
	ID         string
	Title      string
	Level      string
	Tags       []string
	Condition  string
	Selections map[string]map[string][]string // selName -> fieldSpec -> values
}

type SigmaEngine struct {
	Rules []SigmaRule
}

// LoadSigmaFS loads all *.yml / *.yaml Sigma rules from dir inside fsys.
func LoadSigmaFS(fsys embed.FS, dir string) (*SigmaEngine, error) {
	entries, err := fs.ReadDir(fsys, dir)
	if err != nil {
		return nil, err
	}
	eng := &SigmaEngine{}
	for _, e := range entries {
		if e.IsDir() || (!strings.HasSuffix(e.Name(), ".yml") && !strings.HasSuffix(e.Name(), ".yaml")) {
			continue
		}
		raw, err := fs.ReadFile(fsys, dir+"/"+e.Name())
		if err != nil {
			return nil, err
		}
		eng.Rules = append(eng.Rules, parseSimpleSigmaYAML(string(raw)))
	}
	sort.Slice(eng.Rules, func(i, j int) bool { return eng.Rules[i].ID < eng.Rules[j].ID })
	return eng, nil
}

func parseSimpleSigmaYAML(src string) SigmaRule {
	var r SigmaRule
	r.Selections = make(map[string]map[string][]string)

	lines := strings.Split(strings.ReplaceAll(src, "\r\n", "\n"), "\n")
	section := ""
	curSel := ""
	curField := ""
	inTags := false

	for _, rawLine := range lines {
		trimmed := strings.TrimSpace(rawLine)
		if trimmed == "" || strings.HasPrefix(trimmed, "#") {
			continue
		}
		indent := len(rawLine) - len(strings.TrimLeft(rawLine, " "))

		if indent == 0 {
			inTags = false
			curSel = ""
			curField = ""
			if k, v, ok := strings.Cut(trimmed, ":"); ok {
				v = unquoteYAML(v)
				switch k {
				case "title":
					r.Title = v
					section = ""
				case "id":
					r.ID = v
					section = ""
				case "level":
					r.Level = v
					section = ""
				case "tags":
					inTags = true
					section = ""
				case "detection":
					section = "detection"
				default:
					section = ""
				}
			}
			continue
		}

		if inTags && strings.HasPrefix(trimmed, "- ") {
			r.Tags = append(r.Tags, unquoteYAML(strings.TrimPrefix(trimmed, "- ")))
			continue
		}

		if section == "detection" {
			if indent == 2 {
				curField = ""
				if k, v, ok := strings.Cut(trimmed, ":"); ok {
					k = strings.TrimSpace(k)
					v = unquoteYAML(v)
					if k == "condition" {
						r.Condition = v
						curSel = ""
					} else {
						curSel = k
						if r.Selections[curSel] == nil {
							r.Selections[curSel] = make(map[string][]string)
						}
					}
				}
			} else if indent == 4 && curSel != "" {
				if k, v, ok := strings.Cut(trimmed, ":"); ok {
					curField = strings.TrimSpace(k)
					v = unquoteYAML(v)
					if v != "" {
						r.Selections[curSel][curField] = append(r.Selections[curSel][curField], v)
					}
				}
			} else if indent >= 6 && curSel != "" && curField != "" && strings.HasPrefix(trimmed, "- ") {
				r.Selections[curSel][curField] = append(r.Selections[curSel][curField], unquoteYAML(strings.TrimPrefix(trimmed, "- ")))
			}
		}
	}
	return r
}

func unquoteYAML(s string) string {
	s = strings.TrimSpace(s)
	if len(s) >= 2 && ((s[0] == '"' && s[len(s)-1] == '"') || (s[0] == '\'' && s[len(s)-1] == '\'')) {
		return s[1 : len(s)-1]
	}
	return s
}

// Evaluate runs all loaded Sigma rules against normalized event fields and returns sorted matches.
func (e *SigmaEngine) Evaluate(fields map[string]string) []SigmaMatch {
	if e == nil {
		return nil
	}
	var out []SigmaMatch
	for _, r := range e.Rules {
		if r.matches(fields) {
			out = append(out, SigmaMatch{
				RuleID: r.ID,
				Title:  r.Title,
				Level:  r.Level,
				Tags:   r.Tags,
			})
		}
	}
	return out
}

func (r SigmaRule) matches(fields map[string]string) bool {
	cond := strings.TrimSpace(r.Condition)
	if cond == "" {
		return false
	}
	// Support "sel" or "sel1 or sel2" or "sel1 and sel2".
	if strings.Contains(cond, " or ") {
		for _, part := range strings.Split(cond, " or ") {
			if r.matchSelection(strings.TrimSpace(part), fields) {
				return true
			}
		}
		return false
	}
	if strings.Contains(cond, " and ") {
		for _, part := range strings.Split(cond, " and ") {
			if !r.matchSelection(strings.TrimSpace(part), fields) {
				return false
			}
		}
		return true
	}
	return r.matchSelection(cond, fields)
}

func (r SigmaRule) matchSelection(selName string, fields map[string]string) bool {
	predicates := r.Selections[selName]
	if len(predicates) == 0 {
		return false
	}
	for fieldSpec, wants := range predicates {
		field, mod, hasMod := strings.Cut(fieldSpec, "|")
		actual := fields[field]
		matchedAny := false
		for _, w := range wants {
			if hasMod && mod == "contains" {
				if strings.Contains(strings.ToLower(actual), strings.ToLower(w)) {
					matchedAny = true
					break
				}
			} else if strings.EqualFold(actual, w) {
				matchedAny = true
				break
			}
		}
		if !matchedAny {
			return false
		}
	}
	return true
}
