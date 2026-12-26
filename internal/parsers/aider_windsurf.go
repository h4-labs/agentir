package parsers

import (
	"os"
	"path/filepath"
	"strings"
	"time"
)

// ParseAiderAndWindsurf parses Aider workspace histories (including .env AIDER_* redirections)
// and inventories Windsurf MCP configs alongside cryptographically sealed encrypted Cascade stores.
func ParseAiderAndWindsurf(root, workspace string) ([]ArtifactRecord, []Finding, []SealedArtifact) {
	var records []ArtifactRecord
	var findings []Finding
	var sealed []SealedArtifact

	// 1. Resolve workspace path (fallback to root if workspace omitted).
	ws := workspace
	if ws == "" {
		ws = root
	}

	// Inspect .env for AIDER_CHAT_HISTORY_FILE / AIDER_INPUT_HISTORY_FILE redirections.
	aiderPaths := []string{
		filepath.Join(ws, ".aider.chat.history.md"),
		filepath.Join(ws, ".aider.input.history"),
	}
	if root != ws {
		aiderPaths = append(aiderPaths,
			filepath.Join(root, ".aider.chat.history.md"),
			filepath.Join(root, ".aider.input.history"),
		)
	}
	for _, envFile := range []string{filepath.Join(ws, ".env"), filepath.Join(root, ".env")} {
		if b, err := readFileBounded(envFile, 1<<20); err == nil {
			for _, line := range strings.Split(string(b), "\n") {
				clean := strings.TrimSpace(line)
				if clean == "" || strings.HasPrefix(clean, "#") {
					continue
				}
				eq := strings.IndexByte(clean, '=')
				if eq <= 0 {
					continue
				}
				k := strings.TrimSpace(clean[:eq])
				v := strings.Trim(strings.TrimSpace(clean[eq+1:]), `"'`)
				if (k == "AIDER_CHAT_HISTORY_FILE" || k == "AIDER_INPUT_HISTORY_FILE") && v != "" {
					resolved := v
					if !filepath.IsAbs(resolved) {
						resolved = filepath.Join(filepath.Dir(envFile), v)
					}
					if isWithinAnyDir(resolved, root, ws) {
						aiderPaths = append(aiderPaths, resolved)
					}
				}
			}
		}
	}

	seenAider := make(map[string]bool)
	for _, ap := range aiderPaths {
		ap = filepath.Clean(ap)
		if seenAider[ap] {
			continue
		}
		seenAider[ap] = true
		if b, err := readFileBounded(ap, 16<<20); err == nil && len(b) > 0 {
			txt, red := ScrubSecrets(string(b))
			records = append(records, ArtifactRecord{
				Timestamp:      fileModTimeRFC3339(ap),
				Agent:          "aider",
				ArtifactSource: filepath.Base(ap),
				RecordType:     "chat_or_input_history",
				CommandOrPath:  ap,
				MessagePreview: Preview(txt, 240),
				RedactedSecret: red,
				SourceFile:     ap,
			})
			findings = append(findings, checkCommonTextIndicators("aider", ap, txt)...)
		}
	}

	// 2. Windsurf MCP config & encrypted Cascade stores (sealed SHA-256 without silent omissions).
	for _, wsCfg := range []string{
		filepath.Join(root, ".codeium", "windsurf", "mcp_config.json"),
		filepath.Join(ws, ".windsurf", "mcp_config.json"),
	} {
		if b, err := readFileBounded(wsCfg, 16<<20); err == nil && len(b) > 0 {
			txt, red := ScrubSecrets(string(b))
			records = append(records, ArtifactRecord{
				Timestamp:      fileModTimeRFC3339(wsCfg),
				Agent:          "windsurf",
				ArtifactSource: filepath.Base(wsCfg),
				RecordType:     "mcp_config",
				MessagePreview: Preview(txt, 240),
				RedactedSecret: red,
				SourceFile:     wsCfg,
			})
			findings = append(findings, checkCommonTextIndicators("windsurf", wsCfg, txt)...)
		}
	}

	cascadeFiles, _ := filepath.Glob(filepath.Join(root, ".codeium", "windsurf", "cascade", "*"))
	for _, cf := range cascadeFiles {
		info, err := os.Stat(cf)
		if err != nil || info.IsDir() {
			continue
		}
		if sa, err := SealFileSHA256("windsurf", cf); err == nil {
			sealed = append(sealed, *sa)
			records = append(records, ArtifactRecord{
				Timestamp:      sa.ModTimeUTC,
				Agent:          "windsurf",
				ArtifactSource: "cascade/" + filepath.Base(cf),
				RecordType:     "encrypted_sealed",
				CommandOrPath:  cf,
				MessagePreview: "ENCRYPTED_SEALED sha256=" + sa.SHA256,
				SourceFile:     cf,
			})
		}
	}

	return records, findings, sealed
}

// CollectAll executes forensic artifact extraction and carving across all 16 AI coding agents.
func CollectAll(opts CollectOptions) *CaseReport {
	root := opts.RootPath
	if root == "" {
		root, _ = os.UserHomeDir()
	}
	ws := opts.Workspace
	if ws == "" {
		ws = root
	}

	rep := &CaseReport{
		GeneratedAt: time.Now().UTC().Format(time.RFC3339),
		RootPath:    root,
		Records:     []ArtifactRecord{},
		Findings:    []Finding{},
		Sealed:      []SealedArtifact{},
	}

	addBatch := func(recs []ArtifactRecord, finds []Finding, seals []SealedArtifact) {
		for _, r := range recs {
			if r.RecoveredDel {
				rep.CarvedDeletedCnt++
			}
			rep.Records = append(rep.Records, r)
		}
		rep.Findings = append(rep.Findings, finds...)
		rep.Sealed = append(rep.Sealed, seals...)
	}

	rCur, fCur := ParseCursor(root)
	addBatch(rCur, fCur, nil)

	rCodex, fCodex := ParseCodex(root)
	addBatch(rCodex, fCodex, nil)

	rClaude, fClaude := ParseClaudeCode(root)
	addBatch(rClaude, fClaude, nil)

	rOC, fOC, sOC := ParseOpenClaw(root)
	addBatch(rOC, fOC, sOC)

	rGem, fGem := ParseGeminiAndAntigravity(root)
	addBatch(rGem, fGem, nil)

	rAW, fAW, sAW := ParseAiderAndWindsurf(root, ws)
	addBatch(rAW, fAW, sAW)

	rCline, fCline := ParseCline(root)
	addBatch(rCline, fCline, nil)

	rRoo, fRoo := ParseRooCode(root)
	addBatch(rRoo, fRoo, nil)

	rCop, fCop := ParseCopilot(root, ws)
	addBatch(rCop, fCop, nil)

	rZed, fZed := ParseZed(root)
	addBatch(rZed, fZed, nil)

	rKiro, fKiro := ParseKiro(root)
	addBatch(rKiro, fKiro, nil)

	rAmp, fAmp := ParseAmp(root)
	addBatch(rAmp, fAmp, nil)

	rGoose, fGoose := ParseGoose(root)
	addBatch(rGoose, fGoose, nil)

	rCont, fCont := ParseContinue(root)
	addBatch(rCont, fCont, nil)

	rOCode, fOCode := ParseOpenCode(root)
	addBatch(rOCode, fOCode, nil)

	rAQ, fAQ := ParseAmazonQ(root)
	addBatch(rAQ, fAQ, nil)

	rTrae, fTrae := ParseTrae(root)
	addBatch(rTrae, fTrae, nil)

	rRules, fRules := ParseWorkspaceRules(root, ws)
	addBatch(rRules, fRules, nil)

	seenManifest := make(map[string]bool)
	for _, r := range rep.Records {
		if r.SourceFile == "" || seenManifest[r.SourceFile] {
			continue
		}
		seenManifest[r.SourceFile] = true
		if sa, err := SealFileSHA256(r.Agent, r.SourceFile); err == nil {
			if r.RecordType != "encrypted_sealed" {
				sa.Status = "COLLECTED"
			}
			rep.FileManifest = append(rep.FileManifest, *sa)
		}
	}

	rep.RecordsTotal = len(rep.Records)
	return rep
}
