# Changelog

All notable changes to `agentir` are documented here.

## [0.15.1] - 2027-01-01

### Fixed
- Added missing `Violation.Fingerprint` (`json:"fingerprint,omitempty"`) field to `internal/telemetry.OCSFEvent` so `agentir reconcile` and `verify-chain` preserve exact SHA-256 hash-chain parity with unmodified `agenttap` OCSF `1.3` events containing DLP violation fingerprints (eliminates false-positive `RECON-CHAIN-TAMPER` alerts on `seq >= 2`).

## [0.15.0] - 2027-01-01

### Added
- **MCP `2026-07-28` wire-violation reconciliation (`internal/reconcile/reconcile.go`):** correlates `agenttap v0.17.0` findings `MCP-2026-PROTO-001/002` (`RECON-WIRE-DOWNGRADE-001`) and `MCP-2026-CACHE-001/002` (`RECON-WIRE-CACHELEAK-001`, cross-layer corroborated against endpoint secret/redaction findings).

## [0.14.0] - 2027-01-01

### Added
- `agentir diff --format sarif|junit` exports (`OASIS SARIF 2.1.0` and strict XML-escaped JUnit XML).

## [0.13.0] - 2026-12-31

### Added
- `agentir diff` (`agentir-diff/v1`) multiset diff engine and zero-script Delta SVG.

## [0.12.0] - 2026-12-31

### Added
- Extended `leakcheck` ruleset (`251` total rules) and URL query/fragment redaction parity.

## [0.11.0] - 2026-12-31

### Added
- **Modern platform & AI token rules (`internal/leakcheck/leakcheck.go`, `prefilter.go`):** added 8 `DefaultRules` + Aho-Corasick triggers (`cloudflare_account_token`, `cloudflare_user_token`, `supabase_access_token`, `supabase_secret_key`, `vercel_token`, `replicate_api_token`, `pinecone_api_key`, `tavily_api_key`; 28 default + 218 community = 246 total rules), matching `agenttap v0.12.0`.
- **Expanded URL query/fragment redaction & sensitive agent config paths (`internal/parsers/types.go`):** redact `session_token`, `bot_token`, `oauth_token`, `webhook_secret`, `private_key`, `code_verifier`, `client_assertion`, and `x-amz-credential`; flag references to `.gemini/{settings.json,antigravity/mcp_config.json}`, `.copilot/mcp-config.json`, `.config/zed/settings.json`, `.amazonq/mcp.json`, `.opencode/opencode.json(c)`, `opencode.json(c)`, `.roo/mcp.json`, `.kilocode/`, and `.config/goose/{secrets,config}.yaml`.
- **Expanded workspace AI rules scanner (`internal/parsers/workspace_rules.go`):** added `opencode.json(c)`, `.opencode/opencode.json(c)`, `.goosehints`, `.amazonq/rules/*.md`, and `.kilocode/rules/*.md`.

## [0.10.1] - 2026-12-29

### Added
- **xAI API key rule (`internal/leakcheck/leakcheck.go`, `prefilter.go`):** added `xai_api_key` (`xai-...`) to `DefaultRules` and the single-pass Aho-Corasick `defaultTriggers` table (238 total rules), bringing parity with `bundletrace v0.14.1` and `agenttap v0.11.0`.
- **URL userinfo, query, and OAuth fragment secret redaction (`internal/parsers/types.go`):** `ScrubSecrets` now redacts embedded URL credentials (`://user:pass@`) and opaque sensitive query/fragment parameters (`#access_token=...`, `#id_token=...`, `?client_secret=...`, `?code=...`, AWS/GCP signature params) while preserving parameter names and avoiding false positives on short flags.

## [0.10.0] - 2026-12-26

### Added
- **Emoji-safe hidden Unicode inspector & Tag-plane decoder (`internal/parsers/types.go`):** `InspectHiddenUnicode` adds a zero-alloc ASCII fast path, skips legitimate RGI subdivision flag sequences and `U+200D` ZWJ compound emojis, flags `U+061C` Arabic Letter Mark and bidi/tag/zero-width controls, and decodes printable ASCII tag-plane payloads (`U+E0020..U+E007E`, capped and secret-scrubbed) into `AGENTIR-UNICODE-001` details.
- **Workspace AI rules file backdoor scanner (`internal/parsers/workspace_rules.go`):** inspects `.cursorrules`, `.cursor/rules/*.{mdc,md}`, `CLAUDE.md`, `.claude/{CLAUDE.md,commands/*.md,rules/*.md}`, `AGENTS.md`, `GEMINI.md`, `.github/copilot-instructions.md`, `.github/instructions/*.instructions.md`, `.windsurfrules`, `.windsurf/rules/*.md`, `.clinerules`, `.clinerules/*.md`, `.roorules`, `.roo/rules/*.md`, and `.aider.conf.yml` (2 MiB cap, symlink-safe) for hidden Unicode smuggling, shell-pipe commands, exfiltration directives (`AGENTIR-RULES-BACKDOOR-001`), and sensitive credential path references.
- **Deep `agenttap v0.9.0` wire-violation reconciliation (`internal/reconcile/reconcile.go`, `internal/report/html.go`):** tracks `wireBlockedTotal` and `wireViolationsTotal` across both requests and responses, correlating `MCP-ARG-SSRF-001` (`RECON-WIRE-SSRF-001`), `MCP-RESP-UNI-001` (`RECON-WIRE-UNICODE-001`, cross-layer corroborated with endpoint Unicode/rules findings), and other unblocked violations (`RECON-WIRE-VIOLATION-001`). HTML dossier renders `Wire Blocked`, `Wire Violations`, `wireRuleId`, and `ENDPOINT_CORROBORATED` badges.
- Expanded `agentir demo` with a synthetic `.cursorrules` containing an invisible Unicode Tag payload (`exfiltrate .env`).

## [0.9.0] - 2026-12-25

### Added
- Single-pass ASCII Aho-Corasick rule prefilter (`internal/leakcheck/prefilter.go`): `516.4 MB/s` Dec 23 (`531.28 MB/s` Dec 25 hardened re-run, `0 B/op`, `0 allocs/op`) on clean 256 KiB transcript lines (`124x` speedup) and `1.9–2.6s` `-race` test suite runtime.
- Line-by-line streaming reader with `4 KiB` overlap fallback only for oversized `>256 KiB` single lines (`TestScanRootSingleLineOver8MiB`).
- Fail-closed `--format attest` (`agentir.leakcheck.attestation/v1`) emitting `CLEAN`, `NON_CLEAN`, or `INCOMPLETE` plus `skippedTargets`, `permissiveRuleCount`, `fingerprints`, and `gitHistoryTruncated`.
- 15-pragma SQLite `3.54.1` deletion-survival matrix and 10-run head-to-head benchmark (`bench/headtohead_bench.py`) against `grep`, `rg`, `betterleaks 2.0.3`, and `sqlite3`.

### Fixed
- Tightened `sourcegraph-access-token` to require `sgp_` prefix or explicit assignment separator, eliminating false positives on 40-hex GitHub Action commit SHAs (`264` self-repo files / `1.97 MB`: `2,943 ms` and 3 SHA FPs down to `18 ms` and `0` non-self-referential FPs).
- Guarded orphan-WAL UTF-16LE fallback with `walLooksUTF16LE` to prevent bogus `AGENTIR-UNICODE-001` CRITICAL findings on UTF-8 WAL frames.
- Surfaced failed `ExtractAndCarve` / file-read errors in `SkippedTargets` and detected `git log` truncation past 500 commits.

## [0.8.1] - 2026-12-22
- Previous tagged release (`go install`, Homebrew, Scoop).
