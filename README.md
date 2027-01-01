# agentir

[![CI](https://github.com/h4-labs/agentir/actions/workflows/ci.yml/badge.svg)](https://github.com/h4-labs/agentir/actions/workflows/ci.yml)

You rotated the API key or removed it from git. Cursor, Codex, OpenCode, and Claude Code often keep a copy inside unvacuumed SQLite pages, UTF-16LE rows, orphan `-wal` files, or `.claude/settings.local.json`.

`agentir leakcheck` scans all 17 collector groups (19 AI coding agents, including Antigravity MCP configs, Claude `hooks.json`, Copilot `chatSessions`, Amazon Q SQLite, and Amp data dirs) offline without printing a single raw secret:

![agentir leakcheck terminal output on synthetic multi-agent home](docs/demo-leakcheck.svg)

```bash
brew tap h4-labs/tap && brew install agentir
agentir leakcheck                  # scan local AI coding agent stores
agentir leakcheck --repo .         # flag keys removed from git but still present in agent stores
agentir leakcheck --format attest  # emit clean/dirty JSON attestation (agentir.leakcheck.attestation/v1)
```

It pairs 251 rules (218 RE2-compiled from [`gitleaks/gitleaks`](THIRD_PARTY_NOTICES.md) MIT plus 33 AI/platform patterns) with a read-only SQLite3 carver covering B-tree freeblocks, unallocated leaf gaps, UTF-16LE pages, orphan `-wal` files, and `PERSIST` rollback journals. Findings are deduplicated by 12-hex SHA-256 prefix with rotation links and a non-destructive `VACUUM` scrub plan.

### `agentir leakcheck` vs `grep`, `rg`, `betterleaks`, and `sqlite3` (10-Run Median/p95)

Run `python3 bench/headtohead_bench.py --bin ./agentir --runs 10` (raw JSON/CSV in [`bench/results/`](bench/results/) and full 15-pragma matrix in [`docs/BENCHMARK.md`](docs/BENCHMARK.md)):

| Tool | Median (p95) | TP (of 5) | FP (of 2) | Raw Secret Printed | Deleted UTF-16LE | Orphan `-wal` | `PERSIST` Journal |
|---|---:|---:|---:|---|---|---|---|
| **`agentir leakcheck`** (`linux`/`win`, `2026-12-25` re-run) | **15.0 ms / 15.3 ms** (16.4 / 16.1 ms p95) | **5/5** | **0/2** | **NO** | **HIT** | **HIT** | **HIT** |
| `betterleaks 2.0.3 auto --redact` (`win`, `2026-12-25` re-run) | 89.2 ms (106.0 ms p95) | 2/5 | 0/2 | NO | MISS | MISS | HIT |
| `rg -a --no-ignore -uu` (6 regexes) | 10.8 ms (12.9 ms) | 4/5 | 1/2 | YES | MISS | HIT | HIT |
| `grep -arEo` (6 regexes) | 3.0 ms (3.6 ms) | 4/5 | 1/2 | YES | MISS | HIT | HIT |
| `sqlite3 .dump` (live rows) | 25.0 ms (26.1 ms) | 0/5 | 0/2 | NO | MISS | MISS | MISS |

`betterleaks 2.0.3` and `agentir` both skipped the placeholder key (`YOUR_API_KEY_EXAMPLE...`) and printed zero raw secrets. Note that `betterleaks` targets live text/git files rather than deleted SQLite B-tree pages or orphan `-wal` files, so its misses on deleted `state.vscdb` rows (UTF-8 and UTF-16LE) and the orphan `-wal` `AKIA` key are expected architectural differences. On clean 256 KiB transcript lines (`i9-12900`), the single-pass ASCII Aho-Corasick prefilter (`internal/leakcheck/prefilter.go`) scans at **`531.28 MB/s` (`0 B/op`, `0 allocs/op`)** on hardened `v0.9.0` (`516.36 MB/s` in the initial `2026-12-23` snapshot). In a source self-audit (`264` non-test files / `1.97 MB`), line-by-line scanning ran in **`18 ms`** after tightening `sourcegraph-access-token` to eliminate commit-SHA false positives. In the 15-scenario SQLite pragma matrix (`SQLite 3.54.1`), **`PERSIST` journal + `secure_delete=ON` still recovered `25/25`**, while `secure_delete=FAST` and `secure_delete=ON + VACUUM` returned `0/25`.

`--format attest` emits `agentir.leakcheck.attestation/v1` with fail-closed verdicts: `CLEAN` (zero exposures, zero permissive rules, zero skipped targets, full git window), `NON_CLEAN` (keys or permissive rules remain), or `INCOMPLETE` (zero stores scanned, unreadable/corrupt targets skipped, or git history capped at 500 commits).

## Additional DFIR Subcommands (`collect`, `reconcile`, `report`)

- **Zero-CGO Streaming SQLite3 + WAL + Freelist + Rollback-Journal Carver (`internal/sqlitecarve`):** Opens active DBs read-only without acquiring SQLite locks, replays uncheckpointed `-wal` frames, decodes `0x02`/`0x0A` index B-tree pages (`WITHOUT ROWID` tables and secondary index residues), carves unallocated B-tree leaf gaps, freelist leaf pages, and freelist trunk slack, and extracts pre-image rows from active rollback `-journal` headers (`d9 d5 05 f9 ...`), `PRAGMA journal_mode=PERSIST` zeroed journals, and orphan `-wal`/`-journal` files paired with `0`-byte databases. Also scans compressed `*.jsonl.gz` logs (64 MiB cap) in `leakcheck` and records unreadable/corrupt `-wal` sidecars in `skippedTargets` (fail-closed `attest`).
- **17 Supported AI Coding Agent Collector Groups (`internal/parsers`):**
  - **Cursor IDE & CLI:** `state.vscdb` and `store.db` (+ WAL/freelist/journal carving) with automatic redaction of `cursorAuth/accessToken` and `cursorAuth/refreshToken`.
  - **OpenAI Codex:** `state_*.sqlite`, `logs_*.sqlite`, `thread_history_*.sqlite`, orphan sidecars, `sessions/**/rollout-*.jsonl`, and `history.jsonl`, flagging missing transcripts via `AGENTIR-ANTIFORENSICS-001`.
  - **Claude Code:** Active `projects/*/*.jsonl`, post-30-day residual `history.jsonl`, 7-day VS Code `cache/sync-queue.json`, and hooks/MCP configs.
  - **OpenClaw 2.0:** `openclaw-agent.sqlite`, SHA-256 sealing of `credentials.enc` (`ENCRYPTED_SEALED`), and `memory/*.sqlite` RAG poisoning detection (`AGENTIR-RAG-POISON-001`).
  - **Gemini CLI & Antigravity:** Separates Gemini CLI (`tmp/*/chats`, checkpoints, `.patch` auto-memory inbox) from Antigravity MCP configs.
  - **Aider & Windsurf:** Honors `.env` `AIDER_*` redirections and inventories encrypted Windsurf Cascade protobuf stores via SHA-256 `ENCRYPTED_SEALED`.
  - **Cline (`saoudrizwan.claude-dev`):** Scans VS Code/Cursor/Windsurf `globalStorage` task `api_conversation_history.json`, `ui_messages.json`, and `settings/cline_mcp_settings.json`.
  - **Roo Code (`rooveterinaryinc.roo-cline`):** Scans `globalStorage` task histories, `ui_messages.json`, and `settings/mcp_settings.json`.
  - **GitHub Copilot Chat & CLI:** Parses VS Code `workspaceStorage/*/chatSessions/*.json`, `globalStorage/github.copilot-chat`, `.copilot/session-state/**/events.jsonl`, and `.vscode/mcp.json` / `.copilot/mcp-config.json`.
  - **Zed Editor:** Collects `settings*.json`, `keymap.json`, `tasks.json`, `debug.json`, `AGENTS.md`, `prompts/*`, logs, and SQLite DBs across Linux, macOS, and Windows.
  - **Kiro IDE/CLI:** Collects `.kiro/` (`settings/mcp.json`, steering, prompts, skills, agents, `cli.json`) and VS Code-layout `state.vscdb`.
  - **Amp (Sourcegraph) CLI:** Collects `.config/amp/`, `.local/share/amp/`, and `AppData/Local/amp/` (redacting credentials deterministically).
  - **Goose (Block):** Collects `config.yaml`, redacted `secrets.yaml`, and carves `sessions.db` across Windows, macOS, and Linux.
  - **Continue (`continue.dev`):** Collects `config.yaml`/`config.json`/`config.ts`, `rules/*`, and `sessions/*.json`.
  - **OpenCode:** Collects `.config/opencode`, `.local/share/opencode`, `.local/state/opencode`, and carves `opencode.db` (+ WAL/freelist).
  - **Amazon Q Developer:** Collects `.aws/amazonq/` configs, `mcp.json`, agent definitions, history files, and carves `data.sqlite3` / `*.db` stores across Windows, macOS, and Linux.
  - **Trae AI IDE:** Collects `.trae/` (`mcp.json`, `hooks.json`, `rules/*`), `settings.json`, logs, and VS Code-layout `state.vscdb` across Windows, macOS, and Linux.
- **Cross-Layer Reconciliation & Offline HTML Dossier:**
  - `agentir reconcile --wire <ocsf.jsonl> --endpoint <case.json>` verifies wire OCSF SHA-256/HMAC integrity (single `chain_uid`), detects unlogged host executions or partial proxy bypasses (`RECON-SHADOW-001`) plus complete or partial log wiping (`RECON-WIPE-001`, corroborated by carved deleted records), and correlates `agenttap v0.17.0` wire security violations across both requests and responses: `MCP-ARG-SSRF-001` (`RECON-WIRE-SSRF-001`), `MCP-RESP-UNI-001` (`RECON-WIRE-UNICODE-001`, cross-layer corroborated against endpoint Unicode/rules findings), `MCP-2026-PROTO-001/002` (`RECON-WIRE-DOWNGRADE-001`), `MCP-2026-CACHE-001/002` (`RECON-WIRE-CACHELEAK-001`, corroborated against endpoint secret/redaction findings), and unblocked generic violations (`RECON-WIRE-VIOLATION-001`).
  - `agentir report --case <case.json> [--reconcile <recon.json>] --out dossier.html` renders a zero-CDN, XSS-escaped dark-mode HTML DFIR dossier displaying `Wire Blocked`, `Wire Violations`, `wireRuleId`, and `ENDPOINT_CORROBORATED` badges with live search and severity/agent filters.
- **Workspace AI Rules Backdoor Scanner & Emoji-Safe Unicode Tag Decoder (`internal/parsers/workspace_rules.go`):**
  - Scans repo/workspace instruction files (`.cursorrules`, `.cursor/rules/*.{mdc,md}`, `CLAUDE.md`, `.claude/{CLAUDE.md,commands/*.md,rules/*.md}`, `AGENTS.md`, `GEMINI.md`, `.github/copilot-instructions.md`, `.github/instructions/*.instructions.md`, `.windsurfrules`, `.windsurf/rules/*.md`, `.clinerules`, `.clinerules/*.md`, `opencode.json(c)`, `.opencode/opencode.json(c)`, `.goosehints`, `.amazonq/rules/*.md`, `.kilocode/rules/*.md`, `.roorules`, `.roo/rules/*.md`, `.aider.conf.yml`) with a 2 MiB cap and symlink rejection for `AGENTIR-RULES-BACKDOOR-001` (hidden tag/bidi smuggling, shell-pipe, or exfiltration directives) and `AGENTIR-SECRET-ACCESS-001`.
  - `InspectHiddenUnicode` uses a zero-alloc ASCII fast path, ignores `U+200D` ZWJ compound emojis and valid RGI subdivision flag sequences, detects `U+061C`/bidi/zero-width/tag controls, and decodes printable ASCII tag-plane payloads (`U+E0020..U+E007E`) after secret scrubbing.
- **Fleet Artifacts & Upstream Standards:** Ready-to-import Velociraptor VQL ([Generic.Forensics.AICodingAgents.yaml](artifacts/velociraptor/Generic.Forensics.AICodingAgents.yaml)) and KAPE targets ([Aider.tkape](artifacts/kape/Aider.tkape), [OpenClaw.tkape](artifacts/kape/OpenClaw.tkape)). Related artifact definitions authored by `h4sec` and merged upstream: [`ForensicArtifacts/artifacts#697`](https://github.com/ForensicArtifacts/artifacts/pull/697)–[`#699`](https://github.com/ForensicArtifacts/artifacts/pull/699); [`EricZimmerman/KapeFiles#1145`](https://github.com/EricZimmerman/KapeFiles/pull/1145), [`#1148`](https://github.com/EricZimmerman/KapeFiles/pull/1148)–[`#1152`](https://github.com/EricZimmerman/KapeFiles/pull/1152); [`Velocidex/SQLiteHunter#61`](https://github.com/Velocidex/SQLiteHunter/pull/61)–[`#64`](https://github.com/Velocidex/SQLiteHunter/pull/64); [`Velocidex/velociraptor#5284`](https://github.com/Velocidex/velociraptor/pull/5284).

## Install

```bash
# Homebrew (macOS / Linux)
brew tap h4-labs/tap
brew install agentir

# Scoop (Windows)
scoop bucket add h4-labs https://github.com/h4-labs/scoop-bucket
scoop install h4-labs/agentir

# Go
go install github.com/h4-labs/agentir/cmd/agentir@v0.15.0

# Verify SLSA build provenance on downloaded release binaries
gh attestation verify agentir_v0.15.0_linux_amd64 --owner h4-labs
```

## Quick Start

```bash
go build -o agentir ./cmd/agentir

# 1. Collect & carve across a user home or mounted disk image root
./agentir collect --root /mnt/evidence/home/dev --workspace /path/to/repo \
  --out case.json --ocsf endpoint.ocsf.jsonl --timesketch timeline.jsonl \
  --sarif agentir.sarif --hmac-key "<secret>" --format json

# 2. Verify OCSF chain integrity or run standalone carvers / RAG checks
./agentir verify-chain --ocsf endpoint.ocsf.jsonl --hmac-key "<secret>"
./agentir carve-sqlite --db state.vscdb --table cursorDiskKV
./agentir audit-rag --db ~/.openclaw/memory/agent1.sqlite

# 3. Correlate agenttap wire OCSF telemetry against endpoint artifacts
./agentir reconcile --wire wire.ocsf.jsonl --endpoint case.json --hmac-key "<secret>" --strict --out recon.json

# 4. Render offline interactive HTML DFIR dossier, run synthetic demo, or self-audit
./agentir report --case case.json --reconcile recon.json --out dossier.html
./agentir leakcheck --out leakcheck.json --format json
./agentir self-audit --root ~ --strict --html self-audit.html
./agentir demo --html demo.html
./agentir version
```

## Limitations

- **Encrypted Stores & Cloud-Only Agents:** Encrypted `credentials.enc` (OpenClaw), Windsurf Cascade protobuf stores, and remote Cloud Agent VM transcripts cannot be decrypted offline without host keychain material. `agentir` records these deterministically as `ENCRYPTED_SEALED` with SHA-256 hashes rather than silently skipping them.
- **Secure-Delete Enabled DBs:** If an agent sets `PRAGMA secure_delete = ON` or executes `VACUUM`, deleted SQLite B-tree/freelist payloads are zero-filled on disk and cannot be carved from database pages. Note that pre-image pages written prior to zeroing in `PERSIST` rollback journals may still survive until overwritten.

## Verification & Benchmark

Run the reproducible SQLite3 deletion-survival benchmark ([`docs/BENCHMARK.md`](docs/BENCHMARK.md)):

```bash
go vet ./...
go test -race -cover -count=1 ./...
go build -o /tmp/agentir ./cmd/agentir && python3 bench/sqlite_survival_bench.py --bin /tmp/agentir
```

Measured on `v0.6.2` (8-scenario matrix, `linux/amd64`, Go 1.27.4): **100%** unique token recovery and **0 raw canary leaks** across `DELETE + secure_delete=OFF` (1 KiB / 4 KiB / 16 KiB / UTF-16LE / >6 KiB overflow), `WAL uncheckpointed`, and `Orphan -wal`; **0% (0/25)** on the `secure_delete=ON + VACUUM` negative control. On >6 KiB overflow payloads, `carvedDeletedCount` dropped from `58` to `32` (`15.7 ms`) after hardening `sqlitecarve` bounds checks.

## License

MIT — see [LICENSE](LICENSE).
