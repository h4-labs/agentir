# agentir

[![CI](https://github.com/h4-labs/agentir/actions/workflows/ci.yml/badge.svg)](https://github.com/h4-labs/agentir/actions/workflows/ci.yml)

**Find live API keys, tokens, and session creds leaking across your AI coding agents — including inside *deleted* Cursor/Codex/OpenCode SQLite chats, uncheckpointed `-wal` files, rollback journals, and `.claude/settings.local.json` — without printing a single raw secret.**

```bash
agentir leakcheck             # scan all 18 local AI coding agent stores
agentir leakcheck --repo .    # also flag keys removed from git but still surviving in agents
```

`agentir` (`CGO_ENABLED=0`, MIT, zero network) combines **237 secret rules** (218 RE2-compiled from [`gitleaks/gitleaks`](THIRD_PARTY_NOTICES.md) MIT with keyword pre-filters & Shannon entropy + 19 AI-provider rules) with a binary SQLite3 carver covering B-tree freeblocks, unallocated leaf gaps, UTF-16LE pages, orphan `-wal` frames, and zeroed `PERSIST` rollback journals. It deduplicates identical keys by SHA-256 fingerprint across agents, links directly to each provider's rotation page, and prints a non-destructive `VACUUM` / orphan-sidecar scrub plan.

### `agentir leakcheck` vs `grep -arEo` (Reproducible Synthetic Multi-Agent Home)

Run `python3 bench/leakcheck_vs_grep_bench.py --bin ./agentir`:

| Scenario | `grep -arEo` (raw bytes) | `agentir leakcheck` | Layer Reported |
|---|---:|---:|---|
| Claude Code `.claude/settings.local.json` allow-forever `curl` rule | HIT (prints raw key) | **HIT (redacted)** | `ALLOWED_FOREVER_RULE, LIVE_TEXT` |
| Cursor `state.vscdb` deleted row (UTF-8, no `VACUUM`) | HIT (prints raw key) | **HIT (redacted)** | `DELETED_SQLITE_UNALLOCATED` |
| Cursor `state.vscdb` deleted row (**UTF-16LE**) | **MISS** | **HIT (redacted)** | `DELETED_SQLITE_UNALLOCATED` |
| Codex 0-byte DB + orphan `-wal` | HIT (prints raw key) | **HIT (redacted)** | `ORPHAN_WAL` |
| OpenCode `PRAGMA journal_mode=PERSIST` zeroed `-journal` | HIT (prints raw key) | **HIT (redacted)** | `ROLLBACK_JOURNAL` |
| Placeholder fake key (`YOUR_API_KEY_EXAMPLE...`) | **FALSE POSITIVE** | **SKIPPED** | `-` |
| Negative control (`secure_delete=ON + VACUUM`) | MISS | **MISS** | `-` |

Measured runtime (warm cache, 237 rules, single run): **`21.1 ms`** (`agentir leakcheck`) vs **`6.7 ms`** (`grep -arEo`, 6 regexes), **0 raw secrets printed**.

## What `agentir` Also Does (DFIR & Incident Response)

- **Zero-CGO Streaming SQLite3 + WAL + Freelist + Rollback-Journal Carver (`internal/sqlitecarve`):** Opens active DBs read-only without acquiring SQLite locks, replays uncheckpointed `-wal` frames, carves unallocated B-tree leaf gaps and freelist pages, and extracts pre-image rows from active rollback `-journal` headers (`d9 d5 05 f9 ...`), `PRAGMA journal_mode=PERSIST` zeroed journals, and orphan `-wal`/`-journal` files paired with `0`-byte databases.
- **18 Supported AI Coding Agent Ecosystems (`internal/parsers`):**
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
  - `agentir reconcile --wire <ocsf.jsonl> --endpoint <case.json>` verifies wire OCSF SHA-256/HMAC integrity and detects unlogged host executions or missing wire records.
  - `agentir report --case <case.json> [--reconcile <recon.json>] --out dossier.html` renders a zero-CDN, XSS-escaped dark-mode HTML DFIR dossier with live search and severity/agent filters.
- **Fleet Artifacts & Upstream Standards:** Ready-to-import Velociraptor VQL ([Generic.Forensics.AICodingAgents.yaml](artifacts/velociraptor/Generic.Forensics.AICodingAgents.yaml)) and KAPE targets ([Aider.tkape](artifacts/kape/Aider.tkape), [OpenClaw.tkape](artifacts/kape/OpenClaw.tkape)). Related artifact definitions authored by `h4sec` and merged upstream: [`ForensicArtifacts/artifacts#697`](https://github.com/ForensicArtifacts/artifacts/pull/697), [`#698`](https://github.com/ForensicArtifacts/artifacts/pull/698); [`EricZimmerman/KapeFiles#1145`](https://github.com/EricZimmerman/KapeFiles/pull/1145), [`#1148`](https://github.com/EricZimmerman/KapeFiles/pull/1148), [`#1149`](https://github.com/EricZimmerman/KapeFiles/pull/1149), [`#1150`](https://github.com/EricZimmerman/KapeFiles/pull/1150), [`#1151`](https://github.com/EricZimmerman/KapeFiles/pull/1151); [`Velocidex/SQLiteHunter#61`](https://github.com/Velocidex/SQLiteHunter/pull/61).

## Install

```bash
# Homebrew (macOS / Linux)
brew tap h4-labs/tap
brew install agentir

# Scoop (Windows)
scoop bucket add h4-labs https://github.com/h4-labs/scoop-bucket
scoop install h4-labs/agentir

# Go
go install github.com/h4-labs/agentir/cmd/agentir@latest
```

## Quick Start

```bash
go build -o agentir ./cmd/agentir

# 1. Collect & carve across a user home or mounted disk image root
./agentir collect --root /mnt/evidence/home/dev --out case.json --ocsf endpoint.ocsf.jsonl

# 2. Correlate agenttap wire OCSF telemetry against endpoint artifacts
./agentir reconcile --wire wire.ocsf.jsonl --endpoint case.json --out recon.json

# 3. Render offline interactive HTML DFIR dossier
./agentir report --case case.json --reconcile recon.json --out dossier.html
```

## Honest Limits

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

## Ecosystem

`agentir leakcheck` JSON feeds directly into [`h4-labs/casegraph`](https://github.com/h4-labs/casegraph) (`casegraph auto`, [interactive demo](https://h4-labs.github.io/casegraph/workbench/)) for cross-tool secret correlation alongside `betterleaks`, `zizmor`, `mcp-diff`, `asar-census`, and `hayabusa`.
