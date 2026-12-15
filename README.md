# agentir

Offline, read-only, zero-dependency Go (`CGO_ENABLED=0`) forensic collector, SQLite WAL/freelist carver, and RAG poisoning auditor for local AI coding agents.

`agentir` complements wire-layer MCP inspection (`agenttap`) by parsing, carving, and normalizing post-incident disk artifacts across workstation profiles and mounted disk images while emitting the exact same **OCSF 1.3+ (`ai_operation`, `record_integrity` SHA-256/HMAC)** event contract alongside **Timesketch JSONL** and **SARIF 2.1.0**.

## Capabilities

- **Zero-CGO Streaming SQLite3 + WAL + Freelist Carver (`internal/sqlitecarve`):** Opens databases read-only without locking active IDEs, handles uncheckpointed `-wal` frames, carves unallocated leaf cell gaps and freelist pages for deleted records, and recovers rows from `0`-byte truncated DBs paired with orphan `-wal` files.
- **7 Supported Agent Ecosystems (`internal/parsers`):**
  - **Cursor IDE & CLI:** Streams `state.vscdb` and `store.db` (+ WAL/freelist carving) with mandatory automatic redaction of `cursorAuth/accessToken` and `cursorAuth/refreshToken`.
  - **OpenAI Codex:** Dynamically inspects `state_*.sqlite`, `logs_*.sqlite`, `thread_history_*.sqlite`, orphan `-wal`, `sessions/**/rollout-*.jsonl`, and `history.jsonl`, flagging missing transcripts via `AGENTIR-ANTIFORENSICS-001`.
  - **Claude Code:** Parses active `projects/*/*.jsonl` sessions, post-30-day residual `history.jsonl`, 7-day VS Code `cache/sync-queue.json` backups, and hooks/MCP configs.
  - **OpenClaw 2.0:** Extracts `openclaw-agent.sqlite` (+ WAL/freelist), cryptographically seals `credentials.enc` (`ENCRYPTED_SEALED`), and audits `memory/*.sqlite` RAG chunks for persistent poisoning payloads (`AGENTIR-RAG-POISON-001`).
  - **Gemini CLI & Antigravity:** Strictly separates Gemini CLI (`tmp/*/chats`, legacy JSON checkpoints, `.patch` auto-memory inbox) from Antigravity MCP configs to avoid cross-agent false positives.
  - **Aider & Windsurf:** Honors `.env` `AIDER_*` redirections and emits cryptographic `ENCRYPTED_SEALED` SHA-256 inventories for encrypted Cascade stores without silent omissions.
- **Fleet Artifacts:** Ready-to-import Velociraptor VQL ([Generic.Forensics.AICodingAgents.yaml](artifacts/velociraptor/Generic.Forensics.AICodingAgents.yaml)) and KAPE targets ([Aider.tkape](artifacts/kape/Aider.tkape), [OpenClaw.tkape](artifacts/kape/OpenClaw.tkape)).

## Honest Limits

- **Encrypted Stores & Cloud-Only Agents:** Encrypted `credentials.enc` (OpenClaw), Windsurf Cascade protobuf stores, and remote Cloud Agent VM transcripts cannot be decrypted offline without host keychain material. `agentir` inventories these deterministically as `ENCRYPTED_SEALED` with SHA-256 hashes rather than silently skipping them.
- **Secure-Delete Enabled DBs:** If an agent sets `PRAGMA secure_delete = ON` or executes `VACUUM`, deleted SQLite B-tree/freelist payloads are zero-filled on disk and cannot be carved from database pages.

## Verification

```bash
go vet ./...
go test -race -cover ./...
```
