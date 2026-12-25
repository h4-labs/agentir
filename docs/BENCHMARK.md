# SQLite3 Deletion-Survival & Secret-Redaction Benchmark

Reproducible synthetic benchmark measuring `agentir`'s read-only SQLite3 carving (`internal/sqlitecarve`), deterministic secret redaction (`parsers.ScrubSecrets`), and end-to-end `collect` latency against Cursor-layout `state.vscdb` databases (`cursorDiskKV`).

## Reproduce

```bash
go build -o /tmp/agentir ./cmd/agentir
python3 bench/sqlite_survival_bench.py --bin /tmp/agentir
```

## Scenarios (25 synthetic rows per DB, 1 API-key canary per row)

1. **`DELETE + secure_delete=OFF`:** `DELETE FROM cursorDiskKV` without `VACUUM`; deleted cells remain on the leaf B-tree page with `cellCount = 0`.
2. **`WAL uncheckpointed`:** rows inserted then deleted under `PRAGMA journal_mode=WAL; wal_autocheckpoint=0;` preserving pre-delete frames inside `-wal`.
3. **`Orphan -wal`:** active `-wal` left behind while the main database file is truncated to `0` bytes.
4. **`secure_delete=ON + VACUUM` (negative control):** SQLite zero-fills deleted payloads and rebuilds the database file. Recovery must be `0%`.

## Measured Results (2026-12-21, `linux/amd64`, Go 1.27.4)

### Before `v0.5.1` (`v0.5.0`)

| Scenario | Seeded Rows | Unique Tokens Recovered | `carvedDeletedCount` | Redacted Records | Raw Canary Leaked | Collect Latency |
|---|---:|---:|---:|---:|---|---:|
| DELETE + secure_delete=OFF (deleted rows) | 25 | 2 (8%) | 3 | 0 | NO | 4.3 ms |
| WAL uncheckpointed (deleted rows) | 25 | 25 (100%) | 34 | 25 | NO | 5.3 ms |
| Orphan -wal (0-byte main DB) | 25 | 25 (100%) | 34 | 25 | NO | 5.5 ms |
| secure_delete=ON + VACUUM (negative control) | 25 | 0 (0%) | 0 | 0 | NO | 4.0 ms |

### After `v0.5.1` (Strict leaf-cell invariant + `cursor.go` key redaction)

| Scenario | Seeded Rows | Unique Tokens Recovered | `carvedDeletedCount` | Redacted Records | Raw Canary Leaked | Collect Latency |
|---|---:|---:|---:|---:|---|---:|
| DELETE + secure_delete=OFF (deleted rows) | 25 | 25 (100%) | 25 | 25 | NO | 5.0 ms |
| WAL uncheckpointed (deleted rows) | 25 | 25 (100%) | 30 | 25 | NO | 4.9 ms |
| Orphan -wal (0-byte main DB) | 25 | 25 (100%) | 30 | 25 | NO | 4.8 ms |
| secure_delete=ON + VACUUM (negative control) | 25 | 0 (0%) | 0 | 0 | NO | 4.8 ms |

### Expanded v2 Matrix (2026-12-21, `linux/amd64`, Go 1.27.4)

`bench/sqlite_survival_bench.py` now validates 8 storage configurations against `v0.5.1` (1 KiB, 4 KiB, and 16 KiB page sizes, UTF-16LE encoding, >6 KiB overflow payloads, uncheckpointed WAL, orphan `-wal`, and `secure_delete=ON + VACUUM` negative control):

| Scenario | Seeded | Unique Tokens Recovered | `carvedDeletedCount` | Redacted | Raw Canary Leaked | Latency |
|---|---:|---:|---:|---:|---|---:|
| DELETE + secure_delete=OFF (4 KiB UTF-8) | 50 | 50 (100%) | 50 | 50 | NO | 5.2 ms |
| WAL uncheckpointed (4 KiB UTF-8) | 50 | 50 (100%) | 56 | 51 | NO | 6.0 ms |
| Orphan -wal (0-byte main DB) | 50 | 50 (100%) | 56 | 51 | NO | 5.9 ms |
| DELETE + secure_delete=OFF (1 KiB pages) | 25 | 25 (100%) | 25 | 24 | NO | 4.7 ms |
| DELETE + secure_delete=OFF (16 KiB pages) | 50 | 50 (100%) | 50 | 50 | NO | 5.2 ms |
| DELETE + secure_delete=OFF (UTF-16LE) | 25 | 25 (100%) | 25 | 25 | NO | 4.7 ms |
| DELETE + overflow payload (>6 KiB/row) | 15 | 15 (100%) | 58 | 30 | NO | 19.9 ms |
| secure_delete=ON + VACUUM (negative control) | 25 | 0 (0%) | 0 | 0 | NO | 4.0 ms |

### After `v0.6.2` (2026-12-23, bounds/allocation hardening + 4.68M fuzz execs)

| Scenario | Seeded | Unique Tokens Recovered | `carvedDeletedCount` | Redacted | Raw Canary Leaked | Latency |
|---|---:|---:|---:|---:|---|---:|
| DELETE + secure_delete=OFF (4 KiB UTF-8) | 50 | 50 (100%) | 50 | 50 | NO | 6.0 ms |
| WAL uncheckpointed (4 KiB UTF-8) | 50 | 50 (100%) | 56 | 51 | NO | 5.7 ms |
| Orphan -wal (0-byte main DB) | 50 | 50 (100%) | 56 | 51 | NO | 5.8 ms |
| DELETE + secure_delete=OFF (1 KiB pages) | 25 | 25 (100%) | 25 | 24 | NO | 5.2 ms |
| DELETE + secure_delete=OFF (16 KiB pages) | 50 | 50 (100%) | 50 | 50 | NO | 5.4 ms |
| DELETE + secure_delete=OFF (UTF-16LE) | 25 | 25 (100%) | 25 | 25 | NO | 4.7 ms |
| DELETE + overflow payload (>6 KiB/row) | 15 | 15 (100%) | 32 | 15 | NO | 15.7 ms |
| secure_delete=ON + VACUUM (negative control) | 25 | 0 (0%) | 0 | 0 | NO | 4.3 ms |

### Extended 15-Scenario Pragma Matrix (2026-12-23, SQLite `3.54.1`, `linux/amd64` WSL1)

Raw output: [`bench/results/sqlite_survival_2026-12-23.json`](../bench/results/sqlite_survival_2026-12-23.json).

| Scenario | Seeded | Unique Tokens Recovered | `carvedDeletedCount` | Redacted | Raw Canary Leaked | Latency |
|---|---:|---:|---:|---:|---|---:|
| DELETE + secure_delete=OFF (4 KiB UTF-8) | 50 | 50 (100%) | 50 | 50 | NO | 14.8 ms |
| WAL uncheckpointed (4 KiB UTF-8) | 50 | 50 (100%) | 56 | 51 | NO | 14.5 ms |
| Orphan -wal (0-byte main DB) | 50 | 50 (100%) | 56 | 51 | NO | 15.9 ms |
| `PERSIST` journal + `secure_delete=OFF` (4 KiB) | 25 | 25 (100%) | 30 | 25 | NO | 14.0 ms |
| `PERSIST` journal + `secure_delete=ON` (4 KiB) | 25 | 25 (100%) | 30 | 25 | NO | 16.0 ms |
| `TRUNCATE` journal + `secure_delete=OFF` (4 KiB) | 25 | 25 (100%) | 25 | 25 | NO | 14.4 ms |
| `MEMORY` journal + `secure_delete=OFF` (4 KiB) | 25 | 25 (100%) | 25 | 25 | NO | 14.9 ms |
| `auto_vacuum=FULL` + DELETE (4 KiB) | 25 | 25 (100%) | 25 | 25 | NO | 14.6 ms |
| `auto_vacuum=INCREMENTAL` + pragma (4 KiB) | 25 | 25 (100%) | 25 | 25 | NO | 14.5 ms |
| `secure_delete=FAST` + DELETE (4 KiB) | 25 | 0 (0%) | 0 | 0 | NO | 13.3 ms |
| DELETE + secure_delete=OFF (1 KiB pages) | 25 | 25 (100%) | 25 | 24 | NO | 14.7 ms |
| DELETE + secure_delete=OFF (16 KiB pages) | 50 | 50 (100%) | 50 | 50 | NO | 15.3 ms |
| DELETE + secure_delete=OFF (UTF-16LE) | 25 | 25 (100%) | 25 | 25 | NO | 14.0 ms |
| DELETE + overflow payload (>6 KiB/row) | 15 | 15 (100%) | 32 | 15 | NO | 24.0 ms |
| `secure_delete=ON` + `VACUUM` (negative control) | 25 | 0 (0%) | 0 | 0 | NO | 13.9 ms |

*Notes:* `PERSIST` journal + `secure_delete=ON` still recovered `25/25` because SQLite zeroes the main database page only after copying the pre-image into the retained `-journal` file. In `auto_vacuum=FULL` / `INCREMENTAL`, the 25 synthetic rows fit inside the table root leaf page, which `DELETE FROM` empties rather than truncating. `secure_delete=FAST` zero-filled deleted leaf payloads and returned `0/25` as expected.

## 10-Run Head-to-Head (`agentir leakcheck` vs `grep`, `rg`, `betterleaks`, `sqlite3`)

Raw data: [`headtohead_2026-12-23.json`](../bench/results/headtohead_2026-12-23.json) (`linux/amd64` WSL1), [`headtohead_win_2026-12-23.json`](../bench/results/headtohead_win_2026-12-23.json) (`windows/amd64` native for `betterleaks 2.0.3`), plus CSVs. Reproduce with `python3 bench/headtohead_bench.py --bin ./agentir --runs 10`.

| Tool | OS | Median | p95 | TP (of 5) | FP (of 2) | Raw Secret Printed | `cursor_del_utf8` | `cursor_del_utf16` | `codex_orphan_wal` | `opencode_persist_j` |
|---|---|---:|---:|---:|---:|---|---|---|---|---|
| `agentir leakcheck` | `linux/amd64` | 14.0 ms | 15.0 ms | **5/5** | **0/2** | **NO** | HIT | **HIT** | HIT | HIT |
| `grep -arEo` (6 regexes) | `linux/amd64` | 3.0 ms | 3.6 ms | 4/5 | 1/2 | YES | HIT | MISS | HIT | HIT |
| `rg -a --no-ignore -uu` (6 regexes) | `linux/amd64` | 10.8 ms | 12.9 ms | 4/5 | 1/2 | YES | HIT | MISS | HIT | HIT |
| `sqlite3 .dump` (live rows) | `linux/amd64` | 25.0 ms | 26.1 ms | 0/5 | 0/2 | NO | MISS | MISS | MISS | MISS |
| `agentir leakcheck` | `windows/amd64` | 13.8 ms | 14.9 ms | **5/5** | **0/2** | **NO** | HIT | **HIT** | HIT | HIT |
| `betterleaks 2.0.3 auto --redact` | `windows/amd64` | 89.6 ms | 98.5 ms | 2/5 | 0/2 | NO | MISS | MISS | MISS | HIT |

*Hardened `2026-12-25` re-run (`a80b6df`, `i9-12900`, 10 runs):* `agentir leakcheck` measured `15.0 ms` median (`16.4 ms` p95) on WSL1 and `15.3 ms` (`16.1 ms` p95) on native Windows (`5/5` TP, `0/2` FP, zero raw secrets); `betterleaks 2.0.3` measured `89.2 ms` (`106.0 ms` p95, `2/5` TP, `0/2` FP). Raw JSON/CSVs above remain the unmodified `2026-12-23` snapshot.

*Caveat:* `betterleaks 2.0.3` was invoked with default flags (`auto --no-banner --redact --output <file>`) without custom rules; it cleanly skipped the placeholder key and printed zero raw secrets, catching `claude_allow` and `opencode_persist_j`, while missing the two deleted `state.vscdb` rows and the `AKIA` key inside the orphan `-wal`.

## Root Causes Fixed by This Benchmark

1. **False-positive varint alignment swallowing deleted cells (`internal/sqlitecarve/btree.go`):** A loose record-header scan matched ASCII/padding bytes inside unallocated leaf space, advancing `end` across subsequent deleted rows and splitting a secret token across bogus columns. Added a strict first-pass SQLite leaf-cell invariant (`payload_len == hdrLen + dataBytes`), a zero-padding blob filter for the fallback pass, and multi-run extraction in `carveFreeblockTextFallback`.
2. **Missing secret redaction on `key` field (`internal/parsers/cursor.go`):** `ScrubSecrets` ran only on `val` (`Values[1]`), leaving `key` (`Values[0]`) unredacted when a fallback carver placed recovered text in column 0. Both `key` and `val` are now scrubbed before emission.
3. **Orphan-WAL UTF-16LE false re-decode (`internal/sqlitecarve/wal.go`):** Running a UTF-16LE fallback pass unconditionally over UTF-8 orphan `-wal` frames decoded raw ASCII bytes as bogus CJK/bidi runes and triggered false `AGENTIR-UNICODE-001` `CRITICAL` findings. Fixed by running the UTF-16LE fallback only when the UTF-8 pass returns `0` rows and `walLooksUTF16LE` confirms ASCII-range UTF-16LE byte runs.

## `ScanText` Single-Pass Aho-Corasick Prefilter Speedup (`2026-12-23`, `i9-12900`, `linux/amd64`)

Reproduce with `go test -run='^$' -bench=BenchmarkScanText -benchmem -benchtime=2s ./internal/leakcheck`.

Before adding `internal/leakcheck/prefilter.go` (a single-pass ASCII-lowercased Aho-Corasick automaton gating all 19 `DefaultRules` and 218 `CommunityRules` simultaneously), `ScanText` ran 19 RE2 regexes unconditionally plus ~400 separate `strings.Contains` scans over `strings.ToLower(text)`.

| Benchmark / Suite | Before | After (`prefilter.go`) | Speedup |
|---|---:|---:|---:|
| `BenchmarkScanTextClean256KiB` | `62.29 ms/op` (`4.16 MB/s`, `242 B/op`) | **`0.50 ms/op` (`516.36 MB/s` Dec 23 / `531.28 MB/s` Dec 25, `0 B/op`, `0 allocs/op`)** | **`124×`** |
| `BenchmarkScanTextWithSecret` | `2.35 ms/op` (`3.52 MB/s`, `11,616 B/op`) | **`0.13 ms/op` (`64.65 MB/s`, `2,196 B/op`)** | **`18.4×`** |
| `go test -race ./internal/leakcheck` (incl. 34 MiB tail test) | `98.18 s` | **`2.11 s`** | **`46.5×`** |

Equivalence against the unprefiltered brute-force matcher is verified by `TestPrefilterMatchesNaiveScan`.

## Benign-Repo False-Positive & Line-Isolation Check (`2026-12-24`)

Packing 264 non-test source files (`1.97 MB` across `agentir`, `agenttap`, `mcp-diff`, `mcpguard`, `casegraph`, and `asar-census`, excluding `tests/`, `bench/`, `testdata/`, `fixtures/`, `dist/`, `site/`, and generated census/scorecard datasets) into a synthetic `.claude/history.jsonl` store:

| Configuration | Corpus | Elapsed | Non-Self-Referential FPs | Self-Referential Rule Literals |
|---|---:|---:|---:|---:|
| Before (`256 KiB` chunk window + bare 40-hex `sourcegraph-access-token`) | 246 files (`1.4 MB`) | `2,943 ms` | `3` (GitHub Action commit SHAs) | `3` |
| After (line-by-line + `4 KiB` overlap only for `>256 KiB` lines + assignment/prefix `sourcegraph-access-token`) | 264 files (`1.97 MB`) | **`18 ms`** | **`0`** | `3` |

The 3 remaining hits are literal detector patterns embedded inside `agentir`'s own rule tables (`aws-amazon-bedrock-api-key-short-lived` and `private_key_pem` / `private-key`). Single-line JSONL records exceeding `bufio.Scanner`'s 8 MiB limit are verified by `TestScanRootSingleLineOver8MiB`, and cross-line isolation + commit-SHA rejection by `TestSourcegraphCommitSHANotFlaggedAndAssignedTokenFlagged`.

## Limitations

- Synthetic single-table `cursorDiskKV` layouts (1 KiB, 4 KiB, and 16 KiB pages; UTF-8 and UTF-16LE; overflow payloads >6 KiB). Multi-gigabyte real-world databases with mixed agent schemas should be validated separately.
- On overflow rows (>6 KiB), multiple overflow fragment records are emitted (`carvedDeletedCount: 58` for 15 seeded rows), though all 15 unique tokens are recovered with 0 raw canary leaks.
- On 1 KiB pages, 1 deleted row's secret was truncated before the full canary pattern matched (`Redacted: 24/25`), with 0 raw canary leaks.
- `secure_delete=ON + VACUUM` destroys payload bytes on disk and is intentionally expected to return `0%`.
