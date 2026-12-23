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

## Root Causes Fixed by This Benchmark

1. **False-positive varint alignment swallowing deleted cells (`internal/sqlitecarve/btree.go`):** A loose record-header scan matched ASCII/padding bytes inside unallocated leaf space, advancing `end` across subsequent deleted rows and splitting a secret token across bogus columns. Added a strict first-pass SQLite leaf-cell invariant (`payload_len == hdrLen + dataBytes`), a zero-padding blob filter for the fallback pass, and multi-run extraction in `carveFreeblockTextFallback`.
2. **Missing secret redaction on `key` field (`internal/parsers/cursor.go`):** `ScrubSecrets` ran only on `val` (`Values[1]`), leaving `key` (`Values[0]`) unredacted when a fallback carver placed recovered text in column 0. Both `key` and `val` are now scrubbed before emission.

## Limitations

- Synthetic single-table `cursorDiskKV` layouts (1 KiB, 4 KiB, and 16 KiB pages; UTF-8 and UTF-16LE; overflow payloads >6 KiB). Multi-gigabyte real-world databases with mixed agent schemas should be validated separately.
- On overflow rows (>6 KiB), multiple overflow fragment records are emitted (`carvedDeletedCount: 58` for 15 seeded rows), though all 15 unique tokens are recovered with 0 raw canary leaks.
- On 1 KiB pages, 1 deleted row's secret was truncated before the full canary pattern matched (`Redacted: 24/25`), with 0 raw canary leaks.
- `secure_delete=ON + VACUUM` destroys payload bytes on disk and is intentionally expected to return `0%`.
