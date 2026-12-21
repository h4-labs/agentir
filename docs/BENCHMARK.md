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

## Root Causes Fixed by This Benchmark

1. **False-positive varint alignment swallowing deleted cells (`internal/sqlitecarve/btree.go`):** A loose record-header scan matched ASCII/padding bytes inside unallocated leaf space, advancing `end` across subsequent deleted rows and splitting a secret token across bogus columns. Added a strict first-pass SQLite leaf-cell invariant (`payload_len == hdrLen + dataBytes`), a zero-padding blob filter for the fallback pass, and multi-run extraction in `carveFreeblockTextFallback`.
2. **Missing secret redaction on `key` field (`internal/parsers/cursor.go`):** `ScrubSecrets` ran only on `val` (`Values[1]`), leaving `key` (`Values[0]`) unredacted when a fallback carver placed recovered text in column 0. Both `key` and `val` are now scrubbed before emission.

## Limitations

- Synthetic single-table `cursorDiskKV` layout (4 KiB pages, UTF-8). Real multi-gigabyte databases with overflow chains and mixed encodings should be validated separately.
- `secure_delete=ON + VACUUM` destroys payload bytes on disk and is intentionally expected to return `0%`.
