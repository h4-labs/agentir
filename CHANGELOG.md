# Changelog

All notable changes to `agentir` are documented here.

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
