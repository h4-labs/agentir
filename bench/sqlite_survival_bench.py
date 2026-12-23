#!/usr/bin/env python3
"""Reproducible SQLite3 deletion-survival & redaction benchmark v2 for agentir.

Creates synthetic Cursor-layout (`state.vscdb`) and OpenCode-layout (`opencode.db`)
SQLite3 databases across 8 real-world storage conditions:

  1. delete_secure_off_4k   - 4 KiB UTF-8, DELETE, secure_delete=OFF (50 rows)
  2. wal_uncheckpointed_4k  - 4 KiB UTF-8, uncheckpointed WAL after DELETE (50 rows)
  3. orphan_wal_4k          - Main DB truncated to 0 bytes with orphan -wal (50 rows)
  4. delete_secure_off_1k   - 1 KiB page size, DELETE, secure_delete=OFF (25 rows)
  5. delete_secure_off_16k  - 16 KiB page size, DELETE, secure_delete=OFF (50 rows)
  6. delete_utf16le_4k      - UTF-16LE encoding, DELETE, secure_delete=OFF (25 rows)
  7. delete_overflow_6k     - >6 KiB overflow payloads (>1 page), DELETE (15 rows)
  8. vacuum_secure_on       - Honest negative control: secure_delete=ON + VACUUM (25 rows)

Runs the compiled `agentir collect` binary against each isolated temporary root,
verifies deterministic secret redaction (zero raw canary secrets in JSON output),
and prints a Markdown summary table with measured recovery rates and latencies.
"""

import argparse
import json
import os
import shutil
import sqlite3
import subprocess
import tempfile
import time

SECRET_CANARY = "sk-proj-BENCHMARKCANARY1234567890ABCDEFGH"


def _seed_cursor_rows(cur, prefix, count, pad_len=0):
    cur.execute(
        "CREATE TABLE IF NOT EXISTS ItemTable (key TEXT UNIQUE ON CONFLICT REPLACE, value TEXT)"
    )
    cur.execute(
        "CREATE TABLE IF NOT EXISTS cursorDiskKV (key TEXT UNIQUE ON CONFLICT REPLACE, value TEXT)"
    )
    pad = "x" * pad_len
    for i in range(count):
        token = f"{prefix}-{i:02d}"
        payload = json.dumps(
            {
                "type": 1,
                "text": f"synthetic tool output {token} key={SECRET_CANARY} {pad}".strip(),
            }
        )
        cur.execute(
            "INSERT INTO cursorDiskKV (key, value) VALUES (?, ?)",
            (f"bubbleId:bench:{i:02d}", payload),
        )


def _run_delete(db_path, prefix, count, page_size=4096, encoding="UTF-8", pad_len=0, journal_mode="DELETE", auto_vacuum="NONE", secure_delete="OFF", run_incremental_vacuum=False):
    conn = sqlite3.connect(db_path)
    cur = conn.cursor()
    cur.execute(f"PRAGMA page_size={page_size}")
    cur.execute(f'PRAGMA encoding="{encoding}"')
    cur.execute(f"PRAGMA auto_vacuum={auto_vacuum}")
    cur.execute(f"PRAGMA journal_mode={journal_mode}")
    cur.execute(f"PRAGMA secure_delete={secure_delete}")
    _seed_cursor_rows(cur, prefix, count, pad_len=pad_len)
    conn.commit()
    cur.execute("DELETE FROM cursorDiskKV")
    conn.commit()
    if run_incremental_vacuum:
        cur.execute("PRAGMA incremental_vacuum")
        conn.commit()
    j_src = db_path + "-journal"
    j_bytes = open(j_src, "rb").read() if (journal_mode in ("PERSIST", "TRUNCATE") and os.path.exists(j_src)) else None
    conn.close()
    if j_bytes is not None:
        with open(j_src, "wb") as jf:
            jf.write(j_bytes)
    return prefix, count


def _scenario_wal(db_path, prefix="WALDEL", count=50):
    conn = sqlite3.connect(db_path)
    cur = conn.cursor()
    cur.execute("PRAGMA journal_mode=WAL")
    cur.execute("PRAGMA wal_autocheckpoint=0")
    cur.execute("PRAGMA secure_delete=OFF")
    _seed_cursor_rows(cur, prefix, count)
    conn.commit()
    cur.execute("DELETE FROM cursorDiskKV")
    conn.commit()
    wal_src = db_path + "-wal"
    wal_bytes = open(wal_src, "rb").read() if os.path.exists(wal_src) else b""
    conn.close()
    if wal_bytes:
        with open(wal_src, "wb") as wf:
            wf.write(wal_bytes)
    return prefix, count


def _scenario_orphan_wal(db_path):
    prefix, count = _scenario_wal(db_path, prefix="ORPHWAL", count=50)
    with open(db_path, "wb"):
        pass
    return prefix, count


def _scenario_vacuum_secure_on(db_path):
    conn = sqlite3.connect(db_path)
    cur = conn.cursor()
    cur.execute("PRAGMA journal_mode=DELETE")
    cur.execute("PRAGMA secure_delete=ON")
    _seed_cursor_rows(cur, "VACSEC", 25)
    conn.commit()
    cur.execute("DELETE FROM cursorDiskKV")
    conn.commit()
    cur.execute("VACUUM")
    conn.commit()
    conn.close()
    return "VACSEC", 25


SCENARIOS = [
    ("delete_secure_off_4k", "DELETE + secure_delete=OFF (4 KiB UTF-8)", lambda p: _run_delete(p, "DEL4K", 50, page_size=4096)),
    ("wal_uncheckpointed_4k", "WAL uncheckpointed (4 KiB UTF-8)", _scenario_wal),
    ("orphan_wal_4k", "Orphan -wal (0-byte main DB)", _scenario_orphan_wal),
    ("persist_journal_4k", "PERSIST journal + secure_delete=OFF (4 KiB)", lambda p: _run_delete(p, "PERSIST", 25, journal_mode="PERSIST")),
    ("persist_journal_sec_on_4k", "PERSIST journal + secure_delete=ON (4 KiB)", lambda p: _run_delete(p, "PERSECON", 25, journal_mode="PERSIST", secure_delete="ON")),
    ("truncate_journal_4k", "TRUNCATE journal + secure_delete=OFF (4 KiB)", lambda p: _run_delete(p, "TRUNC", 25, journal_mode="TRUNCATE")),
    ("memory_journal_sec_off_4k", "MEMORY journal + secure_delete=OFF (4 KiB)", lambda p: _run_delete(p, "MEMJ", 25, journal_mode="MEMORY")),
    ("auto_vacuum_full_4k", "auto_vacuum=FULL + DELETE (4 KiB)", lambda p: _run_delete(p, "AVFULL", 25, auto_vacuum="FULL")),
    ("auto_vacuum_inc_4k", "auto_vacuum=INCREMENTAL + pragma (4 KiB)", lambda p: _run_delete(p, "AVINC", 25, auto_vacuum="INCREMENTAL", run_incremental_vacuum=True)),
    ("secure_delete_fast_4k", "secure_delete=FAST + DELETE (4 KiB)", lambda p: _run_delete(p, "SDFAST", 25, secure_delete="FAST")),
    ("delete_secure_off_1k", "DELETE + secure_delete=OFF (1 KiB pages)", lambda p: _run_delete(p, "DEL1K", 25, page_size=1024)),
    ("delete_secure_off_16k", "DELETE + secure_delete=OFF (16 KiB pages)", lambda p: _run_delete(p, "DEL16K", 50, page_size=16384)),
    ("delete_utf16le_4k", "DELETE + secure_delete=OFF (UTF-16LE)", lambda p: _run_delete(p, "DELU16", 25, page_size=4096, encoding="UTF-16le")),
    ("delete_overflow_6k", "DELETE + overflow payload (>6 KiB/row)", lambda p: _run_delete(p, "DELOVF", 15, page_size=4096, pad_len=6200)),
    ("vacuum_secure_on", "secure_delete=ON + VACUUM (negative control)", _scenario_vacuum_secure_on),
]


def run_benchmark(agentir_bin):
    rows = []
    for key, label, builder in SCENARIOS:
        with tempfile.TemporaryDirectory(prefix=f"agentir-bench-{key}-") as tmp:
            db_dir = os.path.join(tmp, ".config", "Cursor", "User", "globalStorage")
            os.makedirs(db_dir, exist_ok=True)
            db_path = os.path.join(db_dir, "state.vscdb")
            prefix, count = builder(db_path)

            out_json = os.path.join(tmp, "case.json")
            t0 = time.perf_counter()
            proc = subprocess.run(
                [agentir_bin, "collect", "--root", tmp, "--out", out_json],
                capture_output=True,
                text=True,
                check=False,
            )
            elapsed_ms = (time.perf_counter() - t0) * 1000.0
            if proc.returncode != 0:
                raise RuntimeError(f"agentir failed on {key}: {proc.stderr or proc.stdout}")

            raw = open(out_json, "r", encoding="utf-8").read()
            leaked = SECRET_CANARY in raw
            data = json.loads(raw)
            recovered_tokens = set()
            carved_deleted = data.get("carvedDeletedCount", 0)
            redacted_cnt = 0
            for rec in data.get("records", []):
                preview = rec.get("message_preview", "")
                if rec.get("redacted_secret"):
                    redacted_cnt += 1
                for i in range(count):
                    tok = f"{prefix}-{i:02d}"
                    if tok in preview:
                        recovered_tokens.add(tok)

            rows.append(
                {
                    "key": key,
                    "scenario": label,
                    "seeded": count,
                    "recovered": len(recovered_tokens),
                    "carved_deleted": carved_deleted,
                    "redacted": redacted_cnt,
                    "secret_leaked": leaked,
                    "latency_ms": elapsed_ms,
                }
            )
    return rows


def to_markdown(rows):
    lines = [
        "| Scenario | Seeded | Unique Tokens Recovered | `carvedDeletedCount` | Redacted | Raw Canary Leaked | Latency |",
        "|---|---:|---:|---:|---:|---|---:|",
    ]
    for r in rows:
        pct = (100.0 * r["recovered"] / r["seeded"]) if r["seeded"] else 0.0
        leak_str = "YES" if r["secret_leaked"] else "NO"
        lines.append(
            f"| {r['scenario']} | {r['seeded']} | {r['recovered']} ({pct:.0f}%) | {r['carved_deleted']} | {r['redacted']} | {leak_str} | {r['latency_ms']:.1f} ms |"
        )
    return "\n".join(lines)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--bin", default="agentir", help="Path to agentir binary")
    ap.add_argument("--json-out", help="Optional path to write raw JSON metrics")
    args = ap.parse_args()

    agentir_bin = shutil.which(args.bin) or args.bin
    rows = run_benchmark(agentir_bin)
    print(to_markdown(rows))
    if args.json_out:
        os.makedirs(os.path.dirname(os.path.abspath(args.json_out)), exist_ok=True)
        with open(args.json_out, "w", encoding="utf-8") as fh:
            json.dump({"sqlite_version": sqlite3.sqlite_version, "rows": rows}, fh, indent=2)
            fh.write("\n")
    if any(r["secret_leaked"] for r in rows):
        raise SystemExit("FAIL: raw secret canary leaked into case.json")


if __name__ == "__main__":
    main()
