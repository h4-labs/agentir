#!/usr/bin/env python3
"""Reproducible SQLite3 deletion-survival & redaction benchmark for agentir.

Creates synthetic Cursor-layout (`state.vscdb`) and OpenCode-layout (`opencode.db`)
SQLite3 databases under four real-world storage conditions:

  1. delete_secure_off   - PRAGMA journal_mode=DELETE, secure_delete=OFF, rows deleted
  2. wal_uncheckpointed  - PRAGMA journal_mode=WAL, rows inserted then deleted before checkpoint
  3. orphan_wal          - Main DB truncated to 0 bytes while historical -wal remains on disk
  4. vacuum_secure_on    - Honest negative control: PRAGMA secure_delete=ON + VACUUM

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
ROW_COUNT = 25


def _seed_cursor_rows(cur, prefix):
    cur.execute(
        "CREATE TABLE IF NOT EXISTS ItemTable (key TEXT UNIQUE ON CONFLICT REPLACE, value TEXT)"
    )
    cur.execute(
        "CREATE TABLE IF NOT EXISTS cursorDiskKV (key TEXT UNIQUE ON CONFLICT REPLACE, value TEXT)"
    )
    for i in range(ROW_COUNT):
        token = f"{prefix}-{i:02d}"
        payload = json.dumps(
            {
                "type": 1,
                "text": f"synthetic tool output {token} key={SECRET_CANARY}",
            }
        )
        cur.execute(
            "INSERT INTO cursorDiskKV (key, value) VALUES (?, ?)",
            (f"bubbleId:bench:{i:02d}", payload),
        )


def _scenario_delete_secure_off(db_path):
    conn = sqlite3.connect(db_path)
    cur = conn.cursor()
    cur.execute("PRAGMA journal_mode=DELETE")
    cur.execute("PRAGMA secure_delete=OFF")
    _seed_cursor_rows(cur, "DELOFF")
    conn.commit()
    cur.execute("DELETE FROM cursorDiskKV")
    conn.commit()
    conn.close()
    return "DELOFF"


def _scenario_wal_uncheckpointed(db_path):
    conn = sqlite3.connect(db_path)
    cur = conn.cursor()
    cur.execute("PRAGMA journal_mode=WAL")
    cur.execute("PRAGMA wal_autocheckpoint=0")
    cur.execute("PRAGMA secure_delete=OFF")
    _seed_cursor_rows(cur, "WALDEL")
    conn.commit()
    # Delete rows inside a second transaction while WAL keeps the pre-delete frames.
    cur.execute("DELETE FROM cursorDiskKV")
    conn.commit()
    # Copy active -wal aside before closing (closing the last connection auto-checkpoints).
    wal_src = db_path + "-wal"
    wal_bytes = open(wal_src, "rb").read() if os.path.exists(wal_src) else b""
    conn.close()
    if wal_bytes:
        with open(wal_src, "wb") as wf:
            wf.write(wal_bytes)
    return "WALDEL"


def _scenario_orphan_wal(db_path):
    _scenario_wal_uncheckpointed(db_path)
    # Truncate main DB to 0 bytes to simulate wipe leaving orphan -wal behind.
    with open(db_path, "wb"):
        pass
    return "WALDEL"


def _scenario_vacuum_secure_on(db_path):
    conn = sqlite3.connect(db_path)
    cur = conn.cursor()
    cur.execute("PRAGMA journal_mode=DELETE")
    cur.execute("PRAGMA secure_delete=ON")
    _seed_cursor_rows(cur, "VACSEC")
    conn.commit()
    cur.execute("DELETE FROM cursorDiskKV")
    conn.commit()
    cur.execute("VACUUM")
    conn.commit()
    conn.close()
    return "VACSEC"


SCENARIOS = [
    ("delete_secure_off", "DELETE + secure_delete=OFF (deleted rows)", _scenario_delete_secure_off),
    ("wal_uncheckpointed", "WAL uncheckpointed (deleted rows)", _scenario_wal_uncheckpointed),
    ("orphan_wal", "Orphan -wal (0-byte main DB)", _scenario_orphan_wal),
    ("vacuum_secure_on", "secure_delete=ON + VACUUM (negative control)", _scenario_vacuum_secure_on),
]


def run_benchmark(agentir_bin):
    rows = []
    for key, label, builder in SCENARIOS:
        with tempfile.TemporaryDirectory(prefix=f"agentir-bench-{key}-") as tmp:
            db_dir = os.path.join(tmp, ".config", "Cursor", "User", "globalStorage")
            os.makedirs(db_dir, exist_ok=True)
            db_path = os.path.join(db_dir, "state.vscdb")
            prefix = builder(db_path)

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
                for i in range(ROW_COUNT):
                    tok = f"{prefix}-{i:02d}"
                    if tok in preview:
                        recovered_tokens.add(tok)

            rows.append(
                {
                    "scenario": label,
                    "seeded": ROW_COUNT,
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
        "| Scenario | Seeded Rows | Unique Tokens Recovered | `carvedDeletedCount` | Redacted Records | Raw Canary Leaked | Collect Latency |",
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
        with open(args.json_out, "w", encoding="utf-8") as fh:
            json.dump(rows, fh, indent=2)
    if any(r["secret_leaked"] for r in rows):
        raise SystemExit("FAIL: raw secret canary leaked into case.json")


if __name__ == "__main__":
    main()
