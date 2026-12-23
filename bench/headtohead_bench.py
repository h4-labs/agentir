#!/usr/bin/env python3
"""10-run median/p95 head-to-head benchmark: agentir leakcheck vs grep/rg/betterleaks/sqlite3.

Imports the synthetic multi-agent home generator from leakcheck_vs_grep_bench.py:
  - Claude Code .claude/settings.local.json allow-forever rule + placeholder fake key
  - Cursor state.vscdb (UTF-8) deleted row (no VACUUM)
  - Cursor workspace state.vscdb (UTF-16LE) deleted row
  - Codex thread_history_1.sqlite (0 bytes) + orphan -wal
  - OpenCode opencode.db with PRAGMA journal_mode=PERSIST zeroed -journal
  - Negative control DB (secure_delete=ON + VACUUM)

Outputs honest Markdown, JSON, and CSV (skipping external tools not installed locally).
"""

from __future__ import annotations

import argparse
import csv
import hashlib
import json
import os
import shutil
import statistics
import subprocess
import sys
import tempfile
import time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from leakcheck_vs_grep_bench import make_secrets, seed_home  # noqa: E402

SCENARIO_KEYS = [
    "claude_allow",
    "cursor_del_utf8",
    "cursor_del_utf16",
    "codex_orphan_wal",
    "opencode_persist_j",
    "placeholder",
    "vacuumed_ctrl",
]

REGEX_PAT = (
    r"(sk-ant-[A-Za-z0-9_-]{24,}|sk-proj-[A-Za-z0-9_-]{24,}|"
    r"sk-or-v1-[A-Za-z0-9]{32,}|gsk_[A-Za-z0-9]{32,}|"
    r"AKIA[0-9A-Z]{16}|ghp_[A-Za-z0-9]{30,})"
)


def p95(values: list[float]) -> float:
    if not values:
        return 0.0
    s = sorted(values)
    idx = int(round(0.95 * (len(s) - 1)))
    return s[idx]


def run_tool_once(name: str, cmd: list[str]) -> tuple[float, str, int]:
    t0 = time.perf_counter()
    proc = subprocess.run(cmd, capture_output=True, text=True, check=False)
    elapsed_ms = (time.perf_counter() - t0) * 1000.0
    return elapsed_ms, (proc.stdout or "") + "\n" + (proc.stderr or ""), proc.returncode


def eval_hits(name: str, output: str, sec: dict[str, str]) -> tuple[dict[str, bool], bool]:
    if name == "agentir":
        # stdout is JSON; stderr may have notices
        raw_out = output.strip()
        jstart = raw_out.find("{")
        jend = raw_out.rfind("}")
        if jstart < 0 or jend <= jstart:
            return {k: False for k in SCENARIO_KEYS}, False
        json_text = raw_out[jstart : jend + 1]
        data = json.loads(json_text)
        fps = {k["fingerprint"] for k in data.get("keys", [])}
        hits = {
            k: hashlib.sha256(v.encode()).hexdigest()[:12] in fps
            for k, v in sec.items()
        }
        raw_leaked = any(v in json_text for k, v in sec.items() if k != "placeholder")
        return hits, raw_leaked
    hits = {k: (v in output) for k, v in sec.items()}
    raw_leaked = any(hits[k] for k in SCENARIO_KEYS if k != "placeholder")
    return hits, raw_leaked


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--bin", required=True, help="Path to agentir binary")
    ap.add_argument("--runs", type=int, default=10)
    ap.add_argument("--betterleaks", default=shutil.which("betterleaks") or shutil.which("betterleaks.exe") or "")
    ap.add_argument("--rg", default=shutil.which("rg") or "")
    ap.add_argument("--grep", default=shutil.which("grep") or "")
    ap.add_argument("--sqlite3", default=shutil.which("sqlite3") or "")
    ap.add_argument("--json-out", help="Optional JSON output path")
    ap.add_argument("--csv-out", help="Optional CSV output path")
    args = ap.parse_args()

    sec = make_secrets()
    with tempfile.TemporaryDirectory(prefix="agentir-h2h-") as tmp:
        seed_home(tmp, sec)

        tools: list[tuple[str, list[str]]] = [
            ("agentir", [args.bin, "leakcheck", "--root", tmp, "--format", "json"]),
        ]
        if args.grep:
            tools.append(("grep -arEo", [args.grep, "-arEo", REGEX_PAT, tmp]))
        if args.rg:
            tools.append(("rg -a --no-ignore -uu", [args.rg, "-a", "--no-ignore", "-uu", "-o", REGEX_PAT, tmp]))
        if args.betterleaks and not (os.name == "posix" and args.betterleaks.lower().endswith(".exe") and not tmp.startswith("/mnt/")):
            bl_out = os.path.join(tmp, "betterleaks.json")
            tools.append(
                (
                    "betterleaks 2.x",
                    [args.betterleaks, "auto", tmp, "--no-banner", "--redact", "--output", bl_out],
                )
            )
        elif args.betterleaks and os.name == "posix" and args.betterleaks.lower().endswith(".exe"):
            print(f"note: skipping Windows binary {args.betterleaks} on POSIX temp dir {tmp}; run natively on Windows to measure betterleaks", file=sys.stderr)
        if args.sqlite3:
            # sqlite3 .dump only sees live rows inside valid DBs
            dbs = []
            for r, _, fs in os.walk(tmp):
                for fn in fs:
                    if fn.endswith((".vscdb", ".sqlite", ".db")):
                        dbs.append(os.path.join(r, fn))
            script = " ".join(
                f'"{args.sqlite3}" "{p}" .dump 2>/dev/null || true;' for p in sorted(dbs)
            )
            tools.append(("sqlite3 .dump (live rows)", ["bash", "-lc", script]))

        results = []
        for label, cmd in tools:
            # Warmup
            if label == "betterleaks 2.x":
                bl_path = cmd[cmd.index("--output") + 1]
                if os.path.exists(bl_path):
                    os.remove(bl_path)
            run_tool_once(label, cmd)

            timings: list[float] = []
            last_out = ""
            for _ in range(args.runs):
                if label == "betterleaks 2.x":
                    bl_path = cmd[cmd.index("--output") + 1]
                    if os.path.exists(bl_path):
                        os.remove(bl_path)
                    ms, out, _ = run_tool_once(label, cmd)
                    if os.path.exists(bl_path):
                        last_out = open(bl_path, "r", encoding="utf-8", errors="replace").read()
                    else:
                        last_out = out
                else:
                    ms, last_out, _ = run_tool_once(label, cmd)
                timings.append(ms)

            if label == "betterleaks 2.x":
                bl_raw_path = os.path.join(tmp, "betterleaks_raw.json")
                raw_cmd = [
                    args.betterleaks, "auto", tmp, "--no-banner",
                    "--output", bl_raw_path,
                ]
                subprocess.run(raw_cmd, capture_output=True, text=True, check=False)
                detect_text = open(bl_raw_path, "r", encoding="utf-8", errors="replace").read() if os.path.exists(bl_raw_path) else ""
                hits, _ = eval_hits(label, detect_text, sec)
                raw_leaked = any(v in last_out for k, v in sec.items() if k != "placeholder")
            else:
                hits, raw_leaked = eval_hits(label, last_out, sec)

            tp = sum(1 for k in SCENARIO_KEYS[:5] if hits.get(k))
            fp = sum(1 for k in SCENARIO_KEYS[5:] if hits.get(k))
            results.append(
                {
                    "tool": label,
                    "runs": args.runs,
                    "median_ms": round(statistics.median(timings), 2),
                    "p95_ms": round(p95(timings), 2),
                    "true_positives": tp,
                    "true_possible": 5,
                    "false_positives": fp,
                    "raw_secret_printed": raw_leaked,
                    "scenarios": {k: bool(hits.get(k)) for k in SCENARIO_KEYS},
                }
            )

    print("| Tool | Runs | Median | p95 | TP (of 5) | FP (of 2) | Raw Secret Printed | UTF-16LE | Orphan WAL | PERSIST Journal | Placeholder Skipped |")
    print("|---|---:|---:|---:|---:|---:|---|---|---|---|---|")
    for r in results:
        s = r["scenarios"]
        print(
            f"| `{r['tool']}` | {r['runs']} | {r['median_ms']:.1f} ms | {r['p95_ms']:.1f} ms | "
            f"{r['true_positives']}/5 | {r['false_positives']}/2 | {'YES' if r['raw_secret_printed'] else 'NO'} | "
            f"{'HIT' if s['cursor_del_utf16'] else 'MISS'} | {'HIT' if s['codex_orphan_wal'] else 'MISS'} | "
            f"{'HIT' if s['opencode_persist_j'] else 'MISS'} | {'YES' if not s['placeholder'] else 'NO'} |"
        )

    if args.json_out:
        os.makedirs(os.path.dirname(os.path.abspath(args.json_out)), exist_ok=True)
        with open(args.json_out, "w", encoding="utf-8") as fh:
            json.dump({"runs": args.runs, "results": results}, fh, indent=2)
            fh.write("\n")

    if args.csv_out:
        os.makedirs(os.path.dirname(os.path.abspath(args.csv_out)), exist_ok=True)
        fields = [
            "tool", "runs", "median_ms", "p95_ms", "true_positives", "false_positives",
            "raw_secret_printed", *SCENARIO_KEYS,
        ]
        with open(args.csv_out, "w", newline="", encoding="utf-8") as cf:
            w = csv.DictWriter(cf, fieldnames=fields)
            w.writeheader()
            for r in results:
                row = {k: r[k] for k in fields if k in r}
                row.update(r["scenarios"])
                w.writerow(row)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
