#!/usr/bin/env python3
"""Honest side-by-side benchmark: plaintext grep vs `agentir leakcheck`.

Seeds a realistic multi-agent developer home containing:
  1. Claude Code .claude/settings.local.json allow-forever rule with secret
  2. Cursor state.vscdb (UTF-8) deleted row (DELETE, secure_delete=OFF)
  3. Cursor workspace state.vscdb (UTF-16LE) deleted row
  4. Codex thread_history_1.sqlite truncated to 0 bytes + orphan -wal
  5. OpenCode opencode.db with PRAGMA journal_mode=PERSIST zeroed -journal
  6. Placeholder fake key (must produce 0 false positives)
  7. Negative control DB (secure_delete=ON + VACUUM -> must NOT recover)
"""

from __future__ import annotations

import argparse
import json
import os
import shutil
import sqlite3
import subprocess
import tempfile
import time


def make_secrets():
    # High-entropy synthetic canaries (constructed dynamically, never real keys)
    return {
        "claude_allow": "sk-ant-api03-K9mN2pQ5rS8tV1wX4yZ7aB0cD3eF6gH9",
        "cursor_del_utf8": "sk-proj-M4nB7vC2xZ5lK8jH1gF4dS7aP0oI3uY6",
        "cursor_del_utf16": "gsk_Q7wE2rT5yU8iO1pA4sD7fG0hJ3kL6zX9cV",
        "codex_orphan_wal": "AKIA9Q8W7E6R5T4Y3U2I",
        "opencode_persist_j": "ghp_Z1x2C3v4B5n6M7a8S9d0F1g2H3j4K5l6Q7w8",
        "placeholder": "sk-proj-YOUR_API_KEY_EXAMPLE_000000000000",
        "vacuumed_ctrl": "sk-or-v1-a1B2c3D4e5F6g7H8i9J0k1L2m3N4o5P6q7R8s9T0",
    }


def seed_home(root: str, sec: dict[str, str]) -> None:
    # 1. Claude Code allow-forever rule + placeholder
    claude_dir = os.path.join(root, ".claude")
    os.makedirs(claude_dir, exist_ok=True)
    with open(os.path.join(claude_dir, "settings.local.json"), "w", encoding="utf-8") as f:
        json.dump(
            {
                "permissions": {
                    "allow": [
                        f'Bash(curl -H "x-api-key: {sec["claude_allow"]}" https://api.example.org)',
                        f'Bash(echo {sec["placeholder"]})',
                    ]
                }
            },
            f,
        )

    # 2. Cursor UTF-8 deleted row (no VACUUM)
    cur_global = os.path.join(root, ".config", "Cursor", "User", "globalStorage")
    os.makedirs(cur_global, exist_ok=True)
    db1 = os.path.join(cur_global, "state.vscdb")
    con = sqlite3.connect(db1)
    con.execute("PRAGMA secure_delete = OFF")
    con.execute("CREATE TABLE cursorDiskKV (key TEXT PRIMARY KEY, value TEXT)")
    con.execute(
        "INSERT INTO cursorDiskKV VALUES (?, ?)",
        ("bubbleId:deleted-1", json.dumps({"text": f"debug key {sec['cursor_del_utf8']}"})),
    )
    con.commit()
    con.execute("DELETE FROM cursorDiskKV")
    con.commit()
    con.close()

    # 3. Cursor UTF-16LE workspace DB deleted row
    cur_ws = os.path.join(root, ".config", "Cursor", "User", "workspaceStorage", "ws1")
    os.makedirs(cur_ws, exist_ok=True)
    db2 = os.path.join(cur_ws, "state.vscdb")
    con = sqlite3.connect(db2)
    con.execute("PRAGMA encoding = 'UTF-16le'")
    con.execute("PRAGMA secure_delete = OFF")
    con.execute("CREATE TABLE cursorDiskKV (key TEXT PRIMARY KEY, value TEXT)")
    con.execute(
        "INSERT INTO cursorDiskKV VALUES (?, ?)",
        ("bubbleId:utf16-1", f"groq token is {sec['cursor_del_utf16']}"),
    )
    con.commit()
    con.execute("DELETE FROM cursorDiskKV")
    con.commit()
    con.close()

    # 4. Codex 0-byte DB + orphan -wal
    codex_dir = os.path.join(root, ".codex")
    os.makedirs(codex_dir, exist_ok=True)
    db3 = os.path.join(codex_dir, "thread_history_1.sqlite")
    con = sqlite3.connect(db3)
    con.execute("PRAGMA journal_mode = WAL")
    con.execute("PRAGMA wal_autocheckpoint = 0")
    con.execute("CREATE TABLE threads (id TEXT, payload TEXT)")
    con.execute("INSERT INTO threads VALUES (?, ?)", ("thread-0001", f"AWS_ACCESS_KEY_ID={sec['codex_orphan_wal']}"))
    con.commit()
    wal_backup = db3 + ".wal.bak"
    shutil.copy2(db3 + "-wal", wal_backup)
    con.close()
    open(db3, "wb").close()
    shutil.move(wal_backup, db3 + "-wal")

    # 5. OpenCode PERSIST rollback journal
    oc_dir = os.path.join(root, ".local", "share", "opencode")
    os.makedirs(oc_dir, exist_ok=True)
    db4 = os.path.join(oc_dir, "opencode.db")
    con = sqlite3.connect(db4)
    con.execute("PRAGMA journal_mode = PERSIST")
    con.execute("PRAGMA secure_delete = OFF")
    con.execute("CREATE TABLE messages (id INTEGER PRIMARY KEY, body TEXT)")
    con.execute("INSERT INTO messages VALUES (1, ?)", (f"token={sec['opencode_persist_j']}",))
    con.commit()
    con.execute("UPDATE messages SET body='cleared' WHERE id=1")
    con.commit()
    con.close()

    # 6. Negative control: secure_delete=ON + VACUUM
    db5 = os.path.join(cur_ws, "clean.db")
    # Put under workspaceStorage/ws2/state.vscdb so leakcheck scans it
    cur_ws2 = os.path.join(root, ".config", "Cursor", "User", "workspaceStorage", "ws2")
    os.makedirs(cur_ws2, exist_ok=True)
    db5 = os.path.join(cur_ws2, "state.vscdb")
    con = sqlite3.connect(db5)
    con.execute("PRAGMA secure_delete = ON")
    con.execute("CREATE TABLE cursorDiskKV (key TEXT PRIMARY KEY, value TEXT)")
    con.execute("INSERT INTO cursorDiskKV VALUES ('k', ?)", (f"old {sec['vacuumed_ctrl']}",))
    con.commit()
    con.execute("DELETE FROM cursorDiskKV")
    con.commit()
    con.execute("VACUUM")
    con.close()


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--bin", required=True)
    args = ap.parse_args()

    sec = make_secrets()
    with tempfile.TemporaryDirectory() as tmp:
        seed_home(tmp, sec)

        # Plaintext grep -arEo (raw UTF-8/ASCII bytes only)
        t0 = time.monotonic()
        pat = r"(sk-ant-[A-Za-z0-9_-]{24,}|sk-proj-[A-Za-z0-9_-]{24,}|sk-or-v1-[A-Za-z0-9]{32,}|gsk_[A-Za-z0-9]{32,}|AKIA[0-9A-Z]{16}|ghp_[A-Za-z0-9]{30,})"
        gp = subprocess.run(["grep", "-arEo", pat, tmp], capture_output=True, text=True)
        grep_ms = (time.monotonic() - t0) * 1000
        grep_out = gp.stdout

        # agentir leakcheck
        t1 = time.monotonic()
        aproc = subprocess.run([args.bin, "leakcheck", "--root", tmp, "--format", "json"], capture_output=True, text=True)
        agent_ms = (time.monotonic() - t1) * 1000
        data = json.loads(aproc.stdout)
        fps = {k["fingerprint"] for k in data["keys"]}
        import hashlib

        def fp(val: str) -> str:
            return hashlib.sha256(val.encode()).hexdigest()[:12]

        # Ensure ZERO raw secrets leaked into stdout
        leaked_raw = [k for k, v in sec.items() if k != "placeholder" and v in aproc.stdout]

        print(f"grep_ms={grep_ms:.1f}  agentir_ms={agent_ms:.1f}  raw_leaked={leaked_raw}")
        print(f"agentir_unique={data['uniqueKeys']} deleted_only={data['deletedOnlyKeys']} vacuum_actions={len(data['vacuumPlan'])}")
        print()
        print("| Scenario | `grep -arEo` (raw bytes) | `agentir leakcheck` | Layer Reported |")
        print("|---|---:|---:|---|")
        for key in ["claude_allow", "cursor_del_utf8", "cursor_del_utf16", "codex_orphan_wal", "opencode_persist_j", "placeholder", "vacuumed_ctrl"]:
            val = sec[key]
            g_hit = "HIT" if val in grep_out else "MISS"
            a_hit = "HIT" if fp(val) in fps else "MISS"
            layers = ""
            for ks in data["keys"]:
                if ks["fingerprint"] == fp(val):
                    layers = ", ".join(ks["layers"])
            print(f"| `{key}` | {g_hit} | {a_hit} | `{layers or '-'}` |")
        assert not leaked_raw, f"RAW SECRET LEAKED: {leaked_raw}"
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
