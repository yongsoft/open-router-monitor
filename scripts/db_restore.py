#!/usr/bin/env python3
"""Restore the RouterMonitor SQLite database from a backup file.

Stop the collector before restoring, for example:
    launchctl bootout gui/$(id -u)/com.routermonitor
Then run:
    python3 scripts/db_restore.py data/monitor.db.pre-optimization-YYYYmmdd-HHMMSS.bak
Restart the collector afterwards.
"""
from __future__ import annotations

import argparse
import fcntl
import os
import shutil
import sqlite3
import sys
from pathlib import Path

BASE = Path(__file__).resolve().parent.parent


def check_db(path: Path) -> tuple[bool, str]:
    try:
        con = sqlite3.connect(f"file:{path}?mode=ro", uri=True)
        try:
            res = con.execute("PRAGMA integrity_check").fetchone()
            ok = bool(res and res[0] == "ok")
            tables = con.execute(
                "SELECT COUNT(*) FROM sqlite_master WHERE type='table'"
            ).fetchone()[0]
            return ok, f"integrity={res[0] if res else '?'}, tables={tables}"
        finally:
            con.close()
    except Exception as exc:
        return False, str(exc)


def main() -> int:
    ap = argparse.ArgumentParser(description="Restore RouterMonitor database from backup")
    ap.add_argument("backup", help="path to a SQLite backup file")
    ap.add_argument("--data-dir", default=str(BASE / "data"), help="RouterMonitor data directory")
    args = ap.parse_args()

    data_dir = Path(args.data_dir).expanduser().resolve()
    backup = Path(args.backup).expanduser().resolve()
    target = data_dir / "monitor.db"
    if not backup.is_file():
        print(f"backup not found: {backup}", file=sys.stderr)
        return 2
    ok, detail = check_db(backup)
    if not ok:
        print(f"backup failed integrity check: {detail}", file=sys.stderr)
        return 3

    data_dir.mkdir(parents=True, exist_ok=True)
    lock_path = data_dir / "collector.lock"
    lock_file = open(lock_path, "w")
    try:
        try:
            fcntl.flock(lock_file.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            print("collector appears to be running; stop it before restoring", file=sys.stderr)
            return 4

        tmp = target.with_suffix(".db.restore-tmp")
        shutil.copy2(backup, tmp)
        for suffix in ("-wal", "-shm"):
            sidecar = Path(str(target) + suffix)
            if sidecar.exists():
                sidecar.unlink()
        os.replace(tmp, target)
        ok2, detail2 = check_db(target)
        if not ok2:
            print(f"restored database failed integrity check: {detail2}", file=sys.stderr)
            return 5
        print(f"restored {target} from {backup} ({detail2})")
        return 0
    finally:
        try:
            fcntl.flock(lock_file.fileno(), fcntl.LOCK_UN)
        except Exception:
            pass
        lock_file.close()


if __name__ == "__main__":
    raise SystemExit(main())
