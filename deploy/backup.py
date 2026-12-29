#!/usr/bin/env python3
"""Make a safe backup of AstraGate.

What it saves:
  - the database (your agents, rules, connections and activity log)
  - the master key, into a SEPARATE folder, because that key unlocks the
    stored credentials and must be kept apart from the database.

Usage:
  python3 deploy/backup.py                 # backs up ./data to ./backups/<date-time>
  python3 deploy/backup.py --out /mnt/bkp  # choose where backups go
Environment it respects: ASTRAGATE_DATA_DIR, ASTRAGATE_DATABASE_URL, ASTRAGATE_MASTER_KEY
"""
import argparse, os, sqlite3, subprocess, sys, datetime, shutil
from pathlib import Path

def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--data-dir", default=os.environ.get("ASTRAGATE_DATA_DIR", "./data"))
    ap.add_argument("--out", default="./backups")
    a = ap.parse_args()
    stamp = datetime.datetime.now().strftime("%Y%m%d-%H%M%S")
    out = Path(a.out) / f"astragate-{stamp}"
    out.mkdir(parents=True, exist_ok=True)
    db_url = os.environ.get("ASTRAGATE_DATABASE_URL", "")

    if db_url.startswith(("postgres://", "postgresql")):
        # Stronger database: use its own dump tool.
        dump = out / "database.sql"
        print(f"Backing up PostgreSQL database to {dump} ...")
        with open(dump, "wb") as fh:
            r = subprocess.run(["pg_dump", "--no-owner", db_url], stdout=fh)
        if r.returncode != 0:
            sys.exit("pg_dump failed. Is PostgreSQL reachable and pg_dump installed?")
    else:
        # Simple built-in database (SQLite): make a consistent copy even while running.
        src = Path(a.data_dir) / "astragate.db"
        if not src.exists():
            sys.exit(f"No database found at {src}")
        dst = out / "astragate.db"
        print(f"Backing up database {src} -> {dst} ...")
        con = sqlite3.connect(str(src)); bck = sqlite3.connect(str(dst))
        with bck:
            con.backup(bck)       # safe online copy
        bck.close(); con.close()

    # The master key, kept SEPARATELY on purpose.
    key_dir = out / "KEEP-THIS-SEPARATELY"
    key_dir.mkdir(exist_ok=True)
    key_val = os.environ.get("ASTRAGATE_MASTER_KEY", "")
    key_file = Path(a.data_dir) / "master.key"
    if key_val:
        (key_dir / "master.key").write_text(key_val)
    elif key_file.exists():
        shutil.copy2(key_file, key_dir / "master.key")
    (key_dir / "READ-ME-FIRST.txt").write_text(
        "This folder holds the MASTER KEY.\n"
        "Move it to a DIFFERENT, safe place than the database backup.\n"
        "Anyone with both the database and this key can read every stored credential.\n"
        "Without this key, a restored database cannot read its saved credentials.\n")
    print(f"\nDone. Backup folder: {out}")
    print("IMPORTANT: move the 'KEEP-THIS-SEPARATELY' folder somewhere apart from the database copy.")

if __name__ == "__main__":
    main()
