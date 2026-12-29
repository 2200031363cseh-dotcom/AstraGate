#!/usr/bin/env python3
"""Restore AstraGate from a backup made by backup.py.

Usage:
  python3 deploy/restore.py ./backups/astragate-<date-time>
  python3 deploy/restore.py ./backups/astragate-<date-time> --data-dir ./data
The master key is restored from the backup's KEEP-THIS-SEPARATELY folder if present,
or you can place it yourself before starting the server.
"""
import argparse, os, sqlite3, subprocess, sys, shutil
from pathlib import Path

def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("backup")
    ap.add_argument("--data-dir", default=os.environ.get("ASTRAGATE_DATA_DIR", "./data"))
    a = ap.parse_args()
    b = Path(a.backup)
    if not b.exists():
        sys.exit(f"No backup folder at {b}")
    data = Path(a.data_dir); data.mkdir(parents=True, exist_ok=True)
    db_url = os.environ.get("ASTRAGATE_DATABASE_URL", "")

    sql = b / "database.sql"
    sqlite_db = b / "astragate.db"
    if sql.exists() and db_url.startswith(("postgres://", "postgresql")):
        print(f"Restoring PostgreSQL database from {sql} ...")
        with open(sql, "rb") as fh:
            r = subprocess.run(["psql", db_url], stdin=fh)
        if r.returncode != 0:
            sys.exit("psql restore failed.")
    elif sqlite_db.exists():
        dst = data / "astragate.db"
        print(f"Restoring database {sqlite_db} -> {dst} ...")
        con = sqlite3.connect(str(sqlite_db)); out = sqlite3.connect(str(dst))
        with out:
            con.backup(out)
        out.close(); con.close()
    else:
        sys.exit("Backup has no database.sql or astragate.db")

    key = b / "KEEP-THIS-SEPARATELY" / "master.key"
    if key.exists() and not os.environ.get("ASTRAGATE_MASTER_KEY"):
        shutil.copy2(key, data / "master.key")
        os.chmod(data / "master.key", 0o600)
        print("Restored the master key into the data folder.")
    print("\nDone. Start the server and run:  python -m astragate verify-log")

if __name__ == "__main__":
    main()
