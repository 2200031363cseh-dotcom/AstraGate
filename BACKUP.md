# Backing up and restoring AstraGate

Two things must be saved, and kept in **separate** places:
1. the **database** (agents, connections, rules, and the activity log), and
2. the **master key** (it unlocks the stored credentials). Without it, a restored database
   cannot read its saved credentials.

## Make a backup
    python3 deploy/backup.py
This creates `backups/astragate-<date-time>/` containing the database copy and a
`KEEP-THIS-SEPARATELY/` folder with the master key. **Move that folder somewhere apart** from the
database copy (a different drive, vault, or secret store). For the simple built-in database the copy
is taken safely even while the server runs; for PostgreSQL it uses `pg_dump`.

Run it on a schedule (for example, a daily task) and keep several days of backups.

## Restore a backup
    python3 deploy/restore.py backups/astragate-<date-time>
Then start the server and confirm the log is intact:
    python -m astragate verify-log

## Tested
This backup-and-restore cycle has been tested end to end: create data → back up → wipe → restore →
`verify-log` passes with the identical signature. Practise it yourself once on a spare machine so
you trust it before you ever need it.
