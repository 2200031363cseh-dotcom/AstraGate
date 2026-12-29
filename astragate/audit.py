"""Tamper-evident activity log: every entry is signed together with the one before it."""
import json
import os
import threading
import time

import sqlalchemy as sa

from . import db as d

GENESIS = "0" * 64
_stream_lock = threading.Lock()


def _payload(r):
    return json.dumps([r["org_id"], r["seq"], repr(float(r["ts"])), r["actor"], r["event"], r["decision"], r["connection"],
                       r["action"], r["detail"], r["prev"]], ensure_ascii=True, separators=(",", ":"))


class Audit:
    def __init__(self, database, crypto, stream=""):
        self.db, self.crypto, self.stream = database, crypto, stream

    def write(self, c, org_id, actor, event, decision=None, connection=None, action=None, **detail):
        """Must run inside the same transaction as the change it records."""
        h = d.audit_heads
        q = sa.select(h).where(h.c.org_id == org_id)
        head = d.one(c.execute(q if self.db.sqlite else q.with_for_update()))
        if head is None:
            raise RuntimeError("activity log head is missing")
        r = dict(org_id=org_id, seq=head["seq"] + 1, ts=round(time.time(), 3), actor=(actor or "")[:300], event=event,
                 decision=decision, connection=connection, action=(action or "")[:700] or None,
                 detail=json.dumps(detail, sort_keys=True, default=str), prev=head["mac"])
        r["mac"] = self.crypto.audit_mac(_payload(r))
        c.execute(d.audit.insert().values(**r))
        c.execute(h.update().where(h.c.org_id == org_id).values(seq=r["seq"], mac=r["mac"]))
        if self.stream:  # a copy outside the database, for a SIEM or write-once storage
            line = json.dumps(r) + "\n"
            with _stream_lock:
                if self.stream == "-":
                    print(line, end="", flush=True)
                else:
                    with open(os.open(self.stream, os.O_WRONLY | os.O_CREAT | os.O_APPEND, 0o600), "a") as f:
                        f.write(line)
        return r["seq"]

    def start_chain(self, c, org_id):
        c.execute(d.audit_heads.insert().values(org_id=org_id, seq=0, mac=GENESIS))

    def verify(self, org_id, checkpoint=None):
        """Re-check the whole chain. `checkpoint` is an earlier {seq, mac} kept outside the system."""
        prev, seq, seen = GENESIS, 0, checkpoint is None
        with self.db.read() as c:
            head = d.one(c.execute(sa.select(d.audit_heads).where(d.audit_heads.c.org_id == org_id)))
            while True:
                batch = d.rows(c.execute(sa.select(d.audit).where(d.audit.c.org_id == org_id, d.audit.c.seq > seq,
                                                                 d.audit.c.seq <= head["seq"])
                                         .order_by(d.audit.c.seq).limit(2000)))
                if not batch:
                    break
                for r in batch:
                    if r["seq"] != seq + 1 or r["prev"] != prev or r["mac"] != self.crypto.audit_mac(_payload(r)):
                        return {"ok": False, "entries": seq, "problem_at": seq + 1,
                                "message": f"Entry {seq + 1} was changed or removed."}
                    prev, seq = r["mac"], r["seq"]
                    if checkpoint and checkpoint.get("seq") == seq:
                        if checkpoint.get("mac") != prev:
                            return {"ok": False, "entries": seq, "problem_at": seq,
                                    "message": "The log doesn't match your saved checkpoint."}
                        seen = True
        if head["seq"] != seq or head["mac"] != prev or not seen:
            return {"ok": False, "entries": seq, "problem_at": seq + 1, "message": "Entries are missing from the end of the log."}
        return {"ok": True, "entries": seq, "checkpoint": {"seq": seq, "mac": prev}, "message": "Every entry is intact."}
