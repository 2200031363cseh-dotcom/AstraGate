"""Tables and connections. Works on SQLite (one server) and PostgreSQL (many servers)."""
import json
import secrets
import time
from contextlib import contextmanager

import sqlalchemy as sa
from sqlalchemy import BigInteger, Boolean, Column, Float, Integer, String, Table, Text

meta = sa.MetaData()


def _t(name, *cols, **kw):
    return Table(name, meta, *cols, **kw)


def _id():
    return Column("id", String(40), primary_key=True)


def _org():
    return Column("org_id", String(40), nullable=False, index=True)


orgs = _t("orgs", _id(), Column("name", String(200), nullable=False),
          Column("kill_switch", Boolean, nullable=False, default=False),
          Column("settings", Text, nullable=False, default="{}"), Column("created", Float))
users = _t("users", _id(), _org(), Column("email", String(254), unique=True, nullable=False),
           Column("name", String(200)), Column("role", String(20), nullable=False),
           Column("pw_hash", String(200)), Column("totp_enc", Text), Column("totp_on", Boolean, default=False),
           Column("totp_last", BigInteger, default=0), Column("sso_sub", String(300)),
           Column("disabled", Boolean, default=False), Column("must_change", Boolean, default=False),
           Column("created", Float))
sessions = _t("sessions", Column("token_hash", String(64), primary_key=True),
              Column("user_id", String(40), index=True), Column("csrf", String(64)),
              Column("sso", Boolean, default=False), Column("created", Float), Column("last_seen", Float))
agents = _t("agents", _id(), _org(), Column("name", String(100), nullable=False),
            Column("tags", Text, default="[]"), Column("key_hash", String(64), unique=True),
            Column("status", String(20), nullable=False), Column("status_reason", String(300)),
            Column("rate", Integer, default=120), Column("created", Float), Column("last_seen", Float),
            sa.UniqueConstraint("org_id", "name"))
connections = _t("connections", _id(), _org(), Column("name", String(60), nullable=False),
                 Column("kind", String(10), nullable=False), Column("base_url", String(1000)),
                 Column("auth_header", String(100)), Column("secret_enc", Text),
                 Column("allow_private", Boolean, default=False), Column("redact", Text, default="[]"),
                 Column("timeout", Integer, default=30), Column("enabled", Boolean, default=True),
                 Column("version", Integer, default=1), Column("created", Float),
                 sa.UniqueConstraint("org_id", "name"))
rules = _t("rules", _id(), _org(), Column("name", String(200), nullable=False), Column("effect", String(10)),
           Column("agents", Text), Column("connection", String(60)), Column("action", String(300)),
           Column("conditions", Text, default="{}"), Column("approvals_needed", Integer, default=1),
           Column("enabled", Boolean, default=True), Column("created", Float))
approvals = _t("approvals", _id(), _org(), Column("agent_id", String(40), index=True),
               Column("connection", String(60)), Column("action", String(700)), Column("req_hash", String(64)),
               Column("preview_enc", Text), Column("found", Text, default="[]"), Column("rule_name", String(200)),
               Column("needed", Integer, default=1), Column("approved_by", Text, default="[]"),
               Column("status", String(12), index=True), Column("note", String(500)),
               Column("created", Float), Column("expires", Float), Column("decided", Float))
traps = _t("traps", _id(), _org(), Column("name", String(200)), Column("kind", String(20)),
           Column("value_enc", Text), Column("value_hash", String(64), unique=True),
           Column("on_read", String(12), default="alert"), Column("hits", Integer, default=0),
           Column("enabled", Boolean, default=True), Column("created", Float), Column("last_hit", Float))
alerts = _t("alerts", _id(), _org(), Column("severity", String(10)), Column("title", String(300)),
            Column("detail", Text), Column("created", Float, index=True), Column("ack_by", String(254)))
tool_pins = _t("tool_pins", Column("connection_id", String(40), primary_key=True),
               Column("tool", String(200), primary_key=True), _org(), Column("def_hash", String(64)),
               Column("new_hash", String(64)), Column("description", Text), Column("new_description", Text))
counters = _t("counters", Column("key", String(300), primary_key=True), Column("window", BigInteger, primary_key=True),
              Column("n", Integer, nullable=False), Column("expires", Float, index=True))
audit = _t("audit", Column("org_id", String(40), primary_key=True), Column("seq", BigInteger, primary_key=True, autoincrement=False),
           Column("ts", Float, nullable=False), Column("actor", String(300)), Column("event", String(60)),
           Column("decision", String(12)), Column("connection", String(60)), Column("action", String(700)),
           Column("detail", Text), Column("prev", String(64)), Column("mac", String(64)),
           sa.Index("ix_audit_actor", "org_id", "actor", "seq"))
audit_heads = _t("audit_heads", Column("org_id", String(40), primary_key=True), Column("seq", BigInteger),
                 Column("mac", String(64)))
kv = _t("kv", Column("k", String(100), primary_key=True), Column("v", Text))


def new_id(prefix):
    return f"{prefix}_{secrets.token_hex(10)}"


def rows(res):
    return [dict(r._mapping) for r in res]


def one(res):
    r = res.first()
    return dict(r._mapping) if r else None


class Database:
    def __init__(self, url, pool=20):
        self.sqlite = url.startswith("sqlite")
        if self.sqlite:
            self.engine = sa.create_engine(url, pool_size=pool, max_overflow=20, connect_args={"timeout": 30, "check_same_thread": False})

            @sa.event.listens_for(self.engine, "connect")
            def _c(dbapi, _):
                dbapi.isolation_level = None
                for p in ("journal_mode=WAL", "synchronous=FULL", "foreign_keys=ON", "busy_timeout=30000"):
                    dbapi.execute("PRAGMA " + p)

            @sa.event.listens_for(self.engine, "begin")
            def _b(conn):
                conn.exec_driver_sql("BEGIN IMMEDIATE" if conn.get_execution_options().get("ag_write") else "BEGIN")
        else:
            self.engine = sa.create_engine(url, pool_size=pool, max_overflow=20, pool_pre_ping=True, pool_recycle=1800)

    def create(self):
        with self.write() as c:
            if not self.sqlite:  # several servers may start together
                c.exec_driver_sql("SELECT pg_advisory_xact_lock(727274)")
            meta.create_all(c)
            # The database itself refuses to change or delete history.
            if self.sqlite:
                for op in ("UPDATE", "DELETE"):
                    c.exec_driver_sql(f"CREATE TRIGGER IF NOT EXISTS audit_no_{op.lower()} BEFORE {op} ON audit "
                                      "BEGIN SELECT RAISE(ABORT, 'the activity log is append-only'); END")
            else:
                c.exec_driver_sql("CREATE OR REPLACE FUNCTION audit_readonly() RETURNS trigger LANGUAGE plpgsql AS "
                                  "$$ BEGIN RAISE EXCEPTION 'the activity log is append-only'; END $$")
                c.exec_driver_sql("DROP TRIGGER IF EXISTS audit_ro ON audit")
                c.exec_driver_sql("CREATE TRIGGER audit_ro BEFORE UPDATE OR DELETE OR TRUNCATE ON audit "
                                  "FOR EACH STATEMENT EXECUTE FUNCTION audit_readonly()")

    @contextmanager
    def write(self, org_id=None):
        """Give the company when the change is logged. Everyone then takes the locks in the same order, so nobody deadlocks."""
        with self.engine.connect().execution_options(ag_write=True) as c:
            with c.begin():
                if org_id and not self.sqlite:
                    c.execute(sa.select(audit_heads.c.seq).where(audit_heads.c.org_id == org_id).with_for_update())
                yield c

    @contextmanager
    def read(self):
        with self.engine.connect() as c:
            with c.begin():
                yield c

    def insert_fn(self):
        from sqlalchemy.dialects import postgresql, sqlite
        return sqlite.insert if self.sqlite else postgresql.insert

    def count(self, c, key, seconds, by=1):
        """Add to a shared fixed-window counter and return the new total."""
        w = int(time.time() // seconds)
        ins = self.insert_fn()(counters).values(key=key, window=w, n=by, expires=(w + 2) * seconds)
        q = ins.on_conflict_do_update(index_elements=["key", "window"], set_={"n": counters.c.n + by}).returning(counters.c.n)
        return c.execute(q).scalar_one()

    def cleanup(self):
        now = time.time()
        with self.write() as c:
            c.execute(counters.delete().where(counters.c.expires < now))
            c.execute(sessions.delete().where(sessions.c.created < now - 86400))
            c.execute(approvals.update().where(approvals.c.status.in_(["pending", "approved"]), approvals.c.expires < now)
                      .values(status="expired"))


def loads(s, default=None):
    return json.loads(s) if s else default
