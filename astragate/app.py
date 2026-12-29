"""Web server: agent endpoints, sign-in, admin API and dashboard."""
import asyncio
import base64
import hashlib
import hmac
import json
import logging
import re
import secrets
import threading
import time
from pathlib import Path
from typing import Any, Literal, Optional
from urllib.parse import urlencode

import jwt
import sqlalchemy as sa
from fastapi import Depends, FastAPI, Query, Request
from fastapi.exceptions import RequestValidationError
from fastapi.responses import FileResponse, JSONResponse, PlainTextResponse, RedirectResponse, Response, StreamingResponse
from pydantic import BaseModel, ConfigDict, Field, model_validator
from starlette.middleware.trustedhost import TrustedHostMiddleware

from . import __version__, crypto as cr, db as d, detect, policy
from .audit import Audit
from .config import Settings
from .gateway import DEFAULTS, Gateway, Stop, parse_agent, parse_rule
from .net import Net, url_problem

log = logging.getLogger("astragate")
logging.getLogger("httpx").setLevel(logging.WARNING)  # it would write full addresses, which can hold secrets
UI = Path(__file__).parent / "ui"
IDLE, LIFE = 30 * 60, 12 * 3600
RANK = {"auditor": 0, "approver": 1, "admin": 2, "owner": 3}
EMAIL = re.compile(r"[^@\s<>\"',;]{1,64}@[A-Za-z0-9.-]{1,180}\.[A-Za-z0-9-]{2,}")
CSP = ("default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self' data:; connect-src 'self'; font-src 'self'; "
       "form-action 'self'; frame-ancestors 'none'; base-uri 'none'")


def clean_text(v):
    if isinstance(v, str):
        if "\x00" in v or any(0xD800 <= ord(ch) < 0xE000 for ch in v):
            raise ValueError("The text has characters that can't be saved")
    elif isinstance(v, dict):
        for k, x in v.items():
            clean_text(k), clean_text(x)
    elif isinstance(v, list):
        for x in v:
            clean_text(x)
    return v


class In(BaseModel):
    model_config = ConfigDict(extra="forbid", str_strip_whitespace=True)

    @model_validator(mode="before")
    @classmethod
    def _clean(cls, v):
        if detect.too_deep(v, 20):
            raise ValueError("The request is nested too deeply")
        return clean_text(v)


class SetupIn(In):
    token: str
    company: str = Field(min_length=1, max_length=200)
    name: str = Field(min_length=1, max_length=200)
    email: str
    password: str


class LoginIn(In):
    email: str = Field(max_length=254)
    password: str = Field(max_length=256)
    code: str = Field("", max_length=12)


class PasswordIn(In):
    current: str = Field(max_length=256)
    new: str = Field(max_length=256)


class CodeIn(In):
    code: str = Field(max_length=12)
    password: str = Field("", max_length=256)


class AgentIn(In):
    name: str = Field(pattern=r"^[A-Za-z0-9][A-Za-z0-9 ._-]{0,99}$")
    tags: list[str] = Field([], max_length=20)
    rate: int = Field(120, ge=1, le=100000)


class StatusIn(In):
    status: Literal["active", "suspended"]


class ConnIn(In):
    name: str = Field(pattern=r"^[a-z0-9][a-z0-9-]{0,59}$")
    kind: Literal["http", "mcp", "custom"]
    base_url: str = Field("", max_length=1000)
    auth_header: str = Field("Authorization", pattern=r"^[A-Za-z0-9-]{1,100}$")
    secret: Optional[str] = Field(None, max_length=8000)  # None keeps the saved one, "" removes it
    allow_private: bool = False
    redact: list[str] = []
    timeout: int = Field(30, ge=1, le=300)
    enabled: bool = True


class RuleIn(In):
    name: str = Field(min_length=1, max_length=200)
    effect: str
    agents: list[str] = Field(["*"], max_length=50)
    connection: str = "*"
    action: str = "**"
    conditions: dict[str, Any] = {}
    approvals_needed: int = 1
    enabled: bool = True


class RuleTestIn(In):
    agent_id: str
    connection: str
    action: str = Field(max_length=600)
    body: Any = None


class SeenIn(In):
    seen: str = Field(max_length=64)


class DecisionIn(In):
    approve: bool
    note: str = Field("", max_length=500)


class TrapIn(In):
    name: str = Field(min_length=1, max_length=200)
    kind: Literal["api_key", "password", "email", "record", "link", "custom"]
    value: str = Field("", max_length=500)
    on_read: Literal["alert", "lock"] = "alert"


class UserIn(In):
    email: str
    name: str = Field(min_length=1, max_length=200)
    role: Literal["owner", "admin", "approver", "auditor"]


class UserEdit(In):
    role: Optional[Literal["owner", "admin", "approver", "auditor"]] = None
    disabled: Optional[bool] = None
    reset: bool = False


class KillIn(In):
    on: bool


class SSOIn(In):
    issuer: str = Field(max_length=500)
    client_id: str = Field(max_length=300)
    client_secret: str = Field("", max_length=1000)


class SettingsIn(In):
    sso_only: Optional[bool] = None
    injection: Optional[Literal["off", "alert", "block"]] = None
    approval_minutes: Optional[int] = Field(None, ge=1, le=10080)
    deny_limit: Optional[int] = Field(None, ge=3, le=10000)
    require_mfa: Optional[bool] = None
    webhook: Optional[str] = Field(None, max_length=1000)
    sso: Optional[SSOIn] = None
    remove_sso: bool = False


class CheckpointIn(In):
    seq: Optional[int] = Field(None, ge=0, le=2 ** 60)
    mac: Optional[str] = None


class BodyLimit:
    """Refuses oversized bodies while they arrive, whatever length the sender claimed."""

    def __init__(self, app, limit):
        self.app, self.limit = app, limit

    async def __call__(self, scope, receive, send):
        if scope["type"] != "http":
            return await self.app(scope, receive, send)
        parts, size, end = [], 0, time.monotonic() + 60
        while True:
            try:  # senders that drip a body slowly don't get to hold a connection
                m = await asyncio.wait_for(receive(), max(0.1, end - time.monotonic()))
            except asyncio.TimeoutError:
                return await JSONResponse({"error": {"code": "too_slow", "message": "The request body took too long to arrive."}}, 408, {"connection": "close"})(scope, receive, send)
            if m["type"] == "http.disconnect":  # nobody is listening any more
                return await JSONResponse({"error": {"code": "gone", "message": "The sender hung up."}}, 400)(scope, receive, send)
            size += len(m.get("body", b""))
            if size > self.limit:
                return await JSONResponse({"error": {"code": "too_large", "message": "The request body is too large."}}, 413)(scope, receive, send)
            parts.append(m.get("body", b""))
            if not m.get("more_body"):
                break
        sent = False

        async def replay():
            nonlocal sent
            if not sent:
                sent = True
                return {"type": "http.request", "body": b"".join(parts), "more_body": False}
            return await receive()
        await self.app(scope, replay, send)


def create_app(settings: Settings = None) -> FastAPI:
    s = (settings or Settings.from_env()).resolve()
    db = d.Database(s.database_url, s.db_pool)
    db.create()
    crypto = cr.Crypto(s.master_key)
    audit = Audit(db, crypto, s.audit_stream)
    net = Net(s.allow_private_networks)
    gw = Gateway(db, crypto, audit, net, s)

    # A wrong key must fail at start, not quietly break the log and saved passwords.
    with db.write() as c:
        probe = c.execute(sa.select(d.kv.c.v).where(d.kv.c.k == "key_check")).scalar()
        if probe is None:
            c.execute(db.insert_fn()(d.kv).values(k="key_check", v=crypto.lookup("key_check")).on_conflict_do_nothing())
        elif not hmac.compare_digest(probe, crypto.lookup("key_check")):
            raise SystemExit("ASTRAGATE_MASTER_KEY doesn't match this database. Use the key it was created with.")
        has_org = c.execute(sa.select(d.orgs.c.id).limit(1)).scalar()
        setup_token = c.execute(sa.select(d.kv.c.v).where(d.kv.c.k == "setup_token")).scalar()
        if not has_org and not setup_token:
            c.execute(db.insert_fn()(d.kv).values(k="setup_token", v=secrets.token_urlsafe(18)).on_conflict_do_nothing())
            setup_token = c.execute(sa.select(d.kv.c.v).where(d.kv.c.k == "setup_token")).scalar()
    if not has_org:
        print(f"\n  AstraGate is ready to set up. Open the dashboard and enter this setup code:\n\n      {setup_token}\n", flush=True)

    app = FastAPI(title="AstraGate", version=__version__, docs_url=None, redoc_url=None, openapi_url=None, redirect_slashes=False)
    app.state.gw, app.state.db, app.state.crypto, app.state.audit, app.state.setup_token = gw, db, crypto, audit, setup_token
    app.add_middleware(BodyLimit, limit=s.max_body)
    if s.allowed_hosts != ["*"]:
        app.add_middleware(TrustedHostMiddleware, allowed_hosts=s.allowed_hosts)
    COOKIE = "ag_session" if s.insecure_http else "__Host-ag_session"
    SSO_COOKIE = "ag_sso" if s.insecure_http else "__Host-ag_sso"

    @app.on_event("startup")
    async def _start():
        def janitor():
            while True:
                time.sleep(600)
                try:
                    db.cleanup()
                except Exception:
                    log.exception("cleanup failed")
        threading.Thread(target=janitor, daemon=True).start()

    @app.middleware("http")
    async def _headers(request, call_next):
        if re.search(rb"%00", request.scope.get("raw_path", b"") + b"?" + request.scope["query_string"]):
            r = JSONResponse({"error": {"code": "invalid", "message": "The address has a null byte in it."}}, 400)
        elif (request.url.path.startswith("/api/") and not request.url.path.startswith("/api/sso/")
              and request.headers.get("sec-fetch-site", "") in ("cross-site", "same-site")):
            r = JSONResponse({"error": {"code": "other_site", "message": "Another website sent this request, so it was refused."}}, 403)
        else:
            r = await call_next(request)
        gate = request.url.path.startswith(("/gw/", "/mcp/", "/v1/"))
        r.headers["content-security-policy"] = "default-src 'none'; sandbox" if gate else CSP
        r.headers["x-content-type-options"] = "nosniff"
        r.headers["referrer-policy"] = "no-referrer"
        r.headers["x-frame-options"] = "DENY"
        r.headers["cross-origin-resource-policy"] = "same-origin"
        r.headers["cross-origin-opener-policy"] = "same-origin"
        r.headers["permissions-policy"] = "camera=(), microphone=(), geolocation=()"
        r.headers["cache-control"] = "no-store" if not request.url.path.startswith("/ui/") else "no-cache"
        if not s.insecure_http:
            r.headers["strict-transport-security"] = "max-age=31536000"
        return r

    @app.exception_handler(Stop)
    async def _stop(_, e):
        return JSONResponse(e.body(), e.status, {"x-astragate": e.code})  # systems behind the gate can't set this header

    @app.exception_handler(RequestValidationError)
    async def _invalid(_, e):
        f = e.errors()[0]
        where = ".".join(str(x) for x in f["loc"][1:])
        return JSONResponse({"error": {"code": "invalid", "message": f"{where}: {f['msg']}" if where else "The request isn't valid."}}, 422)

    @app.exception_handler(sa.exc.IntegrityError)
    async def _dup(_, e):
        return JSONResponse({"error": {"code": "exists", "message": "That name or value is already in use."}}, 409)

    @app.exception_handler(Exception)
    async def _crash(_, e):
        log.error("unexpected error", exc_info=e)
        return JSONResponse({"error": {"code": "internal", "message": "Something went wrong. Nothing was let through."}}, 500)

    # ---------- agents

    def bearer(request):
        h = request.headers.get("authorization", "")
        return h[7:].strip() if h[:7].lower() == "bearer " else ""

    # Agents have their own workers, so slow systems or a busy agent can't freeze the dashboard or the emergency stop.
    lanes, running = {}, {}

    async def agent_lane(f, key, *a):
        import anyio
        lane = lanes.setdefault("agents", anyio.CapacityLimiter(s.threads))
        who = crypto.lookup("lane:" + key)
        if running.get(who, 0) >= max(4, s.threads // 5):
            raise Stop(429, "too_many_at_once", "This agent has too many requests running at the same time.")
        running[who] = running.get(who, 0) + 1
        try:
            return await anyio.to_thread.run_sync(lambda: f(key, *a), limiter=lane)
        finally:
            running[who] -= 1
            if not running[who]:
                del running[who]

    @app.api_route("/gw/{conn}/{path:path}", methods=["GET", "HEAD", "POST", "PUT", "PATCH", "DELETE"])
    async def gateway_http(conn: str, request: Request):
        raw = request.scope.get("raw_path", b"").decode("latin-1").split("?")[0]
        prefix = f"/gw/{conn}"
        if not re.fullmatch(r"[a-z0-9-]+", conn) or not raw.startswith(prefix + "/"):
            raise Stop(400, "bad_path", "The path isn't in a plain form.")
        body = await request.body()
        st, h, out = await agent_lane(gw.http, bearer(request), conn, request.method, raw[len(prefix):],
                                             request.scope["query_string"].decode("latin-1"), dict(request.headers), body)
        return Response(b"" if request.method == "HEAD" else out, st, h)

    @app.post("/mcp/{conn}")
    async def gateway_mcp(conn: str, request: Request):
        body = await request.body()
        st, h, out = await agent_lane(gw.mcp, bearer(request), conn, dict(request.headers), body)
        return Response(out, st, h)

    @app.post("/v1/check")
    async def v1_check(request: Request):
        try:
            m = detect.strict_json(await request.body())
            conn, action, params = m["connection"], m["action"], m.get("params", {})
            ok = isinstance(conn, str) and isinstance(action, str) and 0 < len(action) <= 600 and action.isprintable()
        except (detect.BadJSON, KeyError, TypeError, AttributeError):
            ok = False
        if not ok:
            raise Stop(400, "bad_message", "Send JSON with connection, action and params.")
        return await agent_lane(gw.check, bearer(request), conn, action, params)

    @app.get("/v1/approvals/{aid}")
    def v1_approval(aid: str, request: Request):
        return gw.approval_status(bearer(request), aid)

    @app.get("/v1/whoami")
    def v1_whoami(request: Request):
        x = gw.load(bearer(request), None)
        return {"agent": x["agent"]["name"], "company": x["org"]["name"], "status": x["agent"]["status"]}

    @app.get("/t/{token}")
    def trap_link(token: str, request: Request):
        ip = request.client.host if request.client else "unknown"
        gw.trap_by_value(token[:200], f"The trap link was opened from {ip} with {request.headers.get('user-agent', 'no browser name')[:200]}.")
        return PlainTextResponse("Not found", 404)

    # ---------- sign-in

    def ip_of(request):
        return request.client.host if request.client else "unknown"

    def throttle(*limits):
        with db.write() as c:
            for key, seconds, most in limits:
                if db.count(c, key, seconds) > most:
                    raise Stop(429, "slow_down", "Too many tries. Wait a few minutes and try again.")

    def start_session(c, resp, user, sso=False):
        tok = secrets.token_urlsafe(32)
        now = time.time()
        c.execute(d.sessions.insert().values(token_hash=crypto.lookup("session:" + tok), user_id=user["id"], csrf=secrets.token_urlsafe(24),
                                             sso=sso, created=now, last_seen=now))
        resp.set_cookie(COOKIE, tok, httponly=True, secure=not s.insecure_http, samesite="strict", path="/", max_age=LIFE)

    def only_sso(org):
        cfg = gw.org_settings(org)
        return bool(cfg["sso"] and cfg["sso_only"])

    def temporary(c, uid):
        """Note when a temporary password was made. It works for 7 days."""
        now = str(time.time())
        c.execute(db.insert_fn()(d.kv).values(k="temp:" + uid, v=now).on_conflict_do_update(index_elements=["k"], set_={"v": now}))
    app.state.temporary = temporary

    def session(request: Request):
        tok = request.cookies.get(COOKIE)
        now = time.time()
        with db.read() as c:
            row = d.one(c.execute(sa.select(d.sessions).where(d.sessions.c.token_hash == crypto.lookup("session:" + tok)))) if tok else None
            u = d.one(c.execute(sa.select(d.users).where(d.users.c.id == row["user_id"]))) if row else None
            org = d.one(c.execute(sa.select(d.orgs).where(d.orgs.c.id == u["org_id"]))) if u else None
        if not u or u["disabled"] or row["created"] < now - LIFE or row["last_seen"] < now - IDLE:
            raise Stop(401, "signed_out", "Please sign in.")
        if only_sso(org) and not row["sso"] and u["role"] != "owner":
            raise Stop(401, "signed_out", "Please sign in with your company account.")
        if request.method != "GET" and not hmac.compare_digest(request.headers.get("x-csrf", "").encode(), row["csrf"].encode()):
            raise Stop(403, "csrf", "This page is out of date. Reload it and try again.")
        if row["last_seen"] < now - 60 and request.headers.get("x-background") != "1":
            with db.write() as c:
                c.execute(d.sessions.update().where(d.sessions.c.token_hash == row["token_hash"]).values(last_seen=now))
        cfg = gw.org_settings(org)
        todo = "password" if u["must_change"] else "mfa" if cfg["require_mfa"] and not u["totp_on"] and not row["sso"] else None
        return {"user": u, "org": org, "cfg": cfg, "session": row, "todo": todo, "ip": ip_of(request)}

    def role(minimum):
        def dep(me=Depends(session)):
            if me["todo"]:
                raise Stop(403, "finish_setup", "Finish securing your account first.")
            if RANK[me["user"]["role"]] < RANK[minimum]:
                raise Stop(403, "not_allowed", f"This needs the {minimum} role.")
            return me
        return dep

    ANY, APPROVER, ADMIN, OWNER = (Depends(role(r)) for r in ("auditor", "approver", "admin", "owner"))

    def note(c, me, event, action=None, **k):
        audit.write(c, me["org"]["id"], "user:" + me["user"]["email"], event, action=action, ip=me["ip"], **k)

    def email_ok(e):
        e = e.strip().lower()
        if len(e) > 254 or not EMAIL.fullmatch(e):
            raise Stop(422, "invalid", "Enter a valid email address.")
        return e

    @app.get("/api/state")
    def state():
        with db.read() as c:
            return {"setup": c.execute(sa.select(d.orgs.c.id).limit(1)).scalar() is None, "version": __version__}

    @app.post("/api/setup")
    def setup(b: SetupIn, request: Request):
        throttle((f"setup:{ip_of(request)}", 600, 10))
        email = email_ok(b.email)
        if (p := cr.password_problem(b.password, email)):
            raise Stop(422, "weak_password", p)
        h = cr.hash_password(b.password)
        resp = JSONResponse({"ok": True})
        with db.write() as c:
            # Deleting the code first means two people can't both use it.
            want = c.execute(sa.select(d.kv.c.v).where(d.kv.c.k == "setup_token")).scalar()
            if not want or not hmac.compare_digest(want.encode(), b.token.encode()):
                raise Stop(403, "bad_setup_code", "That setup code isn't right. It's shown where the server was started.")
            if c.execute(d.kv.delete().where(d.kv.c.k == "setup_token")).rowcount != 1:
                raise Stop(409, "done", "Setup is already finished.")
            org, u = make_org(c, b.company, b.name, email, h)
            start_session(c, resp, u)
        return resp

    def make_org(c, company, name, email, pw_hash, must_change=False):
        now = time.time()
        org = dict(id=d.new_id("org"), name=company, kill_switch=False, settings="{}", created=now)
        u = dict(id=d.new_id("usr"), org_id=org["id"], email=email, name=name, role="owner", pw_hash=pw_hash, totp_on=False,
                 totp_last=0, disabled=False, must_change=must_change, created=now)
        c.execute(d.orgs.insert().values(**org))
        c.execute(d.users.insert().values(**u))
        audit.start_chain(c, org["id"])
        audit.write(c, org["id"], "user:" + email, "company.created", action=company)
        return org, u
    app.state.make_org = make_org

    @app.post("/api/login")
    def login(b: LoginIn, request: Request):
        ip, email = ip_of(request), b.email.lower()
        throttle((f"login-ip:{ip}", 600, 40), (f"login-pair:{email}:{ip}", 900, 8))
        familiar = crypto.lookup(f"familiar:{email}:{ip}")
        with db.read() as c:  # strangers guessing passwords can't lock out someone at their usual place
            known = c.execute(sa.select(d.kv.c.v).where(d.kv.c.k == familiar)).scalar()
        if not known or float(known) < time.time() - 30 * 86400:
            throttle((f"login-mail:{email}", 900, 40))
        with db.read() as c:
            u = d.one(c.execute(sa.select(d.users).where(d.users.c.email == email)))
        good = cr.check_password(b.password, (u or {}).get("pw_hash") or cr.DUMMY_HASH)
        wrong = Stop(401, "wrong_login", "That email, password or code isn't right.")
        if not u or not u["pw_hash"] or not good or u["disabled"]:
            for v in (email, b.password):
                if len(detect.squash(v)) >= 8:
                    gw.trap_by_value(v, f"Someone tried to sign in to AstraGate with it from {ip}.")
            if u:
                with db.write() as c:
                    audit.write(c, u["org_id"], "user:" + email, "login.failed", ip=ip)
            raise wrong
        with db.read() as c:
            org = d.one(c.execute(sa.select(d.orgs).where(d.orgs.c.id == u["org_id"])))
            given = c.execute(sa.select(d.kv.c.v).where(d.kv.c.k == "temp:" + u["id"])).scalar()
        if (only_sso(org) and u["role"] != "owner") or (u["must_change"] and float(given or u["created"]) < time.time() - 7 * 86400):
            raise wrong
        resp = JSONResponse({"ok": True})
        with db.write(u["org_id"]) as c:
            if u["totp_on"]:
                if not b.code:
                    raise Stop(401, "code_needed", "Enter the 6-digit code from your authenticator app.")
                w = int(time.time() // 3600)
                if (c.execute(sa.select(d.counters.c.n).where(d.counters.c.key == "code-miss:" + u["id"], d.counters.c.window == w)).scalar() or 0) >= 10:
                    raise Stop(429, "slow_down", "Too many wrong codes. Wait an hour, or ask an owner to reset your sign-in.")
                step = cr.check_totp(crypto.decrypt(u["totp_enc"], "totp:" + u["id"]), b.code, u["totp_last"])
                used = step and c.execute(d.users.update().where(d.users.c.id == u["id"], d.users.c.totp_last < step).values(totp_last=step)).rowcount
            else:
                used = True
            if used:
                start_session(c, resp, u)
                c.execute(db.insert_fn()(d.kv).values(k=familiar, v=str(time.time())).on_conflict_do_update(index_elements=["k"], set_={"v": str(time.time())}))
                audit.write(c, u["org_id"], "user:" + email, "login", ip=ip)
            else:
                misses = db.count(c, "code-miss:" + u["id"], 3600)
                audit.write(c, u["org_id"], "user:" + email, "login.wrong_code", ip=ip)
                if misses == 5:
                    gw.alert(c, org, "high", "Wrong sign-in codes for " + email, "Someone knows this person's password but not the 6-digit code. Change the password if it wasn't them.")
        if not used:
            raise wrong
        return resp

    @app.post("/api/logout")
    def logout(me=Depends(session)):
        with db.write() as c:
            c.execute(d.sessions.delete().where(d.sessions.c.token_hash == me["session"]["token_hash"]))
        r = JSONResponse({"ok": True})
        r.delete_cookie(COOKIE, path="/", secure=not s.insecure_http, httponly=True, samesite="strict")
        return r

    @app.get("/api/me")
    def whoami(me=Depends(session)):
        u, o = me["user"], me["org"]
        return {"email": u["email"], "name": u["name"], "role": u["role"], "mfa": bool(u["totp_on"]), "has_password": bool(u["pw_hash"]),
                "company": o["name"], "kill_switch": o["kill_switch"], "csrf": me["session"]["csrf"], "todo": me["todo"],
                "public_url": s.public_url, "detectors": {k: v[0] for k, v in detect.DETECTORS.items()}, "private_ok": s.allow_private_networks}

    def confirm_password(me, pw):
        throttle((f"confirm:{me['user']['id']}", 900, 10))
        if me["user"]["pw_hash"] and not cr.check_password(pw, me["user"]["pw_hash"]):
            raise Stop(403, "wrong_password", "That password isn't right.")

    @app.post("/api/me/password")
    def change_password(b: PasswordIn, me=Depends(session)):
        if not me["user"]["pw_hash"]:
            raise Stop(400, "sso", "You sign in through your company account.")
        confirm_password(me, b.current)
        if (p := cr.password_problem(b.new, me["user"]["email"])) or b.new == b.current:
            raise Stop(422, "weak_password", p or "Choose a different password.")
        with db.write(me["org"]["id"]) as c:
            c.execute(d.users.update().where(d.users.c.id == me["user"]["id"]).values(pw_hash=cr.hash_password(b.new), must_change=False))
            c.execute(d.sessions.delete().where(d.sessions.c.user_id == me["user"]["id"], d.sessions.c.token_hash != me["session"]["token_hash"]))
            note(c, me, "password.changed")
        return {"ok": True}

    @app.post("/api/me/mfa/start")
    def mfa_start(me=Depends(session)):
        if me["user"]["totp_on"]:
            raise Stop(400, "already_on", "Two-step sign-in is already on.")
        sec = cr.new_totp_secret()
        with db.write(me["org"]["id"]) as c:
            c.execute(d.users.update().where(d.users.c.id == me["user"]["id"]).values(totp_enc=crypto.encrypt(sec, "totp:" + me["user"]["id"])))
        return {"secret": sec, "uri": f"otpauth://totp/AstraGate:{me['user']['email']}?secret={sec}&issuer=AstraGate"}

    @app.post("/api/me/mfa/confirm")
    def mfa_confirm(b: CodeIn, me=Depends(session)):
        throttle((f"mfa:{me['user']['id']}", 900, 10))
        confirm_password(me, b.password)
        u = me["user"]
        if u["totp_on"] or not u["totp_enc"]:
            raise Stop(400, "not_started", "Start two-step sign-in first.")
        step = cr.check_totp(crypto.decrypt(u["totp_enc"], "totp:" + u["id"]), b.code, 0)
        if not step:
            raise Stop(422, "wrong_code", "That code isn't right. Check your phone's clock and try the next one.")
        with db.write(me["org"]["id"]) as c:
            c.execute(d.users.update().where(d.users.c.id == u["id"]).values(totp_on=True, totp_last=step))
            note(c, me, "mfa.on")
        return {"ok": True}

    @app.post("/api/me/mfa/off")
    def mfa_off(b: CodeIn, me=ANY):
        confirm_password(me, b.password)
        u = me["user"]
        if not u["totp_on"] or not cr.check_totp(crypto.decrypt(u["totp_enc"], "totp:" + u["id"]), b.code, u["totp_last"]):
            raise Stop(422, "wrong_code", "That code isn't right.")
        with db.write(me["org"]["id"]) as c:
            c.execute(d.users.update().where(d.users.c.id == u["id"]).values(totp_on=False, totp_enc=None))
            note(c, me, "mfa.off")
        return {"ok": True}

    # ---------- company sign-in (OpenID Connect: Microsoft Entra, Google Workspace, Okta and others)

    def oidc(cfg):
        st, _, raw = net.fetch("GET", cfg["issuer"].rstrip("/") + "/.well-known/openid-configuration", timeout=10, allow_private=True, max_bytes=1 << 20)
        doc = json.loads(raw) if st == 200 else {}
        if doc.get("issuer") != cfg["issuer"] or any(not doc.get(k, "").startswith("http://" if s.insecure_http and doc.get(k, "").startswith("http://") else "https://")
                                                      for k in ("authorization_endpoint", "token_endpoint", "jwks_uri")):
            raise Stop(502, "sso_config", "The company sign-in service gave details that don't match its address.")
        return doc

    def callback_url(request):
        return (s.public_url or str(request.base_url).rstrip("/")) + "/api/sso/callback"

    @app.get("/api/sso/start")
    def sso_start(email: str, request: Request):
        throttle((f"sso:{ip_of(request)}", 600, 40))
        with db.read() as c:
            mail, by = email.strip().lower(), sa.select(d.orgs).join(d.users, d.users.c.org_id == d.orgs.c.id)
            org = d.one(c.execute(by.where(d.users.c.email == mail)))
            if not org and "@" in mail:  # the same reaction for any address at the company, so nobody can test who works there
                org = d.one(c.execute(by.where(d.users.c.email.endswith("@" + mail.split("@")[-1], autoescape=True)).limit(1)))
        cfg = gw.org_settings(org)["sso"] if org else None
        if not cfg:
            return RedirectResponse("/?sso=none", 303)
        doc = oidc(cfg)
        st, nonce, ver = (secrets.token_urlsafe(24) for _ in range(3))
        q = {"response_type": "code", "client_id": cfg["client_id"], "redirect_uri": callback_url(request), "scope": "openid email profile",
             "state": st, "nonce": nonce, "code_challenge_method": "S256", "login_hint": email,
             "code_challenge": base64.urlsafe_b64encode(hashlib.sha256(ver.encode()).digest()).decode().rstrip("=")}
        r = RedirectResponse(doc["authorization_endpoint"] + ("&" if "?" in doc["authorization_endpoint"] else "?") + urlencode(q), 303)
        blob = json.dumps({"org": org["id"], "state": st, "nonce": nonce, "ver": ver, "exp": time.time() + 600})
        r.set_cookie(SSO_COOKIE, crypto.encrypt(blob, "sso"), httponly=True, secure=not s.insecure_http, samesite="lax", path="/", max_age=600)
        return r

    @app.get("/api/sso/callback")
    def sso_callback(request: Request, code: str = "", state: str = ""):
        def fail(why):
            log.warning("company sign-in failed: %s", why)
            r = RedirectResponse("/?sso=failed", 303)
            r.delete_cookie(SSO_COOKIE, path="/", secure=not s.insecure_http, httponly=True, samesite="lax")
            return r
        try:
            f = json.loads(crypto.decrypt(request.cookies.get(SSO_COOKIE, ""), "sso"))
        except Exception:
            return fail("missing or old cookie")
        if not code or f["exp"] < time.time() or not hmac.compare_digest(f["state"].encode(), state.encode()):
            return fail("state mismatch")
        with db.read() as c:
            org = d.one(c.execute(sa.select(d.orgs).where(d.orgs.c.id == f["org"])))
        cfg = gw.org_settings(org)["sso"] if org else None
        if not cfg:
            return fail("not configured")
        try:
            doc = oidc(cfg)
            form = {"grant_type": "authorization_code", "code": code, "redirect_uri": callback_url(request), "client_id": cfg["client_id"],
                    "client_secret": crypto.decrypt(cfg["secret_enc"], "sso:" + org["id"]), "code_verifier": f["ver"]}
            st, _, raw = net.fetch("POST", doc["token_endpoint"], {"content-type": "application/x-www-form-urlencoded", "accept": "application/json"},
                                   urlencode(form).encode(), 10, True, 1 << 20)
            tok = json.loads(raw)["id_token"]
            keys = jwt.PyJWKSet.from_dict(json.loads(net.fetch("GET", doc["jwks_uri"], timeout=10, allow_private=True, max_bytes=1 << 20)[2]))
            head = jwt.get_unverified_header(tok)
            key = next(k for k in keys.keys if k.key_id == head.get("kid"))
            claims = jwt.decode(tok, key.key, algorithms=["RS256", "ES256", "PS256"], audience=cfg["client_id"], issuer=cfg["issuer"],
                                leeway=60, options={"require": ["exp", "iat", "sub", "aud", "iss"]})
        except Exception as e:
            return fail(type(e).__name__)
        if not hmac.compare_digest(str(claims.get("nonce", "")).encode(), f["nonce"].encode()) or claims.get("email_verified") is False:
            return fail("nonce or email")
        email = str(claims.get("email") or claims.get("preferred_username") or "").lower()
        resp = RedirectResponse("/", 303)
        with db.write(org["id"]) as c:
            u = d.one(c.execute(sa.select(d.users).where(d.users.c.org_id == org["id"], d.users.c.sso_sub == claims["sub"])))
            if not u:  # first time: match the invited email, then remember the permanent ID
                u = d.one(c.execute(sa.select(d.users).where(d.users.c.org_id == org["id"], d.users.c.email == email, d.users.c.sso_sub.is_(None))))
                if u:
                    c.execute(d.users.update().where(d.users.c.id == u["id"]).values(sso_sub=claims["sub"], must_change=False, pw_hash=None if u["must_change"] else u["pw_hash"]))
            if not u or u["disabled"]:
                return fail("no matching person")
            start_session(c, resp, u, sso=True)
            audit.write(c, org["id"], "user:" + u["email"], "login", ip=ip_of(request), method="company account")
        resp.delete_cookie(SSO_COOKIE, path="/", secure=not s.insecure_http, httponly=True, samesite="lax")
        return resp

    # ---------- dashboard data

    def mine(t, me):
        return t.c.org_id == me["org"]["id"]

    def get(c, t, me, rid):
        r = d.one(c.execute(sa.select(t).where(mine(t, me), t.c.id == rid)))
        if not r:
            raise Stop(404, "not_found", "That item no longer exists.")
        return r

    @app.get("/api/overview")
    def overview(me=ANY):
        now = time.time()
        with db.read() as c:
            a = d.audit
            day = a.c.ts > now - 86400
            n = dict(c.execute(sa.select(a.c.decision, sa.func.count()).where(mine(a, me), day, a.c.event == "request").group_by(a.c.decision)).all())
            hr = sa.cast(sa.func.floor((now - a.c.ts) / 3600) if not db.sqlite else (now - a.c.ts) / 3600, sa.Integer)
            chart = [{"ago": h, "decision": x, "n": k} for h, x, k in
                     c.execute(sa.select(hr, a.c.decision, sa.func.count()).where(mine(a, me), day, a.c.event == "request").group_by(hr, a.c.decision)).all()]
            st = dict(c.execute(sa.select(d.agents.c.status, sa.func.count()).where(mine(d.agents, me)).group_by(d.agents.c.status)).all())
            cnt = {k: c.execute(sa.select(sa.func.count()).select_from(t).where(mine(t, me))).scalar() for k, t in
                   (("connections", d.connections), ("rules", d.rules), ("traps", d.traps))}
            wait = c.execute(sa.select(sa.func.count()).select_from(d.approvals).where(mine(d.approvals, me), d.approvals.c.status == "pending", d.approvals.c.expires > now)).scalar()
            al = d.rows(c.execute(sa.select(d.alerts).where(mine(d.alerts, me), d.alerts.c.ack_by.is_(None)).order_by(d.alerts.c.created.desc()).limit(6)))
            na = c.execute(sa.select(sa.func.count()).select_from(d.alerts).where(mine(d.alerts, me), d.alerts.c.ack_by.is_(None))).scalar()
        return {"day": n, "chart": chart, "agents": st, "counts": cnt, "pending": wait, "alerts": al, "alert_count": na, "kill_switch": me["org"]["kill_switch"]}

    @app.post("/api/kill")
    def kill(b: KillIn, me=APPROVER):
        if not b.on and RANK[me["user"]["role"]] < RANK["admin"]:
            raise Stop(403, "not_allowed", "Only an admin or owner can start agents again.")
        with db.write(me["org"]["id"]) as c:
            c.execute(d.orgs.update().where(d.orgs.c.id == me["org"]["id"]).values(kill_switch=b.on))
            note(c, me, "emergency_stop.on" if b.on else "emergency_stop.off")
            gw.alert(c, me["org"], "critical" if b.on else "info", "All agents were stopped" if b.on else "Agents may work again", "By " + me["user"]["email"])
        return {"ok": True}

    # agents
    @app.get("/api/agents")
    def agents_list(me=ANY):
        with db.read() as c:
            rs = d.rows(c.execute(sa.select(d.agents).where(mine(d.agents, me)).order_by(d.agents.c.name)))
        return [{k: v for k, v in parse_agent(r).items() if k not in ("key_hash", "org_id")} for r in rs]

    def new_key():
        k = "ag_" + secrets.token_urlsafe(32)
        return k, crypto.lookup("agent:" + k)

    def tags_ok(tags):
        if any(not re.fullmatch(r"[A-Za-z0-9._-]{1,40}", t) for t in tags):
            raise Stop(422, "invalid", "Tags may use letters, numbers, dots and dashes.")
        return json.dumps(sorted(set(tags)))

    @app.post("/api/agents")
    def agents_add(b: AgentIn, me=ADMIN):
        k, h = new_key()
        r = dict(id=d.new_id("agt"), org_id=me["org"]["id"], name=b.name, tags=tags_ok(b.tags), key_hash=h, status="active", rate=b.rate, created=time.time())
        with db.write(me["org"]["id"]) as c:
            c.execute(d.agents.insert().values(**r))
            note(c, me, "agent.added", b.name)
        return {"id": r["id"], "key": k}

    @app.put("/api/agents/{rid}")
    def agents_edit(rid: str, b: AgentIn, me=ADMIN):
        with db.write(me["org"]["id"]) as c:
            old = get(c, d.agents, me, rid)["name"]
            if old != b.name:  # rules that name this agent follow it
                for r in d.rows(c.execute(sa.select(d.rules).where(mine(d.rules, me)))):
                    who = d.loads(r["agents"], [])
                    if old.lower() in [w.lower() for w in who]:
                        c.execute(d.rules.update().where(d.rules.c.id == r["id"]).values(agents=json.dumps([b.name if w.lower() == old.lower() else w for w in who])))
            c.execute(d.agents.update().where(d.agents.c.id == rid).values(name=b.name, tags=tags_ok(b.tags), rate=b.rate))
            note(c, me, "agent.changed", b.name, tags=b.tags, rate=b.rate)
        return {"ok": True}

    @app.post("/api/agents/{rid}/status")
    def agents_status(rid: str, b: StatusIn, me=APPROVER):
        if b.status == "active" and RANK[me["user"]["role"]] < RANK["admin"]:
            raise Stop(403, "not_allowed", "Only an admin or owner can turn an agent back on.")
        with db.write(me["org"]["id"]) as c:
            r = get(c, d.agents, me, rid)
            c.execute(d.agents.update().where(d.agents.c.id == rid).values(status=b.status, status_reason=None if b.status == "active" else "Stopped by " + me["user"]["email"]))
            if b.status == "active":
                c.execute(d.counters.delete().where(d.counters.c.key == "deny:" + rid))
            note(c, me, "agent." + b.status, r["name"])
        return {"ok": True}

    @app.post("/api/agents/{rid}/key")
    def agents_key(rid: str, me=ADMIN):
        k, h = new_key()
        with db.write(me["org"]["id"]) as c:
            r = get(c, d.agents, me, rid)
            c.execute(d.agents.update().where(d.agents.c.id == rid).values(key_hash=h))
            note(c, me, "agent.new_key", r["name"])
        return {"key": k}

    @app.delete("/api/agents/{rid}")
    def agents_del(rid: str, me=ADMIN):
        with db.write(me["org"]["id"]) as c:
            r = get(c, d.agents, me, rid)
            c.execute(d.agents.delete().where(d.agents.c.id == rid))
            c.execute(d.approvals.update().where(d.approvals.c.agent_id == rid, d.approvals.c.status.in_(["pending", "approved"])).values(status="expired"))
            note(c, me, "agent.removed", r["name"])
        return {"ok": True}

    # connections
    @app.get("/api/connections")
    def conns_list(me=ANY):
        with db.read() as c:
            rs = d.rows(c.execute(sa.select(d.connections).where(mine(d.connections, me)).order_by(d.connections.c.name)))
            pins = d.rows(c.execute(sa.select(d.tool_pins).where(mine(d.tool_pins, me)).order_by(d.tool_pins.c.tool)))
        return [{**{k: v for k, v in r.items() if k not in ("secret_enc", "org_id")}, "redact": d.loads(r["redact"], []), "has_secret": bool(r["secret_enc"]),
                 "tools": [{"tool": p["tool"], "changed": bool(p["new_hash"]), "version": p["new_hash"], "old": p["description"], "new": p["new_description"]} for p in pins if p["connection_id"] == r["id"]]}
                for r in rs]

    def conn_values(b, me, rid):
        if b.kind == "custom":
            b.base_url = ""
        elif (p := url_problem(b.base_url)):
            raise Stop(422, "invalid", p)
        if b.base_url.startswith("http://") and not b.allow_private:
            raise Stop(422, "invalid", "Use https:// for systems on the internet. Plain http:// is only allowed for private ones.")
        if b.allow_private and not s.allow_private_networks:
            raise Stop(422, "invalid", "This server doesn't allow private addresses.")
        if set(b.redact) - set(detect.DETECTORS):
            raise Stop(422, "invalid", "Unknown data type to hide.")
        if b.auth_header.lower() in ("host", "content-length", "transfer-encoding", "connection", "content-type"):
            raise Stop(422, "invalid", "That header can't hold a credential.")
        if b.secret and not (b.secret.isprintable() and b.secret.isascii()):
            raise Stop(422, "invalid", "The credential has characters that can't be sent in a header.")
        v = dict(name=b.name, kind=b.kind, base_url=b.base_url, auth_header=b.auth_header, allow_private=b.allow_private,
                 redact=json.dumps(b.redact), timeout=b.timeout, enabled=b.enabled)
        if b.secret is not None:
            v["secret_enc"] = crypto.encrypt(b.secret, "conn:" + rid) if b.secret else None
        return v

    @app.post("/api/connections")
    def conns_add(b: ConnIn, me=ADMIN):
        rid = d.new_id("con")
        v = conn_values(b, me, rid)
        with db.write(me["org"]["id"]) as c:
            c.execute(d.connections.insert().values(id=rid, org_id=me["org"]["id"], created=time.time(), version=1, **v))
            note(c, me, "connection.added", b.name, address=b.base_url, private=b.allow_private)
        return {"id": rid}

    @app.put("/api/connections/{rid}")
    def conns_edit(rid: str, b: ConnIn, me=ADMIN):
        v = conn_values(b, me, rid)
        with db.write(me["org"]["id"]) as c:
            r = get(c, d.connections, me, rid)
            moved = (r["base_url"], r["kind"], r["auth_header"]) != (v["base_url"], v["kind"], v["auth_header"])
            if moved and r["secret_enc"] and "secret_enc" not in v:  # or an admin could send it somewhere else to read it
                raise Stop(422, "secret_needed", "The address changed, so enter the credential again.")
            if r["name"] != b.name:  # rules for this connection follow it
                c.execute(d.rules.update().where(mine(d.rules, me), sa.func.lower(d.rules.c.connection) == r["name"]).values(connection=b.name))
            c.execute(d.connections.update().where(d.connections.c.id == rid).values(version=r["version"] + 1, **v))
            if moved:
                c.execute(d.tool_pins.delete().where(d.tool_pins.c.connection_id == rid))
            note(c, me, "connection.changed", b.name, address=b.base_url, private=b.allow_private, enabled=b.enabled, credential_changed=b.secret is not None)
        return {"ok": True}

    @app.delete("/api/connections/{rid}")
    def conns_del(rid: str, me=ADMIN):
        with db.write(me["org"]["id"]) as c:
            r = get(c, d.connections, me, rid)
            c.execute(d.connections.delete().where(d.connections.c.id == rid))
            c.execute(d.tool_pins.delete().where(d.tool_pins.c.connection_id == rid))
            note(c, me, "connection.removed", r["name"])
        return {"ok": True}

    @app.post("/api/connections/{rid}/tools/{tool:path}")
    def tool_accept(rid: str, tool: str, b: SeenIn, me=ADMIN):
        p = d.tool_pins
        with db.write(me["org"]["id"]) as c:
            r = get(c, d.connections, me, rid)
            now = c.execute(sa.select(p.c.new_hash).where(p.c.connection_id == rid, p.c.tool == tool)).scalar()
            if now and now != b.seen:
                raise Stop(409, "changed_again", "The tool changed again while you were reading. Look at the new version first.")
            n = c.execute(p.update().where(p.c.connection_id == rid, p.c.tool == tool, p.c.new_hash == b.seen)
                          .values(def_hash=p.c.new_hash, description=p.c.new_description, new_hash=None, new_description=None)).rowcount
            if not n:
                raise Stop(404, "not_found", "That tool has no change to review.")
            note(c, me, "tool.accepted", tool, connection_name=r["name"])
        return {"ok": True}

    # rules
    @app.get("/api/rules")
    def rules_list(me=ANY):
        with db.read() as c:
            rs = d.rows(c.execute(sa.select(d.rules).where(mine(d.rules, me)).order_by(d.rules.c.created)))
        return [{k: v for k, v in parse_rule(r).items() if k != "org_id"} for r in rs]

    def rule_values(b):
        try:
            p = policy.rule_problem(b.model_dump())
        except (TypeError, AttributeError):
            p = "A condition isn't in the right form."
        if p:
            raise Stop(422, "invalid", p)
        return {**b.model_dump(), "agents": json.dumps(b.agents), "conditions": json.dumps(b.conditions)}

    @app.post("/api/rules")
    def rules_add(b: RuleIn, me=ADMIN):
        rid, v = d.new_id("rul"), rule_values(b)
        with db.write(me["org"]["id"]) as c:
            c.execute(d.rules.insert().values(id=rid, org_id=me["org"]["id"], created=time.time(), **v))
            note(c, me, "rule.added", b.name, rule=b.model_dump())
        return {"id": rid}

    @app.put("/api/rules/{rid}")
    def rules_edit(rid: str, b: RuleIn, me=ADMIN):
        v = rule_values(b)
        with db.write(me["org"]["id"]) as c:
            get(c, d.rules, me, rid)
            c.execute(d.rules.update().where(d.rules.c.id == rid).values(**v))
            note(c, me, "rule.changed", b.name, rule=b.model_dump())
        return {"ok": True}

    @app.delete("/api/rules/{rid}")
    def rules_del(rid: str, me=ADMIN):
        with db.write(me["org"]["id"]) as c:
            r = get(c, d.rules, me, rid)
            c.execute(d.rules.delete().where(d.rules.c.id == rid))
            note(c, me, "rule.removed", r["name"])
        return {"ok": True}

    @app.post("/api/rules/test")
    def rules_test(b: RuleTestIn, me=ANY):
        with db.read() as c:
            a = parse_agent(get(c, d.agents, me, b.agent_id))
            rs = [parse_rule(r) for r in d.rows(c.execute(sa.select(d.rules).where(mine(d.rules, me))))]
        params = {"query": {}, **({"body": b.body} if b.body is not None else {})}
        found = detect.find(detect.expand(detect.strings_in(params) + [b.action]))
        e, r = policy.evaluate(rs, a, {"connection": b.connection, "action": b.action, "params": params, "found": found})
        return {"effect": e, "rule": r["name"] if r else None, "found": found}

    # approvals
    @app.get("/api/approvals")
    def approvals_list(me=ANY):
        p, now = d.approvals, time.time()
        with db.read() as c:
            rs = d.rows(c.execute(sa.select(p, d.agents.c.name.label("agent")).select_from(p.outerjoin(d.agents, d.agents.c.id == p.c.agent_id))
                                  .where(mine(p, me)).order_by((p.c.status == "pending").desc(), sa.case((p.c.status == "pending", p.c.created)).asc(), p.c.created.desc()).limit(500)))
        out = []
        for r in rs:
            v = json.loads(crypto.decrypt(r["preview_enc"], "approval:" + r["id"])) if me["user"]["role"] != "auditor" else {"text": "", "cut": False}
            if r["status"] in ("pending", "approved") and r["expires"] < now:
                r["status"] = "expired"
            out.append({k: r[k] for k in ("id", "agent", "connection", "action", "rule_name", "needed", "status", "note", "created", "expires", "decided")}
                       | {"found": d.loads(r["found"], []), "approved_by": d.loads(r["approved_by"], []), "preview": v["text"], "cut": v["cut"]})
        return out

    @app.post("/api/approvals/{rid}")
    def approvals_decide(rid: str, b: DecisionIn, me=APPROVER):
        p, email = d.approvals, me["user"]["email"]
        with db.write(me["org"]["id"]) as c:
            q = sa.select(p).where(mine(p, me), p.c.id == rid)
            r = d.one(c.execute(q if db.sqlite else q.with_for_update()))
            if not r:
                raise Stop(404, "not_found", "That request no longer exists.")
            if r["status"] != "pending" or r["expires"] < time.time():
                raise Stop(409, "already_decided", "That request was already decided or ran out of time.")
            by = d.loads(r["approved_by"], [])
            if b.approve and email in by:
                raise Stop(409, "same_person", "You already approved this. A different person must approve it too.")
            by += [email] if b.approve else []
            st = "denied" if not b.approve else "approved" if len(by) >= r["needed"] else "pending"
            v = dict(status=st, approved_by=json.dumps(by), note=b.note or None)
            if st != "pending":
                v |= dict(decided=time.time(), expires=time.time() + 60 * me["cfg"]["approval_minutes"])
            c.execute(p.update().where(p.c.id == rid).values(**v))
            note(c, me, "approval." + ("yes" if b.approve else "no"), r["action"], approval=rid, note=b.note)
        return {"status": st}

    # traps
    @app.get("/api/traps")
    def traps_list(me=ANY):
        with db.read() as c:
            rs = d.rows(c.execute(sa.select(d.traps).where(mine(d.traps, me)).order_by(d.traps.c.created.desc())))
        show = RANK[me["user"]["role"]] >= RANK["admin"]
        return [{**{k: r[k] for k in ("id", "name", "kind", "on_read", "hits", "enabled", "created", "last_hit")},
                 "value": crypto.decrypt(r["value_enc"], "trap:" + r["id"]) if show else None} for r in rs]

    @app.post("/api/traps")
    def traps_add(b: TrapIn, me=ADMIN):
        r = secrets.token_hex
        words = "".join(secrets.choice("ABCDEFGHJKLMNPQRSTUVWXYZabcdefghjkmnpqrstuvwxyz23456789") for _ in range(20))
        value = {"api_key": "sk-prod-" + r(20), "password": words, "email": f"backup.admin.{r(4)}@" + me["user"]["email"].split("@")[1],
                 "record": "CUST-" + r(6).upper(), "link": r(16), "custom": b.value}[b.kind]
        sq = detect.squash(value)
        if len(sq) < 8 or len(set(sq)) < 4:
            raise Stop(422, "invalid", "The value needs at least 8 varied letters or numbers, so normal traffic can't match it.")
        rid = d.new_id("trp")
        with db.write(me["org"]["id"]) as c:
            if c.execute(sa.select(sa.func.count()).select_from(d.traps).where(mine(d.traps, me))).scalar() >= 500:
                raise Stop(422, "limit", "You can have up to 500 traps.")
            c.execute(d.traps.insert().values(id=rid, org_id=me["org"]["id"], name=b.name, kind=b.kind, value_enc=crypto.encrypt(value, "trap:" + rid),
                                              value_hash=crypto.lookup("trap:" + sq), on_read=b.on_read, hits=0, enabled=True, created=time.time()))
            note(c, me, "trap.added", b.name, kind=b.kind)
        return {"id": rid, "value": value}

    @app.delete("/api/traps/{rid}")
    def traps_del(rid: str, me=ADMIN):
        with db.write(me["org"]["id"]) as c:
            r = get(c, d.traps, me, rid)
            c.execute(d.traps.delete().where(d.traps.c.id == rid))
            note(c, me, "trap.removed", r["name"])
        return {"ok": True}

    # alerts and activity
    @app.get("/api/alerts")
    def alerts_list(me=ANY):
        with db.read() as c:
            return d.rows(c.execute(sa.select(d.alerts).where(mine(d.alerts, me)).order_by(d.alerts.c.created.desc()).limit(200)))

    @app.post("/api/alerts/ack")
    def alerts_ack(me=APPROVER):
        with db.write(me["org"]["id"]) as c:
            n = c.execute(d.alerts.update().where(mine(d.alerts, me), d.alerts.c.ack_by.is_(None)).values(ack_by=me["user"]["email"])).rowcount
            note(c, me, "alerts.marked_seen", count=n)
        return {"ok": True}

    @app.get("/api/activity")
    def activity(me=ANY, before: Optional[int] = Query(None, ge=1, le=2 ** 60), decision: str = "", actor: str = "", event: str = "", limit: int = 100):
        a = d.audit
        q = sa.select(a).where(mine(a, me))
        if before:
            q = q.where(a.c.seq < before)
        if decision:
            q = q.where(a.c.decision == decision)
        if actor:
            q = q.where(a.c.actor.icontains(actor[:100], autoescape=True))
        if event:
            q = q.where(a.c.event == event)
        with db.read() as c:
            rs = d.rows(c.execute(q.order_by(a.c.seq.desc()).limit(max(1, min(limit, 500)))))
        return [{k: r[k] for k in ("seq", "ts", "actor", "event", "decision", "connection", "action")} | {"detail": json.loads(r["detail"])} for r in rs]

    @app.post("/api/activity/verify")
    def activity_verify(b: CheckpointIn, me=ANY):
        throttle((f"verify:{me['org']['id']}", 60, 6))
        r = audit.verify(me["org"]["id"], {"seq": b.seq, "mac": b.mac} if b.seq and b.mac else None)
        if not r["ok"]:
            with db.write(me["org"]["id"]) as c:
                gw.alert(c, me["org"], "critical", "The activity log may have been tampered with", r["message"])
        return r

    @app.get("/api/activity/export")
    def activity_export(me=ANY):
        with db.write(me["org"]["id"]) as c:
            note(c, me, "activity.exported")

        def gen():
            seq = 0
            while True:
                with db.read() as c:
                    rs = d.rows(c.execute(sa.select(d.audit).where(mine(d.audit, me), d.audit.c.seq > seq).order_by(d.audit.c.seq).limit(1000)))
                if not rs:
                    return
                yield "".join(json.dumps(r) + "\n" for r in rs)
                seq = rs[-1]["seq"]
        return StreamingResponse(gen(), media_type="application/x-ndjson", headers={"content-disposition": "attachment; filename=astragate-activity.jsonl"})

    # people and settings
    @app.get("/api/users")
    def users_list(me=ANY):
        with db.read() as c:
            rs = d.rows(c.execute(sa.select(d.users).where(mine(d.users, me)).order_by(d.users.c.email)))
        return [{"id": r["id"], "email": r["email"], "name": r["name"], "role": r["role"], "mfa": bool(r["totp_on"]), "disabled": bool(r["disabled"]), "sso": bool(r["sso_sub"])} for r in rs]

    @app.post("/api/users")
    def users_add(b: UserIn, me=OWNER):
        email, pw, uid = email_ok(b.email), secrets.token_urlsafe(15), d.new_id("usr")
        with db.write(me["org"]["id"]) as c:
            temporary(c, uid)
            c.execute(d.users.insert().values(id=uid, org_id=me["org"]["id"], email=email, name=b.name, role=b.role, pw_hash=cr.hash_password(pw),
                                              totp_on=False, totp_last=0, disabled=False, must_change=True, created=time.time()))
            note(c, me, "person.added", email, role=b.role)
        return {"password": pw}

    @app.put("/api/users/{rid}")
    def users_edit(rid: str, b: UserEdit, me=OWNER):
        out = {"ok": True}
        with db.write(me["org"]["id"]) as c:
            if not db.sqlite:  # two owners must not remove each other at the same moment
                c.execute(sa.select(d.orgs.c.id).where(d.orgs.c.id == me["org"]["id"]).with_for_update())
            u = get(c, d.users, me, rid)
            v = {}
            if b.role:
                v["role"] = b.role
            if b.disabled is not None:
                v["disabled"] = b.disabled
            if b.reset:
                out["password"] = secrets.token_urlsafe(15)
                temporary(c, rid)
                v |= dict(pw_hash=cr.hash_password(out["password"]), must_change=True, totp_on=False, totp_enc=None)
            if u["role"] == "owner" and (v.get("role", "owner") != "owner" or v.get("disabled")):
                n = c.execute(sa.select(sa.func.count()).select_from(d.users).where(mine(d.users, me), d.users.c.role == "owner", d.users.c.disabled.is_(False), d.users.c.id != rid)).scalar()
                if not n:
                    raise Stop(409, "last_owner", "There must be at least one owner.")
            if v:
                c.execute(d.users.update().where(d.users.c.id == rid).values(**v))
                c.execute(d.sessions.delete().where(d.sessions.c.user_id == rid))
                note(c, me, "person.changed", u["email"], role=b.role, disabled=b.disabled, reset=b.reset)
        return out

    @app.get("/api/settings")
    def settings_get(me=ANY):
        cfg = me["cfg"]
        sso = cfg["sso"]
        return {k: cfg[k] for k in ("approval_minutes", "deny_limit", "require_mfa", "injection", "sso_only")} | {
            "webhook": bool(cfg["webhook_enc"]), "sso": {"issuer": sso["issuer"], "client_id": sso["client_id"]} if sso else None}

    @app.put("/api/settings")
    def settings_put(b: SettingsIn, request: Request, me=OWNER):
        oid = me["org"]["id"]
        with db.write(me["org"]["id"]) as c:
            q = sa.select(d.orgs).where(d.orgs.c.id == oid)
            cfg = d.loads(d.one(c.execute(q if db.sqlite else q.with_for_update()))["settings"], {})
            for k in ("approval_minutes", "deny_limit", "require_mfa", "injection", "sso_only"):
                if getattr(b, k) is not None:
                    cfg[k] = getattr(b, k)
            if b.webhook is not None:
                if b.webhook and not re.match(r"https?://[^/\s]+", b.webhook):
                    raise Stop(422, "invalid", "The webhook must be a web address.")
                cfg["webhook_enc"] = crypto.encrypt(b.webhook, "webhook:" + oid) if b.webhook else None
            if b.sso:
                if url_problem(b.sso.issuer) or not (b.sso.issuer.startswith("https://") or s.insecure_http):
                    raise Stop(422, "invalid", "The sign-in service address must start with https://.")
                old = cfg.get("sso") or {}
                if not b.sso.client_secret and (old.get("issuer"), old.get("client_id")) != (b.sso.issuer, b.sso.client_id):
                    raise Stop(422, "invalid", "Enter the client secret.")
                cfg["sso"] = {"issuer": b.sso.issuer, "client_id": b.sso.client_id,
                              "secret_enc": crypto.encrypt(b.sso.client_secret, "sso:" + oid) if b.sso.client_secret else old["secret_enc"]}
                if old.get("issuer") != b.sso.issuer:
                    c.execute(d.users.update().where(mine(d.users, me)).values(sso_sub=None))
            if b.remove_sso:
                cfg["sso"], cfg["sso_only"] = None, False
            c.execute(d.orgs.update().where(d.orgs.c.id == oid).values(settings=json.dumps(cfg)))
            note(c, me, "settings.changed", fields=sorted(b.model_fields_set))
        return {"ok": True, "callback": callback_url(request)}

    @app.post("/api/settings/test-webhook")
    def webhook_test(me=OWNER):
        if not me["cfg"]["webhook_enc"]:
            raise Stop(400, "none", "Save a webhook first.")
        try:
            st = net.fetch("POST", crypto.decrypt(me["cfg"]["webhook_enc"], "webhook:" + me["org"]["id"]), {"content-type": "application/json"},
                           json.dumps({"text": "[AstraGate] Test message. Alerts will arrive here."}).encode(), 10, True)[0]
        except Exception:
            st = 0
        if not 200 <= st < 300:
            raise Stop(502, "webhook_failed", f"The webhook didn't accept the message{f' (error {st})' if st else ''}.")
        return {"ok": True}

    # ---------- pages and health

    @app.get("/healthz")
    def healthz():
        return {"ok": True}

    @app.get("/readyz")
    def readyz():
        with db.read() as c:
            c.execute(sa.select(1))
        return {"ok": True}

    @app.get("/")
    def index():
        return FileResponse(UI / "index.html")

    @app.get("/ui/{name}")
    def ui(name: str):
        if name not in ("app.js", "style.css", "archivo.woff2"):
            raise Stop(404, "not_found", "Not found.")
        return FileResponse(UI / name)

    return app
