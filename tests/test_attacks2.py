"""Second round: files, rule logic, people who left, review timing, clashes under load, and permissions."""
import base64
import gzip
import io
import json
import os
import quopri
import re
import stat
import threading
import time
import zipfile
from concurrent.futures import ThreadPoolExecutor

import pytest
from fastapi.testclient import TestClient

from astragate import crypto as cr, detect, policy
from test_all import CARD, PW, Env, Upstream, env, login, person, up  # noqa: F401

J = {"content-type": "application/json"}


def zipped(text):
    b = io.BytesIO()
    with zipfile.ZipFile(b, "w", zipfile.ZIP_DEFLATED) as z:
        z.writestr("xl/sheet1.xml", "<c>" + "padding " * 50 + text + "</c>")
    return b.getvalue()


FILES = {"gzip": lambda t: gzip.compress(t.encode()), "zip or Office file": zipped, "utf-16": lambda t: t.encode("utf-16"), "binary around text": lambda t: b"\xff\xd8\x00" + t.encode() + b"\xfe\x00"}


@pytest.mark.parametrize("kind", FILES)
def test_data_in_uploaded_files(env, kind):
    k = env.agent()["key"]
    env.conn()
    env.rule("allow", "** /**")
    env.rule("block", "POST /**", conditions={"data": ["card"]})
    r = env.go(k, "POST", "/upload", content=FILES[kind](CARD), headers={"content-type": "application/octet-stream"})
    assert r.status_code == 403


@pytest.mark.parametrize("kind", FILES)
def test_trap_in_downloaded_files(env, kind):
    a = env.agent()
    env.conn()
    env.rule("allow", "GET /**")
    v = env.api("POST", "traps", {"name": "t", "kind": "record", "on_read": "lock"})["value"]
    old = Upstream.do_GET
    try:
        Upstream.do_GET = lambda self: self.reply(FILES[kind](v), ctype="application/octet-stream")
        env.go(a["key"], "GET", "/file")
    finally:
        Upstream.do_GET = old
    assert env.api("GET", "agents")[0]["status"] == "quarantined"


MORE = {
    "PowerShell base64": lambda v: base64.b64encode(v.encode("utf-16-le")).decode(),
    "quoted-printable": lambda v: "".join(f"={ord(c):02X}" for c in v),
    "octal codes": lambda v: "".join(f"\\{ord(c):03o}" for c in v),
    "list of character codes": lambda v: [ord(c) for c in v],
    "codes in text": lambda v: ", ".join(str(ord(c)) for c in v),
    "zip then base64": lambda v: base64.b64encode(zipped(v)).decode(),
}


@pytest.mark.parametrize("trick", MORE)
def test_more_disguises(env, trick):
    k = env.agent()["key"]
    env.conn()
    env.rule("allow", "** /**")
    env.rule("block", "POST /**", conditions={"data": ["card"]})
    assert env.go(k, "POST", "/x", json={"n": MORE[trick](CARD)}).status_code == 403


def test_saved_credential_never_comes_back(env):
    """The system may echo the credential in another form, in a header or in a file."""
    k = env.agent()["key"]
    env.conn()
    env.rule("allow", "GET /**")
    s, old = "real-secret-123", Upstream.do_GET
    full = "Bearer " + s
    cases = [lambda u: u.reply({"a": base64.b64encode(full.encode()).decode()}), lambda u: u.reply({"a": full.encode().hex()}), lambda u: u.reply(b"\xff\x00" + full.encode(), ctype="application/octet-stream"),
             lambda u: u.reply({}, etag=f'"{s}"'), lambda u: u.reply({}, **{"content-disposition": f"attachment; filename={s}.txt"}), lambda u: u.reply({"a": s.upper()}), lambda u: u.reply(gzip.compress(full.encode()), ctype="application/gzip")]
    try:
        for i, f in enumerate(cases):
            Upstream.do_GET = lambda self, f=f: f(self)
            r = env.go(k, "GET", "/x")
            seen = r.text + str(dict(r.headers)) + r.content.decode("latin-1")
            assert s not in seen and s.upper() not in seen and s.encode().hex() not in seen, i
            assert base64.b64encode(full.encode()).decode() not in seen and gzip.compress(full.encode())[10:] not in r.content, i
    finally:
        Upstream.do_GET = old


# ---------- rule logic

def test_same_name_in_query_and_body(env):
    """Many web frameworks merge the two, so the checked amount may not be the used amount."""
    k = env.agent()["key"]
    env.conn()
    env.rule("allow", "POST /pay", conditions={"fields": [{"field": "body.amount", "op": "<=", "value": 100}]})
    assert env.go(k, "POST", "/pay", json={"amount": 5}).status_code == 200
    n = len(Upstream.seen)
    for path, body in (("/pay?amount=9000", {"amount": 5}), ("/pay?Amount=9000", {"amount": 5}), ("/pay?amount[]=9000", {"amount": 5}), ("/pay", {"amount": 5, "amount[]": 9000})):
        assert env.go(k, "POST", path, json=body).status_code in (400, 403), path
    env.rule("allow", "GET /pay", conditions={"fields": [{"field": "query.amount", "op": "<=", "value": 100}]})
    assert env.go(k, "GET", "/pay?amount=5").status_code == 200
    for q in ("amount=5&Amount=9000", "amount=5&amount=9000", "amount=5&amount[]=9000", "amount=5&amount[0]=9000"):
        assert env.go(k, "GET", "/pay?" + q).status_code in (400, 403), q
    assert len(Upstream.seen) == n + 1


def test_numbers_read_differently_by_other_programs():
    def allow(v):
        return policy.conditions_match({"effect": "allow", "conditions": {"fields": [{"field": "body.a", "op": "<=", "value": 100}]}}, {"found": [], "params": {"query": {}, "body": {"a": v}}})

    def block(v):
        return policy.conditions_match({"effect": "block", "conditions": {"fields": [{"field": "body.a", "op": ">", "value": 100}]}}, {"found": [], "params": {"query": {}, "body": {"a": v}}})
    assert allow(50) and allow("50") and allow("5e1") and not block(50)
    for v in ("1_0", "\u0661\u0660", "\uff11", "0x10", "1,0", "50 or 1=1", "", "+5\u200b", True, [5], {"x": 5}):
        assert not allow(v) and block(v), v


def test_equals_cannot_be_dodged():
    def go(effect, op, want, have):
        return policy.conditions_match({"effect": effect, "conditions": {"fields": [{"field": "body.to", "op": op, "value": want}]}}, {"found": [], "params": {"query": {}, "body": {"to": have}}})
    for v in ("Evil", " evil ", "e\u200bvil", "\uff45vil", "evil\u00a0", "EVIL\t"):
        assert go("block", "==", "evil", v), repr(v)
        assert go("block", "contains", "evil", v), repr(v)
        assert not go("allow", "==", "evil", v), repr(v)
    assert go("allow", "==", "evil", "evil")


def test_time_rule_that_never_applies_is_refused(env):
    b = {"name": "n", "effect": "block", "conditions": {"hours": {"from": "09:00", "to": "09:00", "tz": "UTC"}}}
    assert env.api("POST", "rules", b, ok=False).status_code == 422


def test_rename_keeps_rules(env):
    a = env.agent("Bot")
    env.agent("Other")
    cid = env.conn()
    env.rule("allow", "** /**")
    env.rule("block", "** /secret", connection="crm")
    env.rule("block", "** /money", agents=["bot"])
    env.api("PUT", f"connections/{cid}", {"name": "crm2", "kind": "http", "base_url": env.up, "allow_private": True})
    env.api("PUT", f"agents/{a['id']}", {"name": "Robot"})
    H = {"authorization": "Bearer " + a["key"]}
    assert env.c.get("/gw/crm2/ok", headers=H).status_code == 200
    assert env.c.get("/gw/crm2/secret", headers=H).status_code == 403
    assert env.c.get("/gw/crm2/money", headers=H).status_code == 403


def test_slow_wildcards():
    p = "**a" * 6
    t = time.time()
    policy.match(p[:-1] + "b", "a" * 500)
    policy.match("*a*a*a*a*a*b", "a" * 500)
    assert time.time() - t < 0.2
    for pat, val, want in (("GET /a/*", "GET /a/b", 1), ("GET /a/*", "GET /a/b/c", 0), ("GET /a/**", "GET /a/b/c", 1), ("**", "", 1), ("*", "a/b", 0), ("a**b*c", "axx/xbyyc", 1), ("a.c", "abc", 0), ("***", "a/b", 1), ("*/x", "/x", 1), ("a", "a\n", 0), ("**x", "a\nx", 1)):
        assert policy.match(pat, val) == bool(want), (pat, val)


# ---------- what the person approves or reviews

def test_approval_covers_headers_and_all_mcp_fields(env):
    k = env.agent()["key"]
    env.conn()
    env.conn("mail", "mcp")
    env.rule("ask", "**")
    aid = env.go(k, "POST", "/pay", json={"a": 1}).json()["error"]["approval_id"]
    env.api("POST", f"approvals/{aid}", {"approve": True})
    assert env.go(k, "POST", "/pay", json={"a": 1}, headers={"idempotency-key": "other"}).status_code == 202
    env.c.post("/mcp/mail", json={"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {"name": "send_email", "arguments": {"a": 1}, "_meta": {"hidden": "run as root"}}}, headers={"authorization": "Bearer " + k})
    assert "run as root" in [a for a in env.api("GET", "approvals") if a["connection"] == "mail"][0]["preview"]


def test_tool_review_accepts_only_what_was_seen(env):
    k = env.agent()["key"]
    rid = env.conn("mail", "mcp")
    env.rule("allow", "**")
    H = {"authorization": "Bearer " + k}

    def tools(desc):
        Upstream.tool_desc = desc
        return env.c.post("/mcp/mail", json={"jsonrpc": "2.0", "id": 1, "method": "tools/list"}, headers=H).json()["result"]["tools"]
    tools("one")
    tools("two")
    seen = [t for t in env.api("GET", "connections")[0]["tools"] if t["changed"]][0]
    tools("three, nasty")  # swapped while the admin was reading
    assert env.api("POST", f"connections/{rid}/tools/send_email", {"seen": seen.get("version", "x" * 64)}, ok=False).status_code == 409
    assert "send_email" not in [t["name"] for t in tools("three, nasty")]


# ---------- people who left

def test_company_sign_in_retires_the_temporary_password(env):
    from urllib.parse import parse_qs, urlsplit
    env.api("PUT", "settings", {"sso": {"issuer": env.up, "client_id": "cid", "client_secret": "s"}})
    pw = env.api("POST", "users", {"email": "sam@acme.com", "name": "Sam", "role": "admin"})["password"]
    c = TestClient(env.app, raise_server_exceptions=False, follow_redirects=False)
    q = parse_qs(urlsplit(c.get("/api/sso/start?email=sam@acme.com").headers["location"]).query)
    Upstream.oidc.update({"nonce": q["nonce"][0], "email": "sam@acme.com"})
    c.get("/api/sso/callback", params={"code": "x", "state": q["state"][0]})
    assert c.get("/api/me").status_code == 200
    assert login(env, "sam@acme.com", pw)[1].status_code == 401


def test_company_sign_in_can_be_required(env):
    ad = person(env, "admin")
    env.api("PUT", "settings", {"sso": {"issuer": env.up, "client_id": "cid", "client_secret": "s"}, "sso_only": True})
    assert login(env, "admin@acme.com", PW + "admin")[1].status_code == 401
    assert ad.api("GET", "agents", ok=False).status_code == 401  # older sessions end too
    assert login(env, "owner@acme.com", PW)[1].status_code == 200  # owners keep a way in if the service is down


def test_temporary_password_runs_out(env):
    pw = env.api("POST", "users", {"email": "late@acme.com", "name": "L", "role": "auditor"})["password"]
    real, time.time = time.time, lambda: real() + 8 * 86400
    try:
        assert login(env, "late@acme.com", pw)[1].status_code == 401
    finally:
        time.time = real


# ---------- under load

def test_stopping_an_agent_during_heavy_use(env):
    """The stop button must not fail because the database rows are locked in a different order."""
    a = env.agent(rate=100000)
    env.conn()
    env.rule("allow", "GET /**")
    v = env.api("POST", "traps", {"name": "t", "kind": "record"})["value"]
    Upstream.oidc["trap"] = v
    end, bad = time.time() + 6, []

    def hammer():
        while time.time() < end:
            if env.go(a["key"], "GET", "/customers").status_code == 500:
                bad.append("agent")

    def staff():
        while time.time() < end:
            for f in (lambda: env.api("POST", f"agents/{a['id']}/status", {"status": "suspended"}, ok=False), lambda: env.api("POST", f"agents/{a['id']}/status", {"status": "active"}, ok=False),
                      lambda: env.api("POST", "alerts/ack", {}, ok=False), lambda: env.api("POST", "kill", {"on": True}, ok=False), lambda: env.api("POST", "kill", {"on": False}, ok=False)):
                if f().status_code != 200:
                    bad.append("staff")
    ts = [threading.Thread(target=hammer) for _ in range(8)] + [threading.Thread(target=staff) for _ in range(2)]
    [t.start() for t in ts]
    [t.join() for t in ts]
    assert not bad, (len(bad), set(bad))
    assert env.api("POST", "activity/verify", {})["ok"]


def test_slow_patterns_in_text():
    n = 1_000_000
    for u in ("ignore a b c d ", "ignore . . . . ", "do not a b c ", "send a, b, c, your ", "4 ", "4111-1111-1111-111", "GB82 WEST ", "-----BEGIN A B C ", "72, 101, ", "=34=31", "\\064", "\u0430 ", "PK\x03\x04", "a.b@c.d", "ghp_", "&#", "\\u{"):
        t = time.time()
        x = detect.expand([(u * (n // len(u) + 1))[:n]])
        detect.find(x), detect.injection_in(x)
        assert time.time() - t < 4, (u, round(time.time() - t, 1))


# ---------- permissions: every action, every role, every company

BODY = {"name": "x", "approve": True, "status": "suspended", "effect": "block", "kind": "custom", "value": "abcdefgh123", "email": "n@n.com", "role": "auditor", "on": True, "agent_id": "x", "connection": "x", "action": "x", "seen": "x"}
NEEDS = {"POST /api/kill": 1, "POST /api/agents/{rid}/status": 1, "POST /api/approvals/{rid}": 1, "POST /api/alerts/ack": 1, "POST /api/users": 3, "PUT /api/users/{rid}": 3, "PUT /api/settings": 3, "POST /api/settings/test-webhook": 3,
         "POST /api/rules/test": 0, "POST /api/activity/verify": 0}


def routes(rs):
    for r in rs:
        if getattr(r, "path", "").startswith("/api/") and getattr(r, "methods", None):
            for m in r.methods - {"HEAD"}:
                yield m, r
        yield from routes(getattr(r, "routes", None) or getattr(getattr(r, "original_router", None), "routes", None) or [])


def fitting(r):
    f = getattr(r, "body_field", None)
    t = getattr(getattr(f, "field_info", None), "annotation", None)
    return {k: v for k, v in BODY.items() if t is None or k in t.model_fields}


def test_permission_matrix(env):
    roles = [person(env, x) for x in ("auditor", "approver", "admin")]
    n = 0
    for m, r in routes(env.app.routes):
        name = f"{m} {r.path}"
        if m == "GET" or r.path.startswith(("/api/me", "/api/login", "/api/logout", "/api/setup")):
            continue
        need = NEEDS.get(name, 2)
        for rank, e in enumerate(roles):
            code = e.api(m, re.sub(r"{.*?}", "nope", r.path)[5:], fitting(r), ok=False).status_code
            assert (code == 403) == (rank < need), (name, rank, code)
            n += 1
    assert n > 60


def test_other_company_cannot_touch_anything(env):
    a = env.agent()
    cid = env.conn()
    rule = env.rule("ask", "** /**")["id"]
    trap = env.api("POST", "traps", {"name": "t", "kind": "password"})["id"]
    aid = env.go(a["key"], "POST", "/x", json={}).json()["error"]["approval_id"]
    uid = env.api("GET", "users")[0]["id"]
    with env.app.state.db.write() as c:
        env.app.state.make_org(c, "Rival", "R", "r@rival.com", cr.hash_password(PW))
    e2 = Env(env.app, login(env, "r@rival.com", PW)[0], env.up)
    ids = {"agents": a["id"], "connections": cid, "rules": rule, "traps": trap, "approvals": aid, "users": uid}
    n = 0
    for m, r in routes(env.app.routes):
        kind = r.path.split("/")[2]
        if "{rid}" in r.path:
            assert e2.api(m, r.path[5:].replace("{rid}", ids[kind]).replace("{tool:path}", "x"), fitting(r), ok=False).status_code == 404, (m, r.path)
            n += 1
    assert n >= 11
    e2.api("POST", "alerts/ack", {}), e2.api("POST", "kill", {"on": True})
    assert not env.api("GET", "overview")["kill_switch"] and env.api("GET", "overview")["pending"] == 1


def test_log_copy_is_private(tmp_path):
    from astragate.app import create_app
    from astragate.config import Settings
    f = tmp_path / "copy.jsonl"
    app = create_app(Settings(data_dir=str(tmp_path / "d"), insecure_http=True, audit_stream=str(f)))
    with TestClient(app) as c:
        c.post("/api/setup", json={"token": app.state.setup_token, "company": "A", "name": "O", "email": "o@acme.com", "password": PW})
    assert f.read_text() and (os.name == "nt" or stat.S_IMODE(f.stat().st_mode) == 0o600)


def test_rule_matcher_agrees_with_a_second_one():
    """Compares the fast matcher with plain regular expressions on 60,000 random cases."""
    import random
    r, hits = random.Random(3), 0
    for _ in range(60000):
        p = "".join(r.choices(["a", "b", "/", ".", "*", "**", "A"], k=r.randint(0, 6)))
        v = "".join(r.choices("ab/.A\n", k=r.randint(0, 6)))
        rx = "".join(".*" if x.startswith("**") else "[^/]*" if x == "*" else re.escape(x) for x in re.findall(r"\*+|[^*]", p))
        want = re.fullmatch(rx, v, re.S) is not None
        assert policy.match(p, v) == want, (p, v)
        assert policy.match(p, v, True) == (re.fullmatch(rx, v, re.S | re.I) is not None), (p, v)
        hits += want
    assert hits > 2000
