"""The gateway: every agent request passes through here before it reaches a company system."""
import base64
import hashlib
import json
import logging
import re
import time
import unicodedata
from concurrent.futures import ThreadPoolExecutor
from decimal import Decimal
from urllib.parse import parse_qsl, quote, unquote, urlencode

import httpx
import sqlalchemy as sa

from . import db as d
from . import detect, policy
from .net import Refused, TooLarge

log = logging.getLogger("astragate")
DEFAULTS = {"approval_minutes": 60, "deny_limit": 20, "require_mfa": False, "injection": "alert", "sso_only": False, "webhook_enc": None, "sso": None}
FORWARD = ("accept", "accept-language", "if-none-match", "if-modified-since", "idempotency-key")  # not range: slices could split up what must be hidden
RETURN = ("content-type", "etag", "last-modified", "retry-after", "content-disposition")


MCP_OPEN = {"initialize", "ping", "tools/list", "notifications/initialized", "notifications/cancelled", "notifications/progress", "notifications/roots/list_changed"}
MCP_GATED = {"tools/call", "resources/list", "resources/read", "resources/templates/list", "resources/subscribe", "resources/unsubscribe",
             "prompts/list", "prompts/get", "completion/complete", "logging/setLevel"}


class Stop(Exception):
    """Ends a request with an error the agent can read."""

    def __init__(self, status, code, message, **extra):
        super().__init__(message)
        self.status, self.code, self.message, self.extra = status, code, message, extra

    def body(self):
        return {"error": {"code": self.code, "message": self.message, **self.extra}}


def clean_path(raw):
    """One clear reading of the path, or none. Stops tricks like /public/%2e%2e/admin."""
    if re.search(r"%(2f|5c|00|25)", raw, re.I):
        raise Stop(400, "bad_path", "The path contains encoded slashes, percent signs or null bytes.")
    try:
        p = unquote(raw, errors="strict")
    except UnicodeDecodeError:
        raise Stop(400, "bad_path", "The path isn't valid text.")
    if (not p.startswith("/") or "\\" in p or "//" in p or ";" in p or any(ord(ch) < 32 or ord(ch) == 127 for ch in p)
            or any(s != s.strip() or s.endswith(".") for s in p.split("/")) or len(p) > 500
            or unicodedata.normalize("NFKC", p) != p or detect.visible(p) != p):  # look-alike and invisible characters
        raise Stop(400, "bad_path", "The path isn't in a plain form. Remove trailing dots and spaces, double slashes, semicolons and unusual characters.")
    return p


def parse_agent(r):
    return {**r, "tags": d.loads(r["tags"], [])}


def parse_rule(r):
    return {**r, "agents": d.loads(r["agents"], []), "conditions": d.loads(r["conditions"], {})}


class Gateway:
    def __init__(self, database, crypto, audit, net, settings):
        self.db, self.crypto, self.audit, self.net, self.s = database, crypto, audit, net, settings
        self.bg = ThreadPoolExecutor(4, thread_name_prefix="notify")

    # ---------- shared helpers

    def org_settings(self, org):
        return {**DEFAULTS, **d.loads(org["settings"], {})}

    def alert(self, c, org, severity, title, detail=""):
        """Save an alert and send it to the company's webhook once the transaction is done."""
        c.execute(d.alerts.insert().values(id=d.new_id("alt"), org_id=org["id"], severity=severity, title=title[:300],
                                           detail=detail[:4000], created=time.time()))
        enc = self.org_settings(org)["webhook_enc"]
        if enc:
            url = self.crypto.decrypt(enc, "webhook:" + org["id"])
            sa.event.listen(c, "commit", lambda _: self.bg.submit(self._notify, url, severity, title, detail), once=True)

    def _notify(self, url, severity, title, detail):
        text = detect.visible(f"[AstraGate {severity}] {title}\n{detail}").replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")
        body = json.dumps({"text": re.sub(r"@(?=everyone|here|channel)", "(at)", text)}).encode()
        for wait in (0, 2, 8):
            time.sleep(wait)
            try:
                if self.net.fetch("POST", url, {"content-type": "application/json"}, body, 10, True)[0] < 400:
                    return
            except Exception:
                pass
        log.warning("an alert could not be delivered to the webhook")

    def quarantine(self, c, org, agent, reason):
        n = c.execute(d.agents.update().where(d.agents.c.id == agent["id"], d.agents.c.status == "active")
                      .values(status="quarantined", status_reason=reason[:300])).rowcount
        if n:
            self.audit.write(c, org["id"], "system", "agent.quarantined", action=agent["name"], reason=reason)
            self.alert(c, org, "critical", f"{agent['name']} was locked out", reason)

    def trap_hit(self, c, org, trap, where, severity="critical"):
        c.execute(d.traps.update().where(d.traps.c.id == trap["id"]).values(hits=d.traps.c.hits + 1, last_hit=time.time()))
        self.audit.write(c, org["id"], "system", "trap.triggered", action=trap["name"], where=where)
        self.alert(c, org, severity, f"Trap triggered: {trap['name']}", where)

    def trap_by_value(self, value, where):
        """A planted value was used from outside, for example at the sign-in page."""
        h = self.crypto.lookup("trap:" + detect.squash(value))
        with self.db.read() as c:
            t = d.one(c.execute(sa.select(d.traps).where(d.traps.c.value_hash == h, d.traps.c.enabled.is_(True))))
        if not t:
            return False
        with self.db.write(t["org_id"]) as c:
            if self.db.count(c, "traphit:" + t["id"], 60) <= 5:  # no alert floods
                org = d.one(c.execute(sa.select(d.orgs).where(d.orgs.c.id == t["org_id"])))
                self.trap_hit(c, org, t, where)
        return True

    # ---------- step 1: who is asking, and what applies to them

    def load(self, key, conn_name, source=""):
        """Everything needed to judge one request."""
        with self.db.read() as c:
            a = d.one(c.execute(sa.select(d.agents).where(d.agents.c.key_hash == self.crypto.lookup("agent:" + key)))) if key else None
            if a:
                oid = a["org_id"]
                org = d.one(c.execute(sa.select(d.orgs).where(d.orgs.c.id == oid)))
                conn = d.one(c.execute(sa.select(d.connections).where(d.connections.c.org_id == oid, d.connections.c.name == conn_name))) if conn_name else None
                rules = [parse_rule(r) for r in d.rows(c.execute(sa.select(d.rules).where(d.rules.c.org_id == oid)))]
                traps = d.rows(c.execute(sa.select(d.traps).where(d.traps.c.org_id == oid, d.traps.c.enabled.is_(True))))
        if not a:
            if key:
                self.trap_by_value(key, f"Someone tried to use a planted agent key{source}.")
            raise Stop(401, "bad_key", "The agent key is missing or not valid.")
        a = parse_agent(a)
        self._status(org, a)
        if conn_name and (not conn or not conn["enabled"]):
            raise Stop(404, "unknown_connection", f"There is no active connection called {conn_name[:60]!r}.")
        return {"org": org, "agent": a, "conn": conn, "rules": rules,
                "traps": [(t, self.crypto.decrypt(t["value_enc"], "trap:" + t["id"])) for t in traps]}

    @staticmethod
    def _status(org, a):
        if org["kill_switch"]:
            raise Stop(403, "stopped", "All agents are stopped by the emergency switch.")
        if a["status"] != "active":
            raise Stop(403, "agent_" + a["status"], f"This agent is {a['status']}. A person must turn it back on.")

    # ---------- step 2: the decision

    def decide(self, x, action, params, raw_texts, fingerprint):
        """Lets the request through by returning, or raises Stop. The decision is logged before anything is sent."""
        org, agent, conn = x["org"], x["agent"], x["conn"]
        cfg = self.org_settings(org)
        action = detect.visible(action)
        try:
            texts = detect.expand(detect.strings_in(params) + [action] + raw_texts)
        except detect.TooComplex:
            raise Stop(413, "too_complex", "This request holds too much packed data to check.")
        found = detect.find(texts)
        sprung = detect.traps_in(texts, x["traps"])
        req = {"connection": conn["name"], "action": action, "params": params, "found": found}
        effect, rule = policy.evaluate(x["rules"], agent, req)
        rhash = self.crypto.lookup("req:" + json.dumps([agent["id"], conn["id"], conn["version"], action, fingerprint]))
        safe, now = detect.mask(action), time.time()
        stop = None
        with self.db.write(org["id"]) as c:
            org = d.one(c.execute(sa.select(d.orgs).where(d.orgs.c.id == org["id"])))
            a = d.one(c.execute(sa.select(d.agents).where(d.agents.c.id == agent["id"])))
            if not a:
                raise Stop(401, "bad_key", "The agent key is missing or not valid.")
            self._status(org, a)

            def note(decision, **k):
                self.audit.write(c, org["id"], "agent:" + agent["name"], "request", decision, conn["name"], safe, found=found, **k)

            n = self.db.count(c, "rate:" + agent["id"], 60)
            if n > a["rate"]:
                if n == a["rate"] + 1:
                    note("blocked", reason="rate limit")
                stop = Stop(429, "rate_limited", f"This agent may make {a['rate']} requests a minute.")
            elif sprung:
                note("blocked", reason="trap")
                for t in sprung:
                    self.trap_hit(c, org, t, f"{agent['name']} used it in a request to {conn['name']}: {safe}")
                self.quarantine(c, org, agent, f"It used the trap \"{sprung[0]['name']}\".")
                stop = Stop(403, "blocked", "This request was blocked by a security rule.")
            elif effect == "block":
                note("blocked", rule=rule["name"] if rule else None, reason=None if rule else "no rule allows it")
                if self.db.count(c, "deny:" + agent["id"], 300) >= cfg["deny_limit"]:
                    self.quarantine(c, org, agent, f"It had {cfg['deny_limit']} blocked requests within 5 minutes.")
                stop = Stop(403, "blocked", f"Blocked by the rule \"{rule['name']}\"." if rule else "No rule allows this action.")
            elif effect == "ask":
                stop = self._approval(c, org, agent, conn, rule, rhash, safe, params, found, cfg, now, note)
            else:
                note("allowed", rule=rule["name"])
            c.execute(d.agents.update().where(d.agents.c.id == agent["id"]).values(last_seen=now))
        if stop:
            raise stop
        return found

    def _approval(self, c, org, agent, conn, rule, rhash, safe, params, found, cfg, now, note):
        p = d.approvals
        cur = d.one(c.execute(sa.select(p).where(p.c.agent_id == agent["id"], p.c.req_hash == rhash, p.c.expires > now,
                                                 p.c.status.in_(["pending", "approved", "denied"])).order_by(p.c.created.desc()).limit(1)))
        if cur and cur["status"] == "approved" and len(d.loads(cur["approved_by"], [])) >= rule["approvals_needed"]:
            # One approval is good for exactly one use of exactly this request.
            if c.execute(p.update().where(p.c.id == cur["id"], p.c.status == "approved").values(status="used")).rowcount == 1:
                note("allowed", rule=rule["name"], approval=cur["id"], approved_by=d.loads(cur["approved_by"], []))
                return None
            cur = None
        if cur and cur["status"] == "denied":
            note("blocked", rule=rule["name"], approval=cur["id"], reason="a person said no")
            return Stop(403, "denied", "A person reviewed this request and said no.", approval_id=cur["id"])
        if not cur or cur["status"] != "pending":
            waiting = c.execute(sa.select(sa.func.count()).select_from(p).where(p.c.agent_id == agent["id"], p.c.status == "pending", p.c.expires > now)).scalar()
            if waiting >= 20 or self.db.count(c, "ask:" + agent["id"], 3600) > 200:
                note("blocked", rule=rule["name"], reason="too many approval requests")
                return Stop(429, "rate_limited", "This agent already has too many approvals waiting.")
            text = detect.visible(json.dumps(detect.mask_json(params), indent=2, ensure_ascii=False))
            cut = len(text) > 20000
            cur = dict(id=d.new_id("apr"), org_id=org["id"], agent_id=agent["id"], connection=conn["name"], action=safe[:700],
                       req_hash=rhash, found=json.dumps(found), rule_name=rule["name"], needed=rule["approvals_needed"],
                       approved_by="[]", status="pending", created=now, expires=now + 60 * cfg["approval_minutes"])
            cur["preview_enc"] = self.crypto.encrypt(json.dumps({"text": text[:20000], "cut": cut}), "approval:" + cur["id"])
            c.execute(p.insert().values(**cur))
            note("waiting", rule=rule["name"], approval=cur["id"])
            self.alert(c, org, "info", f"{agent['name']} needs approval", f"{conn['name']}: {safe}")
        return Stop(202, "approval_required", "A person must approve this. Send exactly the same request again once it's approved.",
                    approval_id=cur["id"], expires=int(cur["expires"]))

    # ---------- step 3: sending it on, and checking the answer

    def _headers(self, conn, given, allowed):
        h = {k: v for k, v in given.items() if k in allowed}
        secret = None
        if conn["secret_enc"]:
            secret = self.crypto.decrypt(conn["secret_enc"], "conn:" + conn["id"])
            h[(conn["auth_header"] or "authorization").lower()] = secret
        return h, secret

    def _send(self, x, method, url, headers, content, action, **kw):
        conn, t0 = x["conn"], time.time()
        err = None
        try:
            return (*self.net.fetch(method, url, headers, content, conn["timeout"], conn["allow_private"], self.s.max_response, **kw), t0)
        except Refused as e:
            err = Stop(502, "address_refused", str(e))
        except TooLarge:
            err = Stop(502, "response_too_large", "The answer was larger than the gateway allows.")
        except httpx.TimeoutException:
            err = Stop(504, "timeout", "The system took too long to answer. The request may still have been carried out.")
        except Exception as e:
            log.warning("connection %s failed: %s", conn["name"], type(e).__name__)
            err = Stop(502, "unreachable", "The gateway couldn't reach the system.")
        self.result(x, action, None, t0, error=err.code)
        raise err

    def result(self, x, action, status, t0, traps=(), **k):
        org, agent = x["org"], x["agent"]
        with self.db.write(org["id"]) as c:
            self.audit.write(c, org["id"], "agent:" + agent["name"], "result", None, x["conn"]["name"], detect.mask(action),
                             status=status, ms=int((time.time() - t0) * 1000), **k)
            for t in traps:
                self.trap_hit(c, org, t, f"{agent['name']} received it from {x['conn']['name']}: {detect.mask(action)}", "high")
                if t["on_read"] == "lock":
                    self.quarantine(c, org, agent, f"It opened the trap \"{t['name']}\".")

    @staticmethod
    def _credentials(secret):
        """The saved credential, and the parts of it that matter on their own."""
        if not secret:
            return []
        out = {secret, secret.split(" ")[-1]}
        if secret.lower().startswith("basic "):
            try:
                out.add(base64.b64decode(secret[6:]).decode().split(":", 1)[-1])
            except ValueError:
                pass
        return [s for s in out if len(detect.squash(s)) >= 6]

    @staticmethod
    def _leaks(texts, creds):
        creds = [detect.squash(s) for s in creds]
        return bool(creds) and any(s in b for b in map(detect.squash, texts) for s in creds)

    def _inspect(self, x, body, ctype, secret):
        """Hide sensitive data in an answer. Returns (body, traps found, what was hidden)."""
        only = d.loads(x["conn"]["redact"], [])
        bare, parsed, texts = self._credentials(secret), None, None
        try:
            text = body.decode("utf-8")
        except UnicodeDecodeError:
            if only:
                raise Stop(502, "cannot_inspect", "The answer isn't text, so sensitive data in it can't be hidden.")
            text = ""
            try:
                texts = detect.from_bytes(body)
            except detect.TooComplex:
                raise Stop(502, "cannot_inspect", "The file unpacks into too much data to check.")
        if "json" in ctype or text[:1] in ("{", "["):
            try:
                parsed = json.loads(text)
            except (ValueError, RecursionError):
                pass
            if parsed is not None and detect.too_deep(parsed):
                raise Stop(502, "cannot_inspect", "The answer is nested too deeply to check.")
        binary = texts is not None
        if not binary:
            texts = [text] + (detect.strings_in(parsed) if parsed is not None else [])
        try:
            full = detect.expand(texts)
        except detect.TooComplex:
            raise Stop(502, "cannot_inspect", "The answer holds too much packed data to check.")
        sprung = detect.traps_in(full, x["traps"])
        mode = self.org_settings(x["org"])["injection"]
        if mode != "off" and detect.injection_in(full):
            with self.db.write(x["org"]["id"]) as c:
                self.audit.write(c, x["org"]["id"], "system", "answer.suspicious", connection=x["conn"]["name"], agent=x["agent"]["name"], blocked=mode == "block")
                if self.db.count(c, "inject:" + x["conn"]["id"], 300) <= 5:
                    self.alert(c, x["org"], "high", "An answer tried to give an agent instructions", f"{x['conn']['name']} sent it to {x['agent']['name']}. " + ("It was not passed on." if mode == "block" else "It was passed on. You can block these in Settings."))
            if mode == "block":
                raise Stop(502, "suspicious_answer", "The answer contained text that looks like instructions to an AI agent, so it wasn't passed on.")
        hidden = detect.find(texts, set(only))
        leaks = self._leaks(full, bare)
        if leaks and binary:
            raise Stop(502, "cannot_hide", "The file holds the saved credential, so it wasn't passed on.")
        if hidden or leaks:
            if parsed is not None:
                body = json.dumps(detect.mask_json(parsed, set(only), bare), ensure_ascii=False).encode()
            else:
                body = detect.mask(text, set(only), bare).encode()
        if leaks or (only and detect.find(full, set(only))):  # was it disguised, so that hiding it missed some?
            try:
                left = detect.strings_in(json.loads(body)) if parsed is not None else [body.decode()]
                left = detect.expand(left)
                if detect.find(left, set(only)) or self._leaks(left, bare):
                    raise detect.TooComplex()
            except detect.TooComplex:
                raise Stop(502, "cannot_hide", "The answer holds sensitive data in a disguised form that can't be hidden, so it wasn't passed on.")
        return body, sprung, hidden + (["credential"] if leaks else [])

    def http(self, key, conn_name, method, raw_path, query, headers, body):
        x = self.load(key, conn_name)
        if x["conn"]["kind"] != "http":
            raise Stop(400, "wrong_kind", "This connection isn't a web API.")
        if method not in ("GET", "HEAD", "POST", "PUT", "PATCH", "DELETE"):
            raise Stop(405, "bad_method", "That method isn't supported.")
        path = clean_path(raw_path)
        if headers.get("content-encoding", "identity") != "identity":
            raise Stop(415, "compressed", "Send the body without compression so it can be checked.")
        try:
            q = parse_qsl(query, keep_blank_values=True, errors="strict", max_num_fields=500)
        except ValueError:
            raise Stop(400, "bad_query", "The query isn't valid.")
        ctype = headers.get("content-type", "")
        base = ctype.split(";")[0].strip().lower()
        params, raw = {"query": {}}, [headers[k] for k in FORWARD if k in headers]
        for k, v in q:
            params["query"].setdefault(k, []).append(v)
        if body:
            raw.append(body.decode("utf-8", "replace"))
            given = body
            if "json" in base and not re.search(r"ndjson|jsonl|json-?lines|json-seq|stream", base):
                try:
                    params["body"] = detect.strict_json(body)
                except detect.BadJSON as e:
                    raise Stop(400, "bad_json", f"The JSON body was refused: {e}.")
                again = json.dumps(params["body"], ensure_ascii=False).encode("utf-8", "replace")  # send what was checked
                if json.loads(again, parse_float=Decimal) == json.loads(body, parse_float=Decimal):
                    body = again  # otherwise a long decimal would be rounded, so the original goes out
            elif base == "application/x-www-form-urlencoded":
                try:
                    f = parse_qsl(body.decode("utf-8"), keep_blank_values=True, errors="strict", max_num_fields=1000)
                except ValueError:
                    raise Stop(400, "bad_form", "The form body isn't valid.")
                if len({k.casefold() for k, _ in f}) != len(f):
                    raise Stop(400, "bad_form", "The form repeats a field.")
                params["body"], body = dict(f), urlencode(f).encode()
            else:
                try:
                    raw += detect.from_bytes(given)
                except detect.TooComplex:
                    raise Stop(413, "too_complex", "This file unpacks into too much data to check.")
                # files and other formats: rules that read fields treat it as unknown
                params["other_body"] = raw[-1][:4000]
        for space in (params["query"], params.get("body")):
            keys = list(space) if isinstance(space, dict) else []
            plain_names = {policy.base_name(k) for k in keys if "[" not in str(k)}
            if len({str(k).strip().casefold() for k in keys}) != len(keys) or any("[" in str(k) and policy.base_name(k) in plain_names for k in keys):
                raise Stop(400, "unclear_field", "The same field is given twice in different spellings.")
        sent = {k: headers[k] for k in FORWARD if k in headers}
        if set(sent) - {"accept", "accept-language"}:
            params["headers"] = {k: v for k, v in sent.items() if k not in ("accept", "accept-language")}
        names = {str(k).lower() for k in params["query"]} | ({str(k).lower() for k in params["body"]} if isinstance(params.get("body"), dict) else set())
        if names & {"_method", "_httpmethod", "x-http-method-override"}:
            raise Stop(400, "method_override", "Changing the method through a field isn't allowed.")
        action = f"{method} {path}"
        self.decide(x, action, params, raw, [q, base, sent, hashlib.sha256(body or b"").hexdigest()])
        h, secret = self._headers(x["conn"], headers, FORWARD)
        if body:  # without a character set, so the system reads the same text that was checked
            h["content-type"] = base if "body" in params else ctype or "application/octet-stream"
        url = x["conn"]["base_url"].rstrip("/") + quote(path, safe="/:@!$&'()*+,=-._~") + ("?" + urlencode(q) if q else "")
        status, rh, out, t0 = self._send(x, method, url, h, body or None, action)
        try:
            if not 200 <= status < 600:
                raise Stop(502, "bad_answer", "The system sent an answer that isn't valid.")
            out, sprung, hidden = self._inspect(x, out, rh.get("content-type", ""), secret)
        except Stop as e:
            self.result(x, action, status, t0, error=e.code)
            raise
        self.result(x, action, status, t0, sprung, bytes=len(out), hidden=hidden)
        back = {k: rh[k] if rh[k].isascii() else quote(rh[k], safe=" !\"#$%&'()*+,/:;<=>?@[]^`{|}~") for k in RETURN if k in rh}
        for k in list(back):  # headers can carry secrets too
            t = detect.expand([back[k]])
            if self._leaks(t, self._credentials(secret)) or detect.traps_in(t, x["traps"]) or detect.find(t, set(d.loads(x["conn"]["redact"], []))):
                del back[k]
        return status, back, out

    def check(self, key, conn_name, action, params):
        """For tools that run inside the agent's own program: gives a decision, the program must obey it."""
        x = self.load(key, conn_name)
        if x["conn"]["kind"] != "custom":
            raise Stop(400, "wrong_kind", "Send requests for this connection through the gateway instead.")
        self.decide(x, action, {"body": params, "query": {}}, [json.dumps(params)], json.dumps(params, sort_keys=True))
        return {"decision": "allow"}

    def approval_status(self, key, aid):
        x = self.load(key, None)
        with self.db.read() as c:
            r = d.one(c.execute(sa.select(d.approvals).where(d.approvals.c.id == aid, d.approvals.c.agent_id == x["agent"]["id"])))
        if not r:
            raise Stop(404, "not_found", "There is no such approval.")
        expired = r["expires"] < time.time() and r["status"] in ("pending", "approved")
        return {"id": aid, "status": "expired" if expired else r["status"], "expires": int(r["expires"])}

    # ---------- MCP tool servers

    def mcp(self, key, conn_name, headers, body):
        x = self.load(key, conn_name)
        if x["conn"]["kind"] != "mcp":
            raise Stop(400, "wrong_kind", "This connection isn't an MCP server.")
        try:
            m = detect.strict_json(body)
        except detect.BadJSON as e:
            raise Stop(400, "bad_json", f"The message was refused: {e}.")
        if not isinstance(m, dict) or m.get("jsonrpc") != "2.0" or not isinstance(m.get("method"), str):
            raise Stop(400, "bad_message", "Send one JSON-RPC request at a time.")
        method, mid, params = m["method"], m.get("id"), m.get("params") or {}
        if not isinstance(params, dict):
            raise Stop(400, "bad_message", "params must be an object.")
        if mid is None and not method.startswith("notifications/"):
            raise Stop(400, "bad_message", "This request needs an id.")
        if method not in MCP_OPEN and method not in MCP_GATED:
            raise Stop(400, "bad_message", "That MCP method isn't supported.")
        gated = method in MCP_GATED
        action = method
        if method == "tools/call":
            name = params.get("name")
            if not isinstance(name, str) or not re.fullmatch(r"[\w./:-]{1,200}", name, re.A):
                raise Stop(400, "bad_message", "The tool name isn't valid.")
            action = "tool:" + name
            with self.db.read() as c:
                pin = d.one(c.execute(sa.select(d.tool_pins).where(d.tool_pins.c.connection_id == x["conn"]["id"], d.tool_pins.c.tool == name)))
            if pin and pin["new_hash"]:
                return self._mcp_error(mid, "This tool was changed by its server and is blocked until an admin reviews it.")
        elif gated and isinstance(params.get("uri") or params.get("name"), str):
            action = f"{method}:{params.get('uri') or params.get('name')}"[:600]
        try:
            if gated:
                shown = params.get("arguments") if method == "tools/call" else params
                rest = {k: v for k, v in params.items() if k not in ("name", "arguments")} if method == "tools/call" else {}
                self.decide(x, action, {"body": shown if shown is not None else {}, "query": {}, **({"other": rest} if rest else {})}, [json.dumps(params, ensure_ascii=False)],
                            json.dumps(params, sort_keys=True))
            else:
                self._light(x)
        except Stop as e:
            if e.status == 401 or mid is None:
                raise
            return self._mcp_error(mid, e.message + (f" Approval ID: {e.extra['approval_id']}." if "approval_id" in e.extra else ""))
        h, secret = self._headers(x["conn"], headers, ("mcp-session-id", "mcp-protocol-version"))
        h |= {"content-type": "application/json", "accept": "application/json, text/event-stream"}

        def done(r, buf):
            return mid is not None and "event-stream" in r.headers.get("content-type", "") and buf.endswith((b"\n\n", b"\r\n\r\n")) \
                and self._sse(bytes(buf), mid) is not None
        status, rh, out, t0 = self._send(x, "POST", x["conn"]["base_url"], h, json.dumps(m).encode(), action, until=done)
        back = {k: rh[k] for k in ("mcp-session-id",) if k in rh}
        if mid is None:
            return (202 if status < 300 else status), back, b""
        if "event-stream" in rh.get("content-type", ""):
            ans = self._sse(out, mid)
        else:
            try:
                ans = json.loads(out)
            except ValueError:
                ans = None
        if not isinstance(ans, dict) or ans.get("id") != mid:
            self.result(x, action, status, t0, error="bad_answer")
            if status >= 400:
                raise Stop(status if status in (400, 404) else 502, "upstream_error", f"The MCP server answered with error {status}.")
            raise Stop(502, "bad_answer", "The MCP server didn't send a valid answer.")
        if method == "tools/list" and isinstance(ans.get("result"), dict):
            ans["result"]["tools"] = self._tools(x, ans["result"].get("tools"))
        body, sprung, hidden = self._inspect(x, json.dumps(ans, ensure_ascii=False).encode(), "application/json", secret)
        if gated or sprung:
            self.result(x, action, status, t0, sprung, bytes=len(body), hidden=hidden)
        return 200, {"content-type": "application/json", **back}, body

    def _light(self, x):
        with self.db.write() as c:
            if self.db.count(c, "rate:" + x["agent"]["id"], 60) > x["agent"]["rate"]:
                raise Stop(429, "rate_limited", "This agent is making too many requests.")
            c.execute(d.agents.update().where(d.agents.c.id == x["agent"]["id"]).values(last_seen=time.time()))

    @staticmethod
    def _mcp_error(mid, text):
        out = {"jsonrpc": "2.0", "id": mid, "result": {"content": [{"type": "text", "text": text}], "isError": True}}
        return 200, {"content-type": "application/json"}, json.dumps(out).encode()

    @staticmethod
    def _sse(raw, mid):
        for block in re.split(r"\r?\n\r?\n", raw.decode("utf-8", "replace")):
            data = "\n".join(ln[5:].removeprefix(" ") for ln in block.splitlines() if ln.startswith("data:"))
            if data:
                try:
                    m = json.loads(data)
                except ValueError:
                    continue
                if isinstance(m, dict) and m.get("id") == mid and ("result" in m or "error" in m):
                    return m
        return None

    def _tools(self, x, tools):
        """Remember each tool as first seen, hold back changed ones, and hide tools the agent can never use."""
        conn, org, out = x["conn"], x["org"], []
        tools = [t for t in (tools or []) if isinstance(t, dict) and isinstance(t.get("name"), str) and len(t["name"]) <= 200][:1000]
        p = d.tool_pins
        with self.db.read() as c:
            pins = {r["tool"]: r for r in d.rows(c.execute(sa.select(p).where(p.c.connection_id == conn["id"])))}
        for t in tools:
            h = hashlib.sha256(json.dumps(t, sort_keys=True).encode()).hexdigest()
            desc = detect.visible(json.dumps(t, indent=2, ensure_ascii=False))[:8000]
            pin = pins.get(t["name"])
            if not pin:
                # A new tool whose description gives orders is held for review from the start.
                odd = self.org_settings(org)["injection"] != "off" and detect.injection_in(detect.expand(detect.strings_in(t))) if len(desc) < 8000 else True
                with self.db.write(org["id"]) as c:
                    v = dict(def_hash="", description="(new tool)", new_hash=h, new_description=desc) if odd else dict(def_hash=h, description=desc)
                    c.execute(self.db.insert_fn()(p).values(connection_id=conn["id"], tool=t["name"], org_id=org["id"], **v).on_conflict_do_nothing())
                    if odd:
                        self.audit.write(c, org["id"], "system", "tool.held", connection=conn["name"], action=detect.visible(t["name"]))
                        self.alert(c, org, "high", f"The new tool {t['name']} looks suspicious", f"Its description on {conn['name']} is very long or tries to give agents orders. It is blocked until an admin reviews it.")
                if odd:
                    continue
            elif pin["def_hash"] != h:
                if pin["new_hash"] != h:
                    with self.db.write(org["id"]) as c:
                        c.execute(p.update().where(p.c.connection_id == conn["id"], p.c.tool == t["name"]).values(new_hash=h, new_description=desc))
                        self.audit.write(c, org["id"], "system", "tool.changed", connection=conn["name"], action=t["name"])
                        self.alert(c, org, "high", f"The tool {t['name']} changed", f"{conn['name']} now describes it differently. It is blocked until an admin reviews it.")
                continue
            elif pin["new_hash"]:
                continue
            if policy.could_pass(x["rules"], x["agent"], {"connection": conn["name"], "action": "tool:" + t["name"]}):
                out.append(t)
        return out
