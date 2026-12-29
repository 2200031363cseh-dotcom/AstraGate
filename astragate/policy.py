"""The rules engine. Block beats ask-a-human, which beats allow. No matching rule means blocked."""
import math
import re
from datetime import datetime
from functools import lru_cache
from zoneinfo import ZoneInfo

from .detect import plain

OPS = ("==", "!=", ">", ">=", "<", "<=", "contains")
_MISSING = object()


def _fold(t):
    return t.lower().replace("\u0131", "i")


@lru_cache(4096)
def _compiled(p, ignore_case):
    """Turns a pattern into bit masks. Matching then takes the same short time whatever the pattern is."""
    toks, i = [], 0
    while i < len(p):
        if p[i] == "*":
            j = i
            while j < len(p) and p[j] == "*":
                j += 1
            toks.append(None if j - i > 1 else "")
            i = j
        else:
            toks += list(_fold(p[i]) if ignore_case else p[i])
            i += 1
    chars, any_, seg = {}, 0, 0
    for n, t in enumerate(toks):
        if t is None:
            any_ |= 1 << n
        elif t == "":
            seg |= 1 << n
        else:
            chars[t] = chars.get(t, 0) | 1 << n
    return chars, any_, seg, 1 << len(toks)


def match(pattern, value, ignore_case=False):
    """`*` stands for anything except a slash, `**` for anything at all."""
    chars, any_, seg, end = _compiled(pattern, ignore_case)
    stars = any_ | seg
    now = 1
    now |= (now & stars) << 1
    for ch in _fold(value) if ignore_case else value:
        now = (now & chars.get(ch, 0)) << 1 | now & any_ | (now & seg if ch != "/" else 0)
        now |= (now & stars) << 1
        if not now:
            return False
    return bool(now & end)


def action_match(rule, action):
    if rule["effect"] == "allow":
        return match(rule["action"], action)
    # Restrictive rules also catch other letter case and a trailing slash.
    forms = {action, action.rstrip("/"), action + "/"}
    if action.startswith("HEAD "):  # HEAD reveals much of what GET does
        forms |= {"GET" + f[4:] for f in forms}
    return any(match(rule["action"], f, True) for f in forms)


def agent_match(patterns, agent):
    return any(p[4:] in agent["tags"] if p.startswith("tag:") else match(p, agent["name"], True) for p in patterns)


def _values(obj, path):
    cur = [obj]
    for part in path.split("."):
        nxt = []
        for o in cur:
            if part == "*" and isinstance(o, list):
                nxt += o
            elif part == "*" and isinstance(o, dict):
                nxt += list(o.values())
            elif isinstance(o, dict) and part in o:
                nxt.append(o[part])
            elif isinstance(o, list) and part.isdigit() and int(part) < len(o):
                nxt.append(o[int(part)])
            else:
                nxt.append(_MISSING)
        cur = nxt
    if path.startswith("query."):
        cur = [x for v in cur for x in (v if isinstance(v, list) else [v])]
    return cur


_NUMBER = re.compile(r"-?\d{1,300}(?:\.\d{1,300})?(?:[eE][+-]?\d{1,3})?", re.A)


def _number(v):
    """Only plain numbers that every program reads the same way."""
    if isinstance(v, bool) or not isinstance(v, (int, float, str)) or (isinstance(v, str) and not _NUMBER.fullmatch(v)):
        return None
    try:
        n = float(v)
    except (ValueError, OverflowError):
        return None
    return n if math.isfinite(n) else None


def _tidy(t):
    return plain(str(t)).strip().casefold()


def _cmp(have, op, want, strict):
    """True or false, or None when it can't be told for sure. Restrictive rules look past case, spaces and look-alike letters."""
    if have is _MISSING or have is None or isinstance(have, dict):
        return None
    if op == "contains":
        if not isinstance(have, (str, list)):
            return None
        items = [have] if isinstance(have, str) else [str(x) for x in have]
        return any(_tidy(want) in _tidy(x) if strict else str(want).lower() in x.lower() for x in items) if isinstance(have, str) \
            else any(_tidy(want) == _tidy(x) if strict else str(want) == x for x in items)
    if isinstance(have, list):
        return None
    a, b = _number(have), _number(want)
    if op in ("==", "!="):
        if a is not None and b is not None:
            same = a == b
        elif isinstance(have, bool):
            same = str(have).lower() == str(want).lower()
        else:
            same = _tidy(have) == _tidy(want) if strict or op == "!=" else str(have) == str(want)
        return same if op == "==" else not same
    if a is None or b is None:
        return None
    return {">": a > b, ">=": a >= b, "<": a < b, "<=": a <= b}[op]


def base_name(k):
    return str(k).split("[")[0].strip().casefold()


def _twice(params, path):
    """Is the field given in both the address and the body? Programs disagree on which one counts."""
    space, name = path.split(".")[:2]
    other = params.get("body" if space == "query" else "query")
    return isinstance(other, dict) and base_name(name) in {base_name(k) for k in other}


def conditions_match(rule, req, now=None):
    c, strict = rule["conditions"], rule["effect"] != "allow"
    if c.get("data"):
        if not set(c["data"]) & set(req["found"]):
            return False
    if c.get("hours"):
        t = now or datetime.now(ZoneInfo(c["hours"].get("tz", "UTC")))
        a, b, x = c["hours"]["from"], c["hours"]["to"], t.strftime("%H:%M")
        inside = a <= x < b if a <= b else (x >= a or x < b)
        if inside == bool(c["hours"].get("outside")):
            return False
    for f in c.get("fields", []):
        res = [None] if _twice(req["params"], f["field"]) else [_cmp(v, f["op"], f["value"], strict) for v in _values(req["params"], f["field"])]
        # When a field is missing or unreadable, restrictive rules apply and allow rules don't.
        if strict:
            if not any(r is None or r for r in res) and res:
                return False
        elif not res or not all(r is True for r in res):
            return False
    return True


def evaluate(rules, agent, req):
    """Returns (effect, the rule that decided it). No rule at all gives ("block", None)."""
    hit = {}
    for r in _applicable(rules, agent, req):
        if conditions_match(r, req):
            cur = hit.get(r["effect"])
            if cur is None or (r["effect"] == "ask" and r["approvals_needed"] > cur["approvals_needed"]):
                hit[r["effect"]] = r
    for e in ("block", "ask", "allow"):
        if e in hit:
            return e, hit[e]
    return "block", None


def could_pass(rules, agent, req):
    """Is there any way this action could be let through? Used to hide tools an agent can never use."""
    found = _applicable(rules, agent, req)
    return (any(r["effect"] != "block" for r in found)
            and not any(r["effect"] == "block" and not r["conditions"] for r in found))


def _applicable(rules, agent, req):
    return [r for r in rules if r["enabled"] and agent_match(r["agents"], agent)
            and match(r["connection"], req["connection"], True) and action_match(r, req["action"])]


def rule_problem(r):
    if r["effect"] not in ("allow", "ask", "block"):
        return "Choose allow, ask or block."
    if not r["agents"]:
        return "Choose at least one agent."
    for p in [*r["agents"], r["connection"], r["action"]]:
        if not p or len(p) > 300 or p.replace("**", "*").count("*") > 6:
            return "A pattern is empty, too long or has too many wildcards."
    c = r["conditions"]
    if set(c) - {"data", "hours", "fields"}:
        return "Unknown condition."
    from .detect import DETECTORS
    if set(c.get("data", [])) - set(DETECTORS):
        return "Unknown data type."
    if c.get("hours"):
        h = c["hours"]
        if not all(re.fullmatch(r"([01]\d|2[0-3]):[0-5]\d", str(h.get(k, ""))) for k in ("from", "to")):
            return "Times must look like 09:00."
        if h["from"] == h["to"]:
            return "The start and end time are the same, so the rule would never apply."
        try:
            ZoneInfo(h.get("tz", "UTC"))
        except Exception:
            return "Unknown time zone."
    for f in c.get("fields", []):
        if f.get("op") not in OPS or "value" not in f or not re.match(r"(body|query)\.", str(f.get("field", ""))):
            return "Fields start with body. or query. and need a comparison and a value."
        if f["op"] in (">", ">=", "<", "<="):
            try:
                float(f["value"])
            except (TypeError, ValueError):
                return "Greater-than and less-than need a number."
    if not 1 <= r["approvals_needed"] <= 5:
        return "Approvals needed must be 1 to 5."
    return None
