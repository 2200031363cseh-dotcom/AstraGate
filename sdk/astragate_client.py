"""Small Python helper for agents. Needs only the standard library.

    gate = AstraGate("https://gate.example.com", "AGENT_KEY")
    customer = gate.request("crm", "GET", "/customers/42")
    gate.check("app", "refund", {"amount": 50})     # raises Blocked unless it's allowed
"""
import json
import time
import urllib.error
import urllib.request


GATE_HEADER = "x-astragate"  # only AstraGate itself can send this


class Blocked(Exception):
    def __init__(self, code, message):
        super().__init__(message)
        self.code = code


class AstraGate:
    def __init__(self, url, key, timeout=60):
        self.url, self.key, self.timeout = url.rstrip("/"), key, timeout

    def _call(self, method, path, body=None):
        data = None if body is None else json.dumps(body).encode()
        rq = urllib.request.Request(self.url + path, data, {"Authorization": "Bearer " + self.key, "Content-Type": "application/json"}, method=method)
        try:
            with urllib.request.urlopen(rq, timeout=self.timeout) as r:
                raw, st, head = r.read(), r.status, r.headers
        except urllib.error.HTTPError as e:
            raw, st, head = e.read(), e.code, e.headers
        return st, (json.loads(raw) if raw and "json" in head.get("content-type", "") else raw), head

    def _run(self, method, path, body, wait):
        end = time.time() + wait
        while True:
            st, out, head = self._call(method, path, body)
            err = out.get("error") if head.get(GATE_HEADER) and isinstance(out, dict) else None
            if not (st == 202 and isinstance(err, dict) and err.get("code") == "approval_required"):
                if st >= 400:
                    err = err if isinstance(err, dict) else {}
                    raise Blocked(err.get("code", f"http_{st}"), err.get("message", f"The system answered with error {st}."))
                return out
            while True:  # wait for a person, then send exactly the same request again
                if time.time() > end:
                    raise Blocked("approval_required", f"Still waiting for approval {err['approval_id']}.")
                time.sleep(3)
                if self._call("GET", "/v1/approvals/" + err["approval_id"])[1].get("status") != "pending":
                    break

    def request(self, connection, method, path, body=None, wait=0):
        """Call a connected web API. `wait` is how many seconds to wait for a person's approval."""
        return self._run(method, f"/gw/{connection}{path}", body, wait)

    def check(self, connection, action, params=None, wait=0):
        """Ask before doing something inside your own program. Raises Blocked unless it's allowed."""
        self._run("POST", "/v1/check", {"connection": connection, "action": action, "params": params or {}}, wait)
        return True
