"""Kills the server in the middle of work, again and again, and checks that nothing is lost or let through."""
import http.client
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
PORT, UP, got = 8792, 8793, []


class Up(BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass

    def do_GET(self):
        got.append(self.path)
        self.send_response(200)
        self.send_header("content-length", "2")
        self.end_headers()
        self.wfile.write(b"{}")
    do_POST = do_GET


def call(m, p, b=None, h=None):
    c = http.client.HTTPConnection("127.0.0.1", PORT, timeout=15)
    c.request(m, p, None if b is None else json.dumps(b), {"content-type": "application/json", **(h or {})})
    r = c.getresponse()
    out = r.status, dict(r.getheaders()), r.read()
    c.close()
    return out


def main():
    d = tempfile.mkdtemp()
    srv = ThreadingHTTPServer(("127.0.0.1", UP), Up)
    srv.handle_error = lambda *a: None  # the server is killed on purpose
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    env = {**os.environ, "ASTRAGATE_DATA_DIR": d, "ASTRAGATE_DATABASE_URL": sys.argv[1] if len(sys.argv) > 1 else ""}

    def boot():
        p = subprocess.Popen([sys.executable, "-W", "ignore", "-m", "astragate", "serve", "--local", "--port", str(PORT), "--workers", "1"], cwd=ROOT, env=env, stdout=open(d + "/log", "a"), stderr=subprocess.STDOUT)
        for _ in range(100):
            try:
                if call("GET", "/readyz")[0] == 200:
                    return p
            except OSError:
                time.sleep(0.1)
        raise SystemExit(open(d + "/log").read()[-3000:])
    p = boot()
    try:
        tok = re.search(r"^      (\S+)$", open(d + "/log").read(), re.M)[1]
        h = call("POST", "/api/setup", {"token": tok, "company": "A", "name": "O", "email": "o@acme.com", "password": "Violet-Harbor-92x"})[1]
        H = {"cookie": h["set-cookie"].split(";")[0]}
        H["x-csrf"] = json.loads(call("GET", "/api/me", h=H)[2])["csrf"]
        key = json.loads(call("POST", "/api/agents", {"name": "a", "rate": 100000}, H)[2])["key"]
        call("POST", "/api/connections", {"name": "crm", "kind": "http", "base_url": f"http://127.0.0.1:{UP}", "allow_private": True}, H)
        call("POST", "/api/rules", {"name": "r", "effect": "allow", "action": "GET /**"}, H)
        A = {"authorization": "Bearer " + key}
        stop, n = threading.Event(), [0]

        def work():
            while not stop.is_set():
                n[0] += 1
                try:
                    call("GET", f"/gw/crm/n{n[0]}", h=A)
                except (OSError, http.client.HTTPException):
                    time.sleep(0.02)
        ts = [threading.Thread(target=work) for _ in range(8)]
        [t.start() for t in ts]
        for i in range(8):
            time.sleep(0.6)
            p.kill()
            p.wait()
            p = boot()
        stop.set()
        [t.join() for t in ts]
        v = json.loads(call("POST", "/api/activity/verify", {}, H)[2])
        log = {json.loads(x)["action"] for x in call("GET", "/api/activity/export", h=H)[2].decode().splitlines() if '"allowed"' in x}
        missing = [x for x in got if "GET " + x not in log]
        ok = v["ok"] and not missing and len(got) > 100
        print("held " if ok else "BROKE", f"8 hard kills: {len(got)} requests reached the system, {len(missing)} missing from the log, chain intact: {v['ok']}")
        sys.exit(not ok)
    finally:
        p.kill()
        shutil.rmtree(d, ignore_errors=True)


if __name__ == "__main__":
    main()
