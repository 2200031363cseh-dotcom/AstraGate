"""Attacks a real running server over the network: python tests/attack_live.py [postgres-url]"""
import gzip
import http.client
import json
import os
import re
import shutil
import socket
import subprocess
import sys
import tempfile
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
PORT, UP = 8790, 8791
reached, results = [], []


class Slow(BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass

    def do_GET(self):
        reached.append(self.path)
        if "slow" in self.path:
            time.sleep(12)
        b = gzip.compress(b"0" * 300_000_000) if "bomb" in self.path else b'{"ok":true}'
        self.send_response(200)
        if "bomb" in self.path:
            self.send_header("content-encoding", "gzip")
        self.send_header("content-length", str(len(b)))
        self.end_headers()
        self.wfile.write(b)


def check(name, ok, info=""):
    results.append(ok)
    print(("held  " if ok else "BROKE ") + name, info)


def http_(method, path, body=None, headers=None, timeout=20):
    c = http.client.HTTPConnection("127.0.0.1", PORT, timeout=timeout)
    c.request(method, path, body if body is None or isinstance(body, bytes) else json.dumps(body), {"content-type": "application/json", **(headers or {})})
    r = c.getresponse()
    out = r.status, dict(r.getheaders()), r.read()
    c.close()
    return out


def raw(data, wait=3):
    s = socket.create_connection(("127.0.0.1", PORT))
    s.settimeout(wait)
    s.sendall(data)
    out = b""
    try:
        while (x := s.recv(65536)):
            out += x
    except OSError:
        pass
    s.close()
    return out


def main():
    d = tempfile.mkdtemp()
    srv = ThreadingHTTPServer(("127.0.0.1", UP), Slow)
    srv.request_queue_size = 300
    srv.handle_error = lambda *a: None  # clients that hang up are part of the test
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    env = {**os.environ, "ASTRAGATE_DATA_DIR": d, "ASTRAGATE_DATABASE_URL": sys.argv[1] if len(sys.argv) > 1 else ""}
    log = open(d + "/log", "w")
    p = subprocess.Popen([sys.executable, "-W", "ignore", "-m", "astragate", "serve", "--local", "--port", str(PORT)], cwd=ROOT, env=env, stdout=log, stderr=log)
    try:
        for _ in range(100):
            try:
                http_("GET", "/readyz")
                break
            except OSError:
                time.sleep(0.2)
        tok = re.search(r"^      (\S+)$", open(d + "/log").read(), re.M)[1]
        st, h, _ = http_("POST", "/api/setup", {"token": tok, "company": "A", "name": "O", "email": "o@acme.com", "password": "Violet-Harbor-92x"})
        H = {"cookie": h["set-cookie"].split(";")[0]}
        H["x-csrf"] = json.loads(http_("GET", "/api/me", headers=H)[2])["csrf"]

        def api(path, b, m="POST"):
            return json.loads(http_(m, "/api/" + path, b, H)[2])
        k, k2 = (api("agents", {"name": n, "rate": 100000})["key"] for n in ("one", "two"))
        api("connections", {"name": "crm", "kind": "http", "base_url": f"http://127.0.0.1:{UP}", "allow_private": True})
        api("rules", {"name": "r", "effect": "allow", "action": "GET /**"})
        api("rules", {"name": "b", "effect": "block", "action": "** /admin/**"})
        A = {"authorization": "Bearer " + k}

        # hidden second requests
        bad = f"GET /gw/crm/admin/x HTTP/1.1\r\nHost: x\r\nAuthorization: Bearer {k}\r\n\r\n"
        for name, head, body in (("length and chunked together", f"Content-Length: {len(bad) + 5}\r\nTransfer-Encoding: chunked", "0\r\n\r\n" + bad),
                                 ("two lengths", "Content-Length: 0\r\nContent-Length: 50", bad), ("odd chunked header", "Transfer-Encoding: xchunked", bad),
                                 ("header folding", "Transfer-Encoding:\r\n chunked", "0\r\n\r\n" + bad), ("space before colon", "Content-Length : 5", bad)):
            out = raw(f"GET /gw/crm/ok HTTP/1.1\r\nHost: x\r\nAuthorization: Bearer {k}\r\n{head}\r\n\r\n{body}".encode())
            check("request smuggling: " + name, not any("admin" in r for r in reached), out[:12].decode("latin-1"))
        check("header with a line break", b"evil" not in raw(f"GET /gw/crm/x%0d%0aevil:1 HTTP/1.1\r\nHost: x\r\nAuthorization: Bearer {k}\r\nConnection: close\r\n\r\n".encode()).split(b"\r\n\r\n")[0])
        check("giant header", b" 200 " not in raw(b"GET / HTTP/1.1\r\nHost: x\r\nX: " + b"a" * 300000 + b"\r\n\r\n")[:20])
        check("body larger than allowed", http_("POST", "/gw/crm/x", b"x" * 1_100_000, A)[0] == 413)

        # a compressed answer that unpacks to 300 MB
        def mem():
            return int(re.search(r"VmHWM:\s+(\d+)", open(f"/proc/{p.pid}/status").read())[1]) // 1024 if os.path.exists("/proc/self/status") else 0
        before = mem()
        st = http_("GET", "/gw/crm/bomb", headers=A)[0]
        check("compression bomb", st == 502 and mem() - before < 200, f"memory grew {mem() - before} MB")

        # many half-open connections
        socks = []
        for _ in range(400):
            s = socket.create_connection(("127.0.0.1", PORT))
            s.sendall(b"POST /api/login HTTP/1.1\r\nHost: x\r\nContent-Type: application/json\r\nContent-Length: 500\r\n\r\n{")
            socks.append(s)
        t = time.time()
        st = http_("GET", "/api/me", headers=H)[0]
        check("400 connections sending slowly", st == 200 and time.time() - t < 2, f"dashboard answered in {time.time() - t:.2f}s")
        for s in socks:
            s.close()

        # one agent tries to use up every worker with a slow system
        codes = []
        ts = [threading.Thread(target=lambda: codes.append(http_("GET", "/gw/crm/slow", headers=A, timeout=60)[0])) for _ in range(200)]
        [x.start() for x in ts]
        time.sleep(3)
        t = time.time()
        other = http_("GET", "/gw/crm/ok", headers={"authorization": "Bearer " + k2})[0]
        t1 = time.time() - t
        stop = http_("POST", "/api/kill", {"on": True}, H)[0]
        t2 = time.time() - t - t1
        after = http_("GET", "/gw/crm/ok", headers={"authorization": "Bearer " + k2})[0]
        check("200 slow requests from one agent", other == 200 and t1 < 3, f"other agent answered in {t1:.2f}s")
        check("emergency stop during overload", stop == 200 and after == 403 and t2 < 3, f"took {t2:.2f}s")
        [x.join() for x in ts]
        api("kill", {"on": False})

        # expensive bodies
        worst = 0
        for unit in ("QUFB", "&#65;", "41", "a@", "1 ", "\\\\u0041", "%41"):
            b = json.dumps({"a": (unit * 1_000_000)[:900_000]}).encode()
            t = time.time()
            http_("POST", "/gw/crm/x", b, A, 60)
            worst = max(worst, time.time() - t)
        check("bodies made to be slow to check", worst < 6, f"slowest {worst:.1f}s")
        v = api("activity/verify", {})
        check("activity log after all attacks", v["ok"], f"{v['entries']} entries")
        check("no crash in the server log", "Traceback" not in open(d + "/log").read())
        if "Traceback" in open(d + "/log").read():
            print(open(d + "/log").read()[-3000:])
        if "--hold" in os.environ.get("ATTACK_FLAGS", ""):
            print(json.dumps({"cookie": H["cookie"], "csrf": H["x-csrf"]}), flush=True)
            time.sleep(900)
    finally:
        p.terminate()
        p.wait()
        shutil.rmtree(d, ignore_errors=True)
    print(f"{sum(results)} of {len(results)} held")
    sys.exit(not all(results))


if __name__ == "__main__":
    main()
