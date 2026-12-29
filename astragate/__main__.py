"""Command line: python -m astragate [serve|genkey|create-company|verify-log|reset-password]"""
import argparse
import getpass
import logging
import os
import secrets
import sys


def main():
    p = argparse.ArgumentParser(prog="astragate")
    sub = p.add_subparsers(dest="cmd")
    r = sub.add_parser("serve", help="start the server")
    r.add_argument("--host", default=os.environ.get("ASTRAGATE_HOST", "127.0.0.1"))
    r.add_argument("--port", type=int, default=int(os.environ.get("ASTRAGATE_PORT", 8443)))
    r.add_argument("--workers", type=int, default=int(os.environ.get("ASTRAGATE_WORKERS", 1)))
    r.add_argument("--cert")
    r.add_argument("--key")
    r.add_argument("--local", action="store_true", help="try it on this computer without HTTPS")
    r.add_argument("--open", action="store_true", help="open the dashboard in a browser once it is ready")
    sub.add_parser("genkey", help="print a new master key")
    n = sub.add_parser("create-company", help="add another separate company")
    n.add_argument("name")
    n.add_argument("email")
    sub.add_parser("verify-log", help="check the activity log of every company")
    w = sub.add_parser("reset-password", help="give a person a new temporary password")
    w.add_argument("email")
    a = p.parse_args()
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(name)s %(message)s")
    if a.cmd == "genkey":
        return print(secrets.token_urlsafe(48))
    if a.cmd in (None, "serve"):
        a = r.parse_args([]) if a.cmd is None else a
        if a.local:
            if a.host not in ("127.0.0.1", "localhost", "::1"):
                sys.exit("--local only works on this computer. Use HTTPS for anything else.")
            os.environ["ASTRAGATE_INSECURE_HTTP"] = "1"
            os.environ.setdefault("ASTRAGATE_ALLOWED_HOSTS", "localhost,127.0.0.1")
        if a.open:
            import threading
            import time
            import urllib.request
            import webbrowser

            def show():
                for _ in range(120):
                    try:
                        urllib.request.urlopen(f"http://{a.host}:{a.port}/healthz", timeout=2)
                        return webbrowser.open(f"http://{a.host}:{a.port}")
                    except OSError:
                        time.sleep(0.5)
            threading.Thread(target=show, daemon=True).start()
        import uvicorn

        from .web import Reader
        scheme = "https" if a.cert else "http"
        print(f"  Dashboard: {scheme}://{a.host}:{a.port}")
        return uvicorn.run("astragate.app:create_app", factory=True, http=Reader, host=a.host, port=a.port, workers=a.workers, ssl_certfile=a.cert,
                           ssl_keyfile=a.key, server_header=False, access_log=False, timeout_keep_alive=30,
                           forwarded_allow_ips=os.environ.get("ASTRAGATE_TRUSTED_PROXY", "127.0.0.1"))
    import sqlalchemy as sa
    from . import crypto as cr, db as d
    from .app import create_app
    st = create_app().state
    if a.cmd == "create-company":
        pw = getpass.getpass("Password for the owner: ")
        if (bad := cr.password_problem(pw, a.email)):
            sys.exit(bad)
        with st.db.write() as c:
            st.make_org(c, a.name, a.email.split("@")[0], a.email.lower(), cr.hash_password(pw), True)
            c.execute(d.kv.delete().where(d.kv.c.k == "setup_token"))
        print("Created. The owner will be asked to choose a new password.")
    elif a.cmd == "verify-log":
        with st.db.read() as c:
            orgs = d.rows(c.execute(sa.select(d.orgs)))
        res = [(o["name"], st.audit.verify(o["id"])) for o in orgs]
        for name, v in res:
            print(f"{'OK ' if v['ok'] else 'BAD'} {name}: {v['message']} ({v['entries']} entries) {v.get('checkpoint', '')}")
        sys.exit(any(not v["ok"] for _, v in res))
    elif a.cmd == "reset-password":
        pw = secrets.token_urlsafe(15)
        with st.db.write() as c:
            u = d.one(c.execute(sa.select(d.users).where(d.users.c.email == a.email.lower())))
            if not u:
                sys.exit("Nobody has that email.")
            c.execute(d.users.update().where(d.users.c.id == u["id"]).values(pw_hash=cr.hash_password(pw), must_change=True, totp_on=False, totp_enc=None, disabled=False))
            st.temporary(c, u["id"])
            c.execute(d.sessions.delete().where(d.sessions.c.user_id == u["id"]))
            st.audit.write(c, u["org_id"], "server console", "person.reset", action=u["email"])
        print("Temporary password:", pw)


if __name__ == "__main__":
    main()
