"""Settings, read once from environment variables."""
import os
import secrets
import subprocess
from dataclasses import dataclass, field
from pathlib import Path
from urllib.parse import urlsplit


def _flag(name, default):
    v = os.environ.get(name)
    return default if v is None else v.strip().lower() in ("1", "true", "yes", "on")


def _private_on_windows(d):
    """Only this Windows account, the system and administrators may open the data folder."""
    who = os.environ.get("USERNAME")
    if not who:
        return
    who = f"{os.environ['USERDOMAIN']}\\{who}" if os.environ.get("USERDOMAIN") else who
    try:
        r = subprocess.run(["icacls", str(d.resolve()), "/inheritance:r", "/grant:r", f"{who}:(OI)(CI)F", "*S-1-5-18:(OI)(CI)F", "*S-1-5-32-544:(OI)(CI)F"],
                           capture_output=True, timeout=20)
        ok = r.returncode == 0
    except (OSError, subprocess.SubprocessError):
        ok = False
    if not ok:
        print(f"  Warning: could not make {d} private. Check who can open that folder.", flush=True)


@dataclass
class Settings:
    data_dir: str = "./data"
    database_url: str = ""
    master_key: str = ""
    # Only for trying the product on your own machine without HTTPS.
    insecure_http: bool = False
    public_url: str = ""
    allowed_hosts: list = field(default_factory=lambda: ["*"])
    # When false, no connection may point at a private address (use for hosted, multi-company installs).
    allow_private_networks: bool = True
    max_body: int = 1024 * 1024
    max_response: int = 2 * 1024 * 1024
    audit_stream: str = ""
    threads: int = 100
    db_pool: int = 20

    @classmethod
    def from_env(cls):
        e = os.environ.get
        return cls(
            data_dir=e("ASTRAGATE_DATA_DIR", "./data"),
            database_url=e("ASTRAGATE_DATABASE_URL", ""),
            master_key=e("ASTRAGATE_MASTER_KEY", ""),
            insecure_http=_flag("ASTRAGATE_INSECURE_HTTP", False),
            public_url=e("ASTRAGATE_PUBLIC_URL", "").rstrip("/"),
            allowed_hosts=[h.strip() for h in e("ASTRAGATE_ALLOWED_HOSTS", "*").split(",") if h.strip()],
            allow_private_networks=_flag("ASTRAGATE_ALLOW_PRIVATE_NETWORKS", True),
            max_body=int(e("ASTRAGATE_MAX_BODY", 1 * 1024 * 1024)),
            max_response=int(e("ASTRAGATE_MAX_RESPONSE", 2 * 1024 * 1024)),
            audit_stream=e("ASTRAGATE_AUDIT_STREAM", ""),
            threads=int(e("ASTRAGATE_THREADS", 100)),
            db_pool=int(e("ASTRAGATE_DB_POOL", 20)),
        )

    def resolve(self):
        """Fill in the database URL and master key, creating a local key file on a first run."""
        if self.allowed_hosts == ["*"] and self.public_url:
            self.allowed_hosts = [urlsplit(self.public_url).hostname, "localhost", "127.0.0.1"]
        d = Path(self.data_dir)
        d.mkdir(parents=True, exist_ok=True)
        try:
            d.chmod(0o700)  # only this account may read the data (Windows uses the folder's own permissions)
        except OSError:
            pass
        if os.name == "nt":
            _private_on_windows(d)
        if not self.database_url:
            self.database_url = f"sqlite:///{(d / 'astragate.db').resolve()}"
        if self.database_url.startswith(("postgres://", "postgresql://")):
            self.database_url = "postgresql+psycopg://" + self.database_url.split("://", 1)[1]
        if not self.master_key:
            f = d / "master.key"
            if not f.exists():
                try:
                    fd = os.open(f, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
                    with os.fdopen(fd, "w") as h:
                        h.write(secrets.token_urlsafe(48))
                except FileExistsError:
                    pass
            self.master_key = f.read_text().strip()
        if len(self.master_key) < 32:
            raise SystemExit("ASTRAGATE_MASTER_KEY must be at least 32 characters. "
                             "Create one with: python -m astragate genkey")
        return self
