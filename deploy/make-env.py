"""Creates .env with fresh random secrets: python deploy/make-env.py gate.example.com"""
import os
import re
import secrets
import sys

if len(sys.argv) != 2 or not re.fullmatch(r"[A-Za-z0-9.-]+", sys.argv[1]):
    sys.exit("Usage: python deploy/make-env.py gate.example.com")
try:
    fd = os.open(".env", os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
except FileExistsError:
    sys.exit(".env already exists. Keep it: losing MASTER_KEY makes saved credentials unreadable.")
with os.fdopen(fd, "w") as f:
    f.write(f"DOMAIN={sys.argv[1]}\nDB_PASSWORD={secrets.token_hex(24)}\nMASTER_KEY={secrets.token_urlsafe(48)}\nWORKERS=2\n")
print("Created .env. Save a copy of MASTER_KEY in a password manager.")
