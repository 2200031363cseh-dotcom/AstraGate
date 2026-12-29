"""Encryption, hashing, passwords and one-time codes."""
import base64
import hashlib
import hmac
import os
import secrets
import struct
import time

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF


class Crypto:
    def __init__(self, master_key: str):
        def derive(info):
            return HKDF(hashes.SHA256(), 32, b"astragate-v1", info).derive(master_key.encode())
        self._enc = AESGCM(derive(b"encryption"))
        self._audit = derive(b"audit-chain")
        self._lookup = derive(b"lookup")

    def encrypt(self, text: str, context: str) -> str:
        """`context` ties the ciphertext to its row, so it can't be moved to another one."""
        nonce = os.urandom(12)
        return base64.b64encode(nonce + self._enc.encrypt(nonce, text.encode(), context.encode())).decode()

    def decrypt(self, blob: str, context: str) -> str:
        raw = base64.b64decode(blob)
        return self._enc.decrypt(raw[:12], raw[12:], context.encode()).decode()

    def lookup(self, value: str) -> str:
        return hmac.new(self._lookup, value.encode(), hashlib.sha256).hexdigest()

    def audit_mac(self, data: str) -> str:
        return hmac.new(self._audit, data.encode(), hashlib.sha256).hexdigest()


_N, _R, _P = 2 ** 15, 8, 1


def hash_password(pw: str) -> str:
    salt = os.urandom(16)
    h = hashlib.scrypt(pw.encode(), salt=salt, n=_N, r=_R, p=_P, maxmem=2 ** 27, dklen=32)
    return f"{salt.hex()}${h.hex()}"


def check_password(pw: str, stored: str) -> bool:
    salt, want = stored.split("$")
    h = hashlib.scrypt(pw.encode(), salt=bytes.fromhex(salt), n=_N, r=_R, p=_P, maxmem=2 ** 27, dklen=32)
    return hmac.compare_digest(h.hex(), want)


DUMMY_HASH = hash_password(secrets.token_hex(16))
_COMMON = ("password", "qwerty", "123456", "admin", "welcome", "letmein", "astragate", "iloveyou")


def password_problem(pw: str, email: str = ""):
    if len(pw) < 12:
        return "Use at least 12 characters."
    if len(pw) > 256:
        return "Use at most 256 characters."
    if len(set(pw)) < 6:
        return "Use a wider mix of characters."
    left = pw.lower()
    for c in _COMMON + ((email.split("@")[0].lower(),) if len(email.split("@")[0]) > 3 else ()):
        left = left.replace(c, "")
    if len(left) < 8:
        return "That password is too easy to guess."
    return None


def new_totp_secret() -> str:
    return base64.b32encode(os.urandom(20)).decode()


def totp_at(secret: str, step: int) -> str:
    d = hmac.new(base64.b32decode(secret), struct.pack(">Q", step), hashlib.sha1).digest()
    o = d[-1] & 15
    return f"{(struct.unpack('>I', d[o:o + 4])[0] & 0x7FFFFFFF) % 10 ** 6:06d}"


def check_totp(secret: str, code: str, last_step: int):
    """Returns the matched time step, or None. A step can be used only once."""
    code = (code or "").replace(" ", "")
    now = int(time.time()) // 30
    for step in (now - 1, now, now + 1):
        if step > (last_step or 0) and hmac.compare_digest(totp_at(secret, step).encode(), code.encode()):
            return step
    return None
