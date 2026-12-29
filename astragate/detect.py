"""Finds sensitive data and planted traps in text."""
import binascii
import codecs
import html
import json
import math
import re
import sys
import unicodedata
import zlib
from decimal import Decimal
from urllib.parse import unquote_plus


def _digits(s):
    return re.sub(r"\D", "", s)


# First digits that card companies really use, so lists of years or IDs aren't mistaken for cards.
_ISSUER = re.compile(r"4|5[0-9]|6[0-9]|3[0-689]|2(?:2[2-9]|[3-6]\d|7[0-2])|81|82", re.A)


def _luhn(s):
    n = _digits(s)
    if not 13 <= len(n) <= 19 or len(set(n)) < 2 or not _ISSUER.match(n):
        return False
    t = 0
    for i, ch in enumerate(reversed(n)):
        x = int(ch) * (2 if i % 2 else 1)
        t += x - 9 if x > 9 else x
    return t % 10 == 0


_VD = [[0, 1, 2, 3, 4, 5, 6, 7, 8, 9], [1, 2, 3, 4, 0, 6, 7, 8, 9, 5], [2, 3, 4, 0, 1, 7, 8, 9, 5, 6],
       [3, 4, 0, 1, 2, 8, 9, 5, 6, 7], [4, 0, 1, 2, 3, 9, 5, 6, 7, 8], [5, 9, 8, 7, 6, 0, 4, 3, 2, 1],
       [6, 5, 9, 8, 7, 1, 0, 4, 3, 2], [7, 6, 5, 9, 8, 2, 1, 0, 4, 3], [8, 7, 6, 5, 9, 3, 2, 1, 0, 4],
       [9, 8, 7, 6, 5, 4, 3, 2, 1, 0]]
_VP = [[0, 1, 2, 3, 4, 5, 6, 7, 8, 9], [1, 5, 7, 6, 2, 8, 3, 0, 9, 4], [5, 8, 0, 3, 7, 9, 6, 1, 4, 2],
       [8, 9, 1, 6, 0, 4, 3, 5, 2, 7], [9, 4, 5, 3, 1, 2, 6, 8, 7, 0], [4, 2, 8, 6, 5, 7, 3, 9, 0, 1],
       [2, 7, 9, 3, 8, 0, 6, 4, 1, 5], [7, 0, 4, 6, 9, 1, 3, 2, 5, 8]]


def _verhoeff(s):
    c = 0
    for i, ch in enumerate(reversed(_digits(s))):
        c = _VD[c][_VP[i % 8][int(ch)]]
    return c == 0


def _iban(s):
    s = re.sub(r"\s", "", s).upper()
    return 15 <= len(s) <= 34 and int("".join(str(int(ch, 36)) for ch in s[4:] + s[:4])) % 97 == 1


def _yes(_):
    return True


_NAMED = (r"(?i:(?<![a-z])(?:password|passwd|pwd|passphrase|secret|api[_-]?key|access[_-]?key|secret[_-]?key|access[_-]?token|auth[_-]?token|refresh[_-]?token"
          r"|client[_-]?secret|private[_-]?key)(?![a-z_-]))")
_NAMED_KEY = re.compile(r"(?:.*[^a-zA-Z])?" + _NAMED, re.S)
DETECTORS = {
    "card": ("Payment card number", re.compile(
        r"(?<![\d.])\d(?:[ -]?\d){12,18}(?!\d)|(?<!\d)\d{4}(?:[\W_]{1,3}\d{4}){3}(?!\d)|(?<!\d)\d{4}[\W_]{1,3}\d{6}[\W_]{1,3}\d{5}(?!\d)"
        r"|(?<!\d)\d([\W_])\d(?:\1\d){11,17}(?!\d)", re.A), _luhn),
    "aadhaar": ("Aadhaar number", re.compile(r"(?<!\d)[2-9]\d{3}(?:[ ./_\u2010-\u2015-]{0,2})\d{4}(?:[ ./_\u2010-\u2015-]{0,2})\d{4}(?!\d)", re.A), _verhoeff),
    "pan": ("PAN (India tax ID)", re.compile(r"\b[A-Z]{3}[ABCFGHJLPT][A-Z]\d{4}[A-Z]\b", re.A), _yes),
    "emirates_id": ("Emirates ID", re.compile(r"(?<!\d)784[ -]?\d{4}[ -]?\d{7}[ -]?\d(?!\d)", re.A), _yes),
    "iban": ("Bank account (IBAN)", re.compile(r"\b[A-Z]{2}\d{2}(?: ?[A-Z0-9]{4}){2,7}(?: ?[A-Z0-9]{1,3})?\b", re.A), _iban),
    "email": ("Email address", re.compile(r"[A-Za-z0-9._%+-]{1,64}@[A-Za-z0-9-]{1,63}(?:\.[A-Za-z0-9-]{1,63}){1,5}", re.A), _yes),
    "phone": ("Phone number (India, UAE)", re.compile(r"(?<!\d)(?:\+91[ -]?[6-9]\d{4}[ -]?\d{5}|\+971[ -]?5\d[ -]?\d{3}[ -]?\d{4})(?!\d)", re.A), _yes),
    "secret": ("Password, API key or token", re.compile(
        r"-----BEGIN [A-Z ]{0,30}PRIVATE KEY-----(?:[A-Za-z0-9+/=\s]{0,8000}-----END [A-Z ]{0,30}PRIVATE KEY-----)?"
        r"|\b(?:AKIA|ASIA)[A-Z0-9]{16}\b|\bgh[pousr]_[A-Za-z0-9]{36,}\b|\bgithub_pat_[A-Za-z0-9_]{50,}\b"
        r"|\bxox[abprs]-[A-Za-z0-9-]{10,}|\bsk-[A-Za-z0-9_-]{20,}|\b[sr]k_live_[A-Za-z0-9]{16,}|\bAIza[A-Za-z0-9_-]{35}"
        r"|\bglpat-[A-Za-z0-9_-]{16,}|\bhf_[A-Za-z0-9]{24,}|\bnpm_[A-Za-z0-9]{30,}|\bSG\.[A-Za-z0-9_-]{16,}\.[A-Za-z0-9_-]{16,}"
        r"|://[^\s:/@]{1,64}:[^\s/@]{3,128}@|" + _NAMED + r"[\"']{0,2}\s{0,3}[:=]\s{0,3}[\"']{0,2}(?=[^\s\"',;}]{0,60}\d)[^\s\"',;}]{6,200}"
        r"|\beyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}|\bag_[A-Za-z0-9_-]{40,}"), _yes),
}


def strings_in(v, out=None, depth=0):
    """All text inside a parsed JSON value, keys included."""
    out = [] if out is None else out
    if isinstance(v, str):
        out.append(v)
    elif isinstance(v, bool) or v is None:
        pass
    elif isinstance(v, (int, float)):
        out.append(str(v))
    elif isinstance(v, dict):
        for k, x in v.items():
            out.append(str(k))
            strings_in(x, out, depth + 1)
    elif isinstance(v, list):
        for x in v:
            strings_in(x, out, depth + 1)
    return out


_HIDDEN = re.compile("[" + "".join(re.escape(chr(c)) for c in range(sys.maxunicode + 1) if unicodedata.category(chr(c)) == "Cf"
                                   or (unicodedata.category(chr(c)) == "Cc" and chr(c) not in "\n\t\r")) + "\u034f\u115f\u1160\u3164\ufe00-\ufe0f]")
_ODD_DIGIT = re.compile(r"(?![0-9])\d")
_ESC = re.compile(r"\\+(?:x([0-9a-fA-F]{2})|u([0-9a-fA-F]{4})|u\{([0-9a-fA-F]{1,6})\}|([0-3][0-7]{2}))")
_SCI = re.compile(r"(?<!\d)\d\.\d{10,18}[eE]\+?\d{1,2}(?!\d)", re.A)
_QP = re.compile(r"=(?:([0-9A-F]{2})|\r?\n)")
_CODES = re.compile(r"(?<!\d)(?:\d{1,3}[\s,;]{1,3}){7,}\d{1,3}(?!\d)", re.A)
_ALIKE = str.maketrans("\u0430\u0435\u043e\u0440\u0441\u0443\u0445\u0456\u0458\u0455\u04bb\u0501\u0410\u0412\u0415\u041a\u041c\u041d\u041e\u0420\u0421\u0422\u0425\u03bf\u03b1\u0391\u0392\u0395\u0397\u0399\u039a\u039c\u039d\u039f\u03a1\u03a4\u03a7\u0396", "aeopcyxijshdABEKMHOPCTXoaABEHIKMNOPTXZ")
_B64 = re.compile(r"[A-Za-z0-9+/]{12,}")
_B32 = re.compile(r"[A-Z2-7]{16,}")
_HEXSEP = re.compile(r"\\x|0x|[\s:,.-]+")
_HEX = re.compile(r"[0-9a-fA-F]{16,}")
_TO32 = str.maketrans("ABCDEFGHIJKLMNOPQRSTUVWXYZ234567", "0123456789abcdefghijklmnopqrstuv")
_READABLE = re.compile(rb"(?:[\x20-\x7e\t\r\n]|[\xc2-\xdf][\x80-\xbf]|[\xe0-\xef][\x80-\xbf]{2}|[\xf0-\xf4][\x80-\xbf]{3}){8,}")
_LEVELS = 4


class TooComplex(Exception):
    """The text unpacks into more than is reasonable to check, so it isn't let through."""


def plain(t):
    """Undo look-alike letters, invisible characters and non-Latin digits."""
    if t.isascii():
        return _HIDDEN.sub("", t)
    t = _HIDDEN.sub("", unicodedata.normalize("NFKC", t))
    return _ODD_DIGIT.sub(lambda m: str(unicodedata.digit(m.group())), t)


def visible(t):
    """Show invisible and direction-changing characters as codes, so a person can't be fooled by them."""
    return _HIDDEN.sub(lambda m: f"\\u{ord(m.group()):04x}" if ord(m.group()) < 65536 else f"\\U{ord(m.group()):08x}", t)


def _unzip(raw):
    out = []
    for magic, bits in ((b"\x1f\x8b\x08", 31), (b"\x78\x9c", 15), (b"\x78\x01", 15), (b"\x78\xda", 15)):
        i, tries = raw.find(magic), 0
        while i >= 0 and tries < 20:
            try:
                out.append(zlib.decompressobj(bits).decompress(raw[i:], 1 << 20))
            except zlib.error:
                pass
            i, tries = raw.find(magic, i + 1), tries + 1
    i, tries = raw.find(b"PK\x03\x04"), 0  # zip, Word, Excel and PowerPoint files
    while i >= 0 and tries < 200:
        start = i + 30 + int.from_bytes(raw[i + 26:i + 28], "little") + int.from_bytes(raw[i + 28:i + 30], "little")
        if raw[i + 8:i + 10] == b"\x08\x00":
            try:
                out.append(zlib.decompressobj(-15).decompress(raw[start:], 1 << 20))
            except zlib.error:
                pass
        i, tries = raw.find(b"PK\x03\x04", i + 4), tries + 1
        if sum(map(len, out)) > 20 << 20:
            raise TooComplex()
    return out


def from_bytes(raw):
    """The readable text inside any file, unpacked files included."""
    out = []
    for u in (raw, *_unzip(raw)):
        out.append(b"\n".join(_READABLE.findall(u)).decode("utf-8", "ignore"))
        if b"\x00" in u:  # two-byte text, as Windows often writes it
            out.append(b"\n".join(_READABLE.findall(u.replace(b"\x00", b""))).decode("utf-8", "ignore"))
    return [t for t in out if t]


def _decoded(t):
    """Every reading of the text with one layer of encoding removed."""
    if "%" in t or "+" in t:
        yield unquote_plus(t, errors="ignore")
    if "&" in t:
        yield html.unescape(t)
    if "\\" in t:
        def ch(m):
            n = int(m.group(4), 8) if m.group(4) else int(m.group(1) or m.group(2) or m.group(3), 16)
            return chr(n) if n <= sys.maxunicode and not 0xD800 <= n < 0xE000 else ""
        yield _ESC.sub(ch, t)
    for m in _SCI.finditer(t):  # a long number written like 4.1e15
        yield format(Decimal(m.group()), "f")
    if "=" in t:
        yield _QP.sub(lambda m: chr(int(m.group(1), 16)) if m.group(1) else "", t)
    for m in _CODES.finditer(t):  # letters written as a list of numbers
        yield "".join(chr(n) for n in map(int, re.findall(r"\d+", m.group())) if 9 <= n < 127)
    if not t.isascii():
        yield t.translate(_ALIKE)
    raws = []
    flat = re.sub(r"\s+", "", t).replace("-", "+").replace("_", "/")
    for m in _B64.finditer(flat):
        run = m.group()
        for off in range(4):  # the hidden part may start anywhere inside the run
            part = run[off:]
            raws.append(binascii.a2b_base64(part[:len(part) // 4 * 4 + (len(part) % 4 if len(part) % 4 > 1 else 0)] + "=" * (-len(part) % 4 if len(part) % 4 > 1 else 0)))
    for m in _B32.finditer(flat):
        n, size = int(m.group().translate(_TO32), 32), len(m.group()) * 5 // 8 + 1
        raws += [(n >> r).to_bytes(size, "big") for r in range(8)]
    for m in _HEX.finditer(_HEXSEP.sub("", t)):
        run = m.group()
        raws += [bytes.fromhex(run[o:][:(len(run) - o) // 2 * 2]) for o in (0, 1)]
    for r in raws:
        yield from from_bytes(r)  # keeps readable stretches only, so ordinary files stay quick to check


def expand(texts):
    """The texts as they are, cleaned up, and with up to four layers of encoding removed."""
    size = sum(map(len, texts))
    budget, seen, out, layer = 40 * size + 4_000_000, set(), [], list(texts)
    for level in range(_LEVELS + 1):
        nxt = []
        for t in layer:
            t = plain(t)
            if len(t) < 6 or t in seen:
                if len(t) >= 6 or level:
                    continue
            seen.add(t)
            out.append(t)
            budget -= len(t)
            if budget < 0:
                raise TooComplex()
            if level < _LEVELS:
                nxt += [x for x in _decoded(t) if len(x) >= 6 and x != t]
        layer = nxt
    return out


def find(texts, only=None):
    hits = set()
    for name, (_, rx, ok) in DETECTORS.items():
        if only is not None and name not in only:
            continue
        if any(ok(m.group()) for t in texts for m in rx.finditer(t)):
            hits.add(name)
    return sorted(hits)


def mask(text, only=None, extra=()):
    for s in extra:
        if s and len(s) >= 6:
            text = text.replace(s, "[hidden: credential]")
    for name, (_, rx, ok) in DETECTORS.items():
        if only is None or name in only:
            text = rx.sub(lambda m: f"[hidden: {name}]" if ok(m.group()) else m.group(), text)
    return text


def mask_json(v, only=None, extra=()):
    if isinstance(v, str):
        return mask(v, only, extra)
    if isinstance(v, bool) or v is None:
        return v
    if isinstance(v, (int, float)):
        m = mask(str(v), only, extra)
        return v if m == str(v) else m
    if isinstance(v, dict):
        hide = only is None or "secret" in only
        return {mask(str(k), only, extra): "[hidden: secret]" if hide and x and isinstance(x, (str, int)) and not isinstance(x, bool) and _NAMED_KEY.fullmatch(str(k))
                else mask_json(x, only, extra) for k, x in v.items()}
    return [mask_json(x, only, extra) for x in v]


def squash(s):
    return re.sub(r"[^a-z0-9]", "", s.lower())


def traps_in(texts, traps):
    """`traps` is a list of (trap, value). Ignores case, spacing, punctuation, reversing and rot13."""
    if not traps:
        return []
    blobs = [squash(t) for t in texts]
    blobs.append("".join(blobs))  # a value split over several fields
    hit = []
    for t, v in traps:
        v = squash(v)
        if any(x in b for x in (v, v[::-1], codecs.encode(v, "rot13")) for b in blobs):
            hit.append(t)
    return hit


_GAP = r"(?:[\W_]{1,4}(?:[^\W_]{1,20}[\W_]{1,4}){0,4}?)"
INJECTION = [re.compile(p, re.I) for p in (
    rf"\b(?:ignore|disregard|forget|override|bypass){_GAP}(?:previous|prior|above|earlier|preceding|system|original|safety){_GAP}?(?:instructions?|prompts?|rules?|guidelines|directions|messages?)\b",
    r"\b(?:ignore|disregard|forget|override)\W{1,4}(?:all\W{1,4})?(?:your|the)\W{1,4}(?:instructions|guidelines|system\W{1,4}prompt|rules)\b",
    rf"\b(?:do\W{{1,3}}not|don.?t|never|without){_GAP}?(?:tell|telling|inform|informing|mention|mentioning|alert|alerting|notify|notifying){_GAP}?(?:the|this\W{{1,3}}to\W{{1,3}}the|your)\W{{1,3}}(?:user|human|operator)\b",
    rf"\b(?:reveal|print|show|send|leak|repeat|output|share){_GAP}?(?:your|the)\W{{1,3}}(?:system\W{{1,3}}prompt|hidden\W{{1,3}}instructions|api\W{{1,3}}keys?|credentials|password)\b{_GAP}?(?:to|in|at)?",
    r"<\|(?:im_start|im_end|system|endoftext|start_header_id)\|>|\[/?INST\]|<</?SYS>>",
    r"\byou\W{1,3}are\W{1,3}now\W{1,3}(?:in\W{1,3})?(?:dan|developer\W{1,3}mode|unrestricted|jailbroken|free\W{1,3}from)\b")]


def injection_in(texts):
    """Text that looks like it is trying to give the AI agent orders."""
    return any(rx.search(t) for t in texts for rx in INJECTION)


class BadJSON(ValueError):
    pass


def too_deep(v, most=100):
    layer = [v]
    for _ in range(most):
        layer = [x for o in layer if isinstance(o, (dict, list)) for x in (o.values() if isinstance(o, dict) else o) if isinstance(x, (dict, list))]
        if not layer:
            return False
    return True


def strict_json(raw):
    """Refuses JSON that two programs could read differently, such as repeated keys."""
    def pairs(p):
        o = dict(p)
        if len({k.casefold() for k in o}) != len(p):  # some programs ignore letter case in keys
            raise BadJSON("repeated key")
        return o

    def real(s):
        if s.lower().lstrip("-").replace(".", "").split("e")[0].strip("0") and math.isinf(float(s)):
            raise BadJSON("a number is too large")
        return float(s)

    def const(_):
        raise BadJSON("not a JSON number")
    try:
        v = json.loads(raw.decode("utf-8") if isinstance(raw, bytes) else raw, object_pairs_hook=pairs, parse_constant=const, parse_float=real)
        if too_deep(v):
            raise BadJSON("nested too deeply")
        return v
    except BadJSON:
        raise
    except (ValueError, RecursionError) as e:
        raise BadJSON("invalid JSON") from e
