"""pwned-password-checker: check passwords against Have I Been Pwned with k-anonymity (only 5 hex characters of the hash leave your machine), or fully offline."""
from __future__ import annotations

import argparse
import getpass
import hashlib
import json
import os
import re
import struct
import sys
import time
import urllib.error
import urllib.request

__version__ = "0.1.0"

API = "https://api.pwnedpasswords.com/range/"
USER_AGENT = f"pwned-password-checker/{__version__}"
PREFIX = re.compile(r"^[0-9A-F]{5}$")
MODES = {"sha1": 40, "ntlm": 32}  # hash type -> hex length

COMMON = {  # a tiny built-in list for the offline strength hints; the breach data is the real check
    "password", "passw0rd", "123456", "12345678", "123456789", "qwerty", "qwertyuiop", "letmein", "welcome",
    "admin", "administrator", "iloveyou", "monkey", "dragon", "football", "baseball", "master", "sunshine",
    "princess", "shadow", "superman", "trustno1", "abc123", "111111", "000000", "changeme", "default", "root",
    "login", "secret", "zaq12wsx", "1q2w3e4r", "asdfghjkl", "starwars", "whatever", "freedom", "hello",
}
SEASONS = ("spring", "summer", "autumn", "fall", "winter")
MONTHS = ("january", "february", "march", "april", "may", "june", "july", "august", "september", "october",
          "november", "december")
KEYBOARD_ROWS = ("1234567890", "qwertyuiop", "asdfghjkl", "zxcvbnm", "abcdefghijklmnopqrstuvwxyz")


class UsageError(Exception):
    """Bad arguments or unreadable input."""


class LookupFailed(Exception):
    """The range could not be fetched or read."""


# ---------------------------------------------------------------- hashing
def _md4(data: bytes) -> bytes:
    """MD4 (RFC 1320), needed for NTLM hashes because OpenSSL 3 no longer ships it by default."""
    mask32 = 0xFFFFFFFF

    def rotl(v: int, s: int) -> int:
        return ((v << s) | (v >> (32 - s))) & mask32

    rounds = (
        (lambda x, y, z: (x & y) | (~x & z), 0, range(16), (3, 7, 11, 19)),
        (lambda x, y, z: (x & y) | (x & z) | (y & z), 0x5A827999,
         (0, 4, 8, 12, 1, 5, 9, 13, 2, 6, 10, 14, 3, 7, 11, 15), (3, 5, 9, 13)),
        (lambda x, y, z: x ^ y ^ z, 0x6ED9EBA1,
         (0, 8, 4, 12, 2, 10, 6, 14, 1, 9, 5, 13, 3, 11, 7, 15), (3, 9, 11, 15)),
    )
    msg = data + b"\x80" + b"\0" * ((55 - len(data)) % 64) + struct.pack("<Q", (len(data) * 8) & 0xFFFFFFFFFFFFFFFF)
    state = [0x67452301, 0xEFCDAB89, 0x98BADCFE, 0x10325476]
    for off in range(0, len(msg), 64):
        x = struct.unpack("<16I", msg[off:off + 64])
        a, b, c, d = state
        for fn, const, order, shifts in rounds:
            for i, k in enumerate(order):
                a = rotl((a + fn(b, c, d) + x[k] + const) & mask32, shifts[i % 4])
                a, b, c, d = d, a, b, c
        state = [(v + w) & mask32 for v, w in zip(state, (a, b, c, d))]
    return struct.pack("<4I", *state)


def sha1_hex(password: str) -> str:
    return hashlib.sha1(password.encode("utf-8", "surrogateescape")).hexdigest().upper()


def ntlm_hex(password: str) -> str:
    return _md4(password.encode("utf-16-le", "surrogatepass")).hex().upper()


def digest(password: str, mode: str) -> str:
    return ntlm_hex(password) if mode == "ntlm" else sha1_hex(password)


def mask(password: str) -> str:
    """First character, then one dot per remaining character (capped), then the length. Never the password."""
    n = len(password)
    if n <= 3:
        return "•" * n + f" ({n} chars)"
    return password[0] + "•" * min(n - 1, 11) + f" ({n} chars)"


def parse_range(body: str, hexlen: int = 40) -> dict[str, int]:
    """Parse `SUFFIX:COUNT` lines (or full `HASH:COUNT`). Padding rows (count 0) are dropped."""
    out: dict[str, int] = {}
    for raw in body.splitlines():
        line = raw.strip()
        if not line:
            continue
        suffix, _, count = line.partition(":")
        suffix = suffix.strip().upper()
        if len(suffix) == hexlen:  # some offline dumps keep the full hash
            suffix = suffix[5:]
        if len(suffix) != hexlen - 5 or not count.strip().isdigit() or not re.fullmatch(r"[0-9A-F]+", suffix):
            raise LookupFailed(f"unexpected line in range data: {line[:60]!r}")
        n = int(count)
        if n > 0:
            out[suffix] = out.get(suffix, 0) + n
    return out


# ---------------------------------------------------------------- strength hints (offline, no network)
def strength_issues(pw: str) -> list[str]:
    """Cheap local hints that a password is guessable even if it is not in breach data yet."""
    issues = []
    low = pw.lower()
    if len(pw) < 12:
        issues.append(f"shorter than 12 characters ({len(pw)})")
    classes = sum(bool(re.search(p, pw)) for p in (r"[a-z]", r"[A-Z]", r"\d", r"[^A-Za-z0-9]"))
    if len(pw) < 20 and classes <= 1:
        issues.append("one character type only")
    stripped = re.sub(r"[\d!@#$%^&*?.]+$", "", low)
    leet = stripped.translate(str.maketrans("0134@$5!7", "oieaassit"))
    if low in COMMON or stripped in COMMON or leet in COMMON:
        issues.append("a very common password with small changes")
    if re.search(r"(.)\1{3,}", pw):
        issues.append("a character repeated 4+ times")
    run = next((row[i:i + 4] for row in KEYBOARD_ROWS for i in range(len(row) - 3)
                if row[i:i + 4] in low or row[i:i + 4][::-1] in low), None)
    if run:
        issues.append(f"a keyboard or alphabet run ({run})")
    if re.search(r"(19[5-9]\d|20[0-4]\d)", pw) and any(w in low for w in SEASONS + MONTHS):
        issues.append("season or month plus a year")
    elif re.search(r"(19[5-9]\d|20[0-4]\d)[!.?]*$", pw):
        issues.append("ends in a year")
    return issues


# ---------------------------------------------------------------- range sources
class OnlineSource:
    """The free Pwned Passwords range API. Sends only the 5-character prefix, asks for padded responses
    so the response size does not reveal which prefix was asked for, and caches every range in memory."""

    def __init__(self, opener=None, padding: bool = True, timeout: float = 10.0, retries: int = 2,
                 sleep=time.sleep, mode: str = "sha1"):
        self.opener = opener or urllib.request.urlopen
        self.padding = padding
        self.timeout = timeout
        self.retries = retries
        self.sleep = sleep
        self.mode = mode
        self.cache: dict[str, dict[str, int]] = {}
        self.requests = 0

    def range(self, prefix: str) -> dict[str, int]:
        if not PREFIX.match(prefix):
            raise ValueError("prefix must be 5 upper-case hex characters")
        if prefix in self.cache:
            return self.cache[prefix]
        headers = {"User-Agent": USER_AGENT}
        if self.padding:
            headers["Add-Padding"] = "true"
        url = API + prefix + ("?mode=ntlm" if self.mode == "ntlm" else "")
        req = urllib.request.Request(url, headers=headers, method="GET")
        delay = 1.0
        body = ""
        for attempt in range(self.retries + 1):
            try:
                self.requests += 1
                with self.opener(req, timeout=self.timeout) as resp:
                    body = resp.read().decode("utf-8", "replace")
                break
            except urllib.error.HTTPError as exc:
                if exc.code in (429, 500, 502, 503, 504) and attempt < self.retries:
                    retry_after = exc.headers.get("Retry-After") if exc.headers else None
                    self.sleep(float(retry_after) if retry_after and retry_after.isdigit() else delay)
                    delay *= 2
                    continue
                raise LookupFailed(f"Pwned Passwords API answered HTTP {exc.code} for range {prefix}") from exc
            except (urllib.error.URLError, OSError, TimeoutError) as exc:
                if attempt < self.retries:
                    self.sleep(delay)
                    delay *= 2
                    continue
                reason = getattr(exc, "reason", exc)
                raise LookupFailed(f"could not reach the Pwned Passwords API: {reason}") from exc
        self.cache[prefix] = parse_range(body, MODES[self.mode])
        return self.cache[prefix]


class OfflineSource:
    """Local copies of the range data, for air-gapped machines.

    PATH may be a folder of range files named `<PREFIX>.txt` (the layout the official
    PwnedPasswordsDownloader writes when it does not combine files), or one file of full
    `HASH:COUNT` lines sorted by hash (the combined download). The single file is
    binary-searched, so even a 30+ GB file needs only a few dozen reads per lookup.
    """

    def __init__(self, path: str, mode: str = "sha1"):
        if not os.path.exists(path):
            raise UsageError(f"offline data {path} does not exist")
        self.path = path
        self.mode = mode
        self.hexlen = MODES[mode]
        self.is_dir = os.path.isdir(path)
        self.cache: dict[str, dict[str, int]] = {}
        self.requests = 0
        if not self.is_dir:
            with open(path, "rb") as fh:
                first = fh.readline().split(b":", 1)[0].strip().decode("ascii", "replace")
            if not re.fullmatch(f"[0-9A-Fa-f]{{{self.hexlen}}}", first):
                raise UsageError(f"{path} does not look like a sorted {mode.upper()} HASH:COUNT file")

    def range(self, prefix: str) -> dict[str, int]:
        if not PREFIX.match(prefix):
            raise ValueError("prefix must be 5 upper-case hex characters")
        if prefix not in self.cache:
            self.requests += 1
            self.cache[prefix] = self._dir_range(prefix) if self.is_dir else self._file_range(prefix)
        return self.cache[prefix]

    def _dir_range(self, prefix: str) -> dict[str, int]:
        for name in (prefix, prefix.lower()):
            p = os.path.join(self.path, name + ".txt")
            if os.path.isfile(p):
                with open(p, encoding="ascii", errors="replace") as fh:
                    return parse_range(fh.read(), self.hexlen)
        raise LookupFailed(f"range {prefix} is missing from {self.path} (download it or use the online mode)")

    @staticmethod
    def _line_at(fh, pos: int) -> tuple[int, bytes]:
        if pos == 0:
            fh.seek(0)
        else:
            fh.seek(pos - 1)
            fh.readline()  # finish the line that `pos - 1` sits in
        start = fh.tell()
        return start, fh.readline()

    def _file_range(self, prefix: str) -> dict[str, int]:
        key = prefix.encode("ascii")
        with open(self.path, "rb") as fh:
            size = os.fstat(fh.fileno()).st_size
            lo, hi = 0, size
            while lo < hi:  # smallest offset whose next full line has a hash >= prefix
                mid = (lo + hi) // 2
                _, line = self._line_at(fh, mid)
                if line and line[:5].upper() < key:
                    lo = mid + 1
                else:
                    hi = mid
            start, _ = self._line_at(fh, lo)
            fh.seek(start)
            lines = []
            for line in fh:
                if line[:5].upper() != key:
                    break
                lines.append(line.decode("ascii", "replace"))
        return parse_range("".join(lines), self.hexlen)


# ---------------------------------------------------------------- input
def read_lines(stream, label: str) -> list[tuple[str, str]]:
    items = []
    for no, raw in enumerate(stream, 1):
        pw = raw.rstrip("\r\n")
        if pw:
            items.append((f"{label} line {no}", pw))
    return items


def _read_hash_file(path: str, hexlen: int, kind: str) -> list[tuple[str, str, bool]]:
    try:
        with open(path, encoding="ascii", errors="replace") as fh:
            rows = read_lines(fh, path)
    except OSError as exc:
        raise UsageError(f"cannot read {path}: {exc.strerror}") from exc
    out = []
    for where, v in rows:
        # accept HASH, HASH:label and pwdump-style user:rid:LM:NT::: (the NT hash is the 4th field)
        fields = v.strip().split(":")
        cand = fields[3] if kind == "NTLM" and len(fields) >= 4 and len(fields[0]) != hexlen else fields[0]
        if not re.fullmatch(f"[0-9A-Fa-f]{{{hexlen}}}", cand):
            raise UsageError(f"{where}: not a {hexlen}-character {kind} hex digest")
        out.append((where, cand.upper(), True))
    return out


def collect(args, stdin=None, prompt=getpass.getpass) -> list[tuple[str, str, bool]]:
    """Return (where, value, is_hash) tuples from exactly one input source."""
    stdin = stdin or sys.stdin
    if args.stdin:
        return [(w, v, False) for w, v in read_lines(stdin, "stdin")]
    if args.file:
        try:
            with open(args.file, encoding="utf-8", errors="surrogateescape") as fh:
                return [(w, v, False) for w, v in read_lines(fh, args.file)]
        except OSError as exc:
            raise UsageError(f"cannot read {args.file}: {exc.strerror}") from exc
    if args.sha1_file:
        return _read_hash_file(args.sha1_file, 40, "SHA-1")
    if args.ntlm_file:
        return _read_hash_file(args.ntlm_file, 32, "NTLM")
    try:
        pw = prompt("Password (input hidden): ")
    except (EOFError, KeyboardInterrupt) as exc:
        raise UsageError("no password entered") from exc
    if not pw:
        raise UsageError("no password entered")
    return [("prompt", pw, False)]


# ---------------------------------------------------------------- checking
def check(items, source, min_count: int = 1, mode: str = "sha1", strength: bool = False) -> dict:
    results = []
    for i, (where, value, is_hash) in enumerate(items, 1):
        h = value if is_hash else digest(value, mode)
        prefix, suffix = h[:5], h[5:]
        count = source.range(prefix).get(suffix, 0)
        row = {
            "index": i,
            "where": where,
            "shown_as": f"{mode} {h[:5]}…" if is_hash else mask(value),
            "hash_prefix": prefix,
            "count": count,
            "pwned": count >= min_count,
        }
        if strength and not is_hash:
            row["weak"] = strength_issues(value)
        results.append(row)
    return {"checked": len(results), "pwned": sum(r["pwned"] for r in results),
            "weak": sum(bool(r.get("weak")) for r in results), "min_count": min_count, "hash": mode,
            "ranges_fetched": source.requests, "results": results}


def render(rep: dict, mode: str) -> str:
    out = []
    width = max((len(r["where"]) for r in rep["results"]), default=0)
    shown = max((len(r["shown_as"]) for r in rep["results"]), default=0)
    for r in rep["results"]:
        if r["pwned"]:
            verdict = f"PWNED  seen {r['count']:,} times in breaches"
        elif r["count"]:
            verdict = f"ok     seen {r['count']:,} times (below --min-count {rep['min_count']})"
        else:
            verdict = "ok     not found"
        out.append(f"{r['where']:<{width}}  {r['shown_as']:<{shown}}  {verdict}")
        if r.get("weak"):
            out.append(f"{'':<{width}}  {'':<{shown}}  weak: " + "; ".join(r["weak"]))
    how = ("offline, nothing sent" if mode == "offline"
           else "online, only the first 5 characters of each hash were sent")
    out.append(f"\n{rep['pwned']} of {rep['checked']} password(s) found in breach data "
               f"({how}; {rep['ranges_fetched']} range lookup(s))")
    if any("weak" in r for r in rep["results"]):
        out.append(f"{rep['weak']} password(s) have strength warnings")
    if rep["pwned"]:
        out.append("Change every PWNED password wherever it is used. Attackers try these lists first.")
    return "\n".join(out)


def main(argv: list[str] | None = None, stdin=None, prompt=getpass.getpass, opener=None, sleep=time.sleep) -> int:
    p = argparse.ArgumentParser(prog="pwned-password-checker", description=__doc__)
    src = p.add_mutually_exclusive_group()
    src.add_argument("--stdin", action="store_true", help="read one password per line from standard input")
    src.add_argument("-f", "--file", help="audit a file of passwords, one per line (your own lists only)")
    src.add_argument("--sha1-file", help="audit SHA-1 hex digests, one per line (`HASH` or `HASH:label`)")
    src.add_argument("--ntlm-file", help="audit NTLM hex digests (`HASH`, `HASH:label` or pwdump `user:rid:lm:nt:::`)")
    p.add_argument("--ntlm", action="store_true", help="hash typed or listed passwords as NTLM instead of SHA-1")
    p.add_argument("--offline", metavar="PATH", help="use a local range folder or sorted HASH:COUNT file; no network")
    p.add_argument("--min-count", type=int, default=1, help="breach count needed to call a password pwned (default 1)")
    p.add_argument("--strength", action="store_true", help="also print local strength warnings (length, patterns)")
    p.add_argument("--fail-weak", action="store_true", help="exit 1 when a password has strength warnings")
    p.add_argument("--no-padding", action="store_true", help="do not ask the API for padded responses")
    p.add_argument("--timeout", type=float, default=10.0, help="seconds per API request (default 10)")
    p.add_argument("--retries", type=int, default=2, help="retries on rate limits and network errors (default 2)")
    p.add_argument("--json", action="store_true", help="JSON output (masked, never the password or full hash)")
    p.add_argument("--version", action="version", version=__version__)
    a = p.parse_args(argv)
    mode = "ntlm" if (a.ntlm or a.ntlm_file) else "sha1"
    try:
        if a.min_count < 1 or a.retries < 0:
            raise UsageError("--min-count must be at least 1 and --retries not negative")
        if a.sha1_file and a.ntlm:
            raise UsageError("--sha1-file holds SHA-1 digests; drop --ntlm")
        items = collect(a, stdin, prompt)
        if not items:
            raise UsageError("no passwords to check")
        if a.offline:
            source, where = OfflineSource(a.offline, mode), "offline"
        else:
            source, where = OnlineSource(opener, padding=not a.no_padding, timeout=a.timeout, retries=a.retries,
                                         sleep=sleep, mode=mode), "online"
        rep = check(items, source, a.min_count, mode, a.strength or a.fail_weak)
    except (UsageError, LookupFailed) as exc:
        print(f"pwned-password-checker: {exc}", file=sys.stderr)
        return 2
    except KeyboardInterrupt:
        return 130
    rep["mode"] = where
    print(json.dumps(rep, indent=2, ensure_ascii=False) if a.json else render(rep, where))
    return 1 if rep["pwned"] or (a.fail_weak and rep["weak"]) else 0


if __name__ == "__main__":
    raise SystemExit(main())
