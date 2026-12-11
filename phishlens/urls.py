"""URL parsing, canonicalisation, defanging. Written by hand because phishing URLs are built to
confuse standard parsers (userinfo tricks, integer IPs, trailing dots, mixed case, punycode).

Nothing in this project ever connects to a URL it analyses. Everything is decided from the string.
"""
from __future__ import annotations

import ipaddress
import re
from dataclasses import dataclass
from urllib.parse import unquote

from .psl import get_psl

_SCHEME = re.compile(r"^([a-zA-Z][a-zA-Z0-9+.\-]*)://")
_URL_IN_TEXT = re.compile(
    r"""(?:(?:https?|hxxps?)://|www\.)[^\s<>"'`]+"""
    r"""|(?<![@\w.])(?:[a-z0-9](?:[a-z0-9\-]{0,61}[a-z0-9])?(?:\.|\[\.\]))+[a-z]{2,18}(?::\d{2,5})?(?:/[^\s<>"'`]*)?""",
    re.IGNORECASE,
)
_TRAILING_PUNCT = ".,;:!?)]}>'\""


@dataclass(frozen=True)
class ParsedURL:
    raw: str
    scheme: str
    userinfo: str
    host: str            # lower-case, ASCII (punycode) form, no trailing dot
    host_unicode: str    # human-readable form of the host
    port: int | None
    path: str
    query: str
    fragment: str
    is_ip: bool
    suffix: str
    apex: str
    site: str
    subdomain: str
    private_suffix: bool

    @property
    def canonical(self) -> str:
        """The string the models see. Canonicalisation removes free evasions (case, default ports,
        trailing dots, needless percent-encoding) before any learning happens."""
        port = "" if self.port in (None, 80, 443) else f":{self.port}"
        user = f"{self.userinfo}@" if self.userinfo else ""
        q = f"?{self.query}" if self.query else ""
        return f"{self.scheme}://{user}{self.host}{port}{self.path}{q}"

    @property
    def defanged(self) -> str:
        return defang(self.canonical)


def refang(s: str) -> str:
    s = s.strip().strip("<>")
    s = re.sub(r"^hxxp", "http", s, flags=re.IGNORECASE)
    return s.replace("[.]", ".").replace("(.)", ".").replace("[:]", ":").replace("[dot]", ".")


def defang(s: str) -> str:
    """Make a URL unclickable for display: http -> hxxp, dots in the host -> [.]"""
    m = _SCHEME.match(s)
    if not m:
        return s.replace(".", "[.]")
    rest = s[m.end():]
    cut = len(rest)
    for ch in "/?#":
        i = rest.find(ch)
        if i != -1:
            cut = min(cut, i)
    scheme = m.group(1).lower().replace("http", "hxxp")
    return f"{scheme}://{rest[:cut].replace('.', '[.]')}{rest[cut:]}"


def _decode_ip(host: str) -> str | None:
    """Return dotted IPv4 if host is an IP in any disguise (dotted, integer, hex, octal), else None."""
    if host.startswith("[") and host.endswith("]"):
        try:
            return str(ipaddress.ip_address(host[1:-1]))
        except ValueError:
            return None
    parts = host.split(".")
    if not 1 <= len(parts) <= 4:
        return None
    nums = []
    for p in parts:
        try:
            if p.lower().startswith("0x"):
                nums.append(int(p, 16))
            elif len(p) > 1 and p.startswith("0") and p.isdigit():
                nums.append(int(p, 8))
            elif p.isdigit():
                nums.append(int(p))
            else:
                return None
        except ValueError:
            return None
    if len(nums) == 4 and all(0 <= n <= 255 for n in nums):
        return ".".join(map(str, nums))
    if len(nums) == 1 and 2 ** 24 <= nums[0] < 2 ** 32:      # e.g. http://3232235777/
        return str(ipaddress.ip_address(nums[0]))
    return None


def _clean_path(path: str) -> str:
    """Decode percent-escapes of unreserved characters only (%61 -> a), keep the rest."""
    def rep(m):
        ch = chr(int(m.group(1), 16))
        return ch if (ch.isalnum() and ch.isascii()) or ch in "-._~" else m.group(0).upper()
    return re.sub(r"%([0-9a-fA-F]{2})", rep, path)


def parse(raw: str) -> ParsedURL | None:
    """Parse anything a person might paste. Returns None when there is no usable host."""
    s = refang(raw)
    if not s or len(s) > 4000 or any(c in s for c in " \t\r\n"):
        s = s.split()[0] if s.split() else ""
        if not s:
            return None
    m = _SCHEME.match(s)
    if m:
        scheme = m.group(1).lower()
        rest = s[m.end():]
    else:
        if re.match(r"^(mailto|javascript|tel|data|file|sms|ftp|about|blob):", s, re.IGNORECASE):
            return None
        scheme, rest = "http", s.lstrip("/")
    if scheme not in ("http", "https"):
        return None
    rest, _, fragment = rest.partition("#")
    cut = len(rest)
    for ch in "/?":
        i = rest.find(ch)
        if i != -1:
            cut = min(cut, i)
    authority, tail = rest[:cut], rest[cut:]
    path, _, query = tail.partition("?")
    userinfo, _, hostport = authority.rpartition("@")       # everything before the LAST @ is userinfo
    hostport = unquote(hostport)
    port = None
    if hostport.startswith("["):
        host, _, p = hostport.partition("]")
        host += "]"
        p = p.lstrip(":")
    else:
        host, _, p = hostport.partition(":")
    if p.isdigit() and 0 < int(p) < 65536:
        port = int(p)
    host = host.strip().rstrip(".").lower()
    if not host:
        return None
    ip = _decode_ip(host)
    if ip:
        host_ascii = host_uni = ip
        parts = {"suffix": "", "apex": ip, "site": ip, "subdomain": "", "private_suffix": False}
    else:
        try:
            host_ascii = host.encode("idna").decode("ascii") if not host.isascii() else host
        except UnicodeError:
            host_ascii = host.encode("punycode").decode("ascii") if not host.isascii() else host
        try:
            host_uni = host_ascii.encode("ascii").decode("idna") if "xn--" in host_ascii else host_ascii
        except UnicodeError:
            host_uni = host_ascii
        if not re.fullmatch(r"[a-z0-9._\-]+", host_ascii) or "." not in host_ascii:
            return None
        parts = get_psl().split(host_ascii)
    return ParsedURL(
        raw=raw, scheme=scheme, userinfo=userinfo, host=host_ascii, host_unicode=host_uni, port=port,
        path=_clean_path(path) or "/", query=_clean_path(query), fragment=fragment, is_ip=bool(ip), **parts,
    )


def extract_urls(text: str) -> list[str]:
    """Pull every link out of a pasted SMS / WhatsApp / e-mail body (handles defanged and bare domains)."""
    out, seen = [], set()
    for m in _URL_IN_TEXT.finditer(text):
        u = m.group(0).rstrip(_TRAILING_PUNCT)
        p = parse(u)
        if p is None or not p.suffix and not p.is_ip:
            continue
        if not _SCHEME.match(refang(u)) and not u.lower().startswith("www."):
            # bare "word.word": accept only real public suffixes, to skip "e.g" or "file.txt"
            psl = get_psl()
            if p.suffix not in psl.icann and p.suffix.split(".")[-1] not in psl.icann:
                continue
            if p.suffix.split(".")[-1] in {"txt", "pdf", "doc", "jpg", "png", "apk", "exe", "zip"}:
                continue
        if p.canonical not in seen:
            seen.add(p.canonical)
            out.append(u)
    return out
