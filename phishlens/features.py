"""Hand-built features: what a security analyst looks at, as numbers.

All features come from the URL string and two static lists (Public Suffix List, brand catalogue).
No DNS, no WHOIS, no page fetch: so scoring is instant, private, and safe to run on live scams.
"""
from __future__ import annotations

import gzip
import math
import re
from collections import Counter
from functools import lru_cache

import numpy as np

from . import brands, config
from .urls import ParsedURL, parse

SENSITIVE = (
    "login", "signin", "logon", "verify", "verification", "secure", "security", "account", "update", "kyc",
    "bank", "banking", "wallet", "otp", "reward", "rewards", "bonus", "confirm", "password", "support", "suspend",
    "unlock", "billing", "payment", "refund", "claim", "gift", "free", "prize", "auth", "recover", "recovery",
    "alert", "customer", "service", "helpdesk", "apk", "netbanking", "webscr", "validate", "authenticate", "redeem",
    "cashback", "lottery", "winner", "blocked", "expire", "pan", "challan", "track", "delivery", "parcel",
)
SHORTENERS = frozenset((
    "bit.ly", "tinyurl.com", "t.co", "goo.gl", "is.gd", "cutt.ly", "rb.gy", "ow.ly", "shorturl.at", "tiny.cc",
    "rebrand.ly", "s.id", "t.ly", "lnkd.in", "buff.ly", "v.gd", "qrco.de", "urlz.fr", "shorter.me", "u.to", "tr.ee",
    "linktr.ee", "x.co", "bl.ink", "short.gy", "surl.li", "2cm.es", "kutt.it", "clck.ru", "wa.link", "l.ead.me",
))
_TLD_TOKENS = frozenset(("com", "net", "org", "in", "co", "gov", "edu", "info", "biz", "uk", "us"))

NAMES = [
    "url_len", "host_len", "path_len", "query_len",
    "n_subdomains", "host_hyphens", "host_digits", "host_digit_ratio",
    "label_len", "label_digits", "label_hyphens", "label_entropy", "label_gibberish", "label_vowel_ratio",
    "sub_len", "path_depth", "path_entropy", "path_digit_ratio", "longest_path_token", "n_params", "query_entropy",
    "n_special", "n_pct_encoded", "max_digit_run", "has_token_blob",
    "is_ip", "odd_port", "https", "punycode", "has_userinfo", "double_slash", "tld_len",
    "shared_hosting", "shortener", "is_homepage",
    "ext_php", "ext_html", "ext_exec",
    "sensitive_host", "sensitive_path", "fake_tld_in_sub", "scheme_word_in_host", "www_inside",
    "brand_exact", "brand_typo", "brand_homoglyph", "brand_path", "brand_india", "n_brands",
    "official_domain", "restricted_zone",
]


def entropy(s: str) -> float:
    if not s:
        return 0.0
    n = len(s)
    return -sum(c / n * math.log2(c / n) for c in Counter(s).values())


@lru_cache(maxsize=1)
def top_domains() -> dict[str, int]:
    """Tranco top list -> rank. Context for the UI and the corpus for the gibberish model."""
    if not config.TOP_DOMAINS_FILE.exists():
        return {}
    with gzip.open(config.TOP_DOMAINS_FILE, "rt", encoding="utf-8") as f:
        return {d: i + 1 for i, d in enumerate(f.read().split())}


@lru_cache(maxsize=1)
def _bigram_model():
    """Character bigram language model of real domain names (add-one smoothing).
    Real names look like language; machine-made ones (xk2jq9v) do not."""
    alphabet = "abcdefghijklmnopqrstuvwxyz0123456789-^$"
    idx = {c: i for i, c in enumerate(alphabet)}
    counts = np.ones((len(alphabet), len(alphabet)))
    for d in list(top_domains())[:50000]:
        label = "^" + d.split(".")[0] + "$"
        for a, b in zip(label, label[1:]):
            if a in idx and b in idx:
                counts[idx[a], idx[b]] += 1
    logp = np.log(counts / counts.sum(axis=1, keepdims=True))
    return idx, logp


def gibberish(label: str) -> float:
    """Average surprise per character (nats). ~2.3 for dictionary-like names, 3.5+ for random strings."""
    idx, logp = _bigram_model()
    s = "^" + label.lower() + "$"
    tot, n = 0.0, 0
    for a, b in zip(s, s[1:]):
        if a in idx and b in idx:
            tot -= logp[idx[a], idx[b]]
            n += 1
    return tot / n if n else 0.0


def _max_run(s: str, pred) -> int:
    best = cur = 0
    for c in s:
        cur = cur + 1 if pred(c) else 0
        best = max(best, cur)
    return best


def featurise(p: ParsedURL) -> tuple[np.ndarray, str, brands.BrandReport]:
    """-> (feature vector aligned with NAMES, tld string, brand report)"""
    rep = brands.analyse(p)
    host = p.host
    site_label = p.site.split(".")[0] if not p.is_ip else ""
    sub = p.subdomain
    path, query = p.path, p.query
    path_tokens = [t for t in re.split(r"[^a-zA-Z0-9]+", path) if t]
    host_tokens = [t for t in re.split(r"[^a-z0-9]+", host) if t]
    sub_tokens = [t for t in re.split(r"[^a-z0-9]+", sub) if t]
    pq_low = (path + "?" + query).lower()
    pq_tokens = set(re.split(r"[^a-z0-9]+", pq_low))
    own_host_tokens = set(re.split(r"[^a-z0-9]+", host[: len(host) - len(p.suffix)])) if p.suffix else set(host_tokens)
    last = path.rsplit("/", 1)[-1].lower()
    ext = last.rsplit(".", 1)[-1] if "." in last else ""
    letters = [c for c in site_label if c.isalpha()]
    kinds = {h.kind for h in rep.hits}
    f = {
        "url_len": len(p.canonical), "host_len": len(host), "path_len": len(path), "query_len": len(query),
        "n_subdomains": len(sub.split(".")) if sub else 0,
        "host_hyphens": host.count("-"), "host_digits": sum(c.isdigit() for c in host),
        "host_digit_ratio": sum(c.isdigit() for c in host) / max(len(host), 1),
        "label_len": len(site_label), "label_digits": sum(c.isdigit() for c in site_label),
        "label_hyphens": site_label.count("-"), "label_entropy": entropy(site_label),
        "label_gibberish": gibberish(site_label) if site_label else 0.0,
        "label_vowel_ratio": sum(c in "aeiou" for c in letters) / max(len(letters), 1),
        "sub_len": len(sub), "path_depth": path.count("/") - (1 if path.endswith("/") else 0),
        "path_entropy": entropy(path), "path_digit_ratio": sum(c.isdigit() for c in path) / max(len(path), 1),
        "longest_path_token": max((len(t) for t in path_tokens), default=0),
        "n_params": query.count("=") if query else 0, "query_entropy": entropy(query),
        "n_special": sum(pq_low.count(c) for c in "@%=&~_;,+!*$"), "n_pct_encoded": pq_low.count("%"),
        "max_digit_run": _max_run(p.canonical, str.isdigit),
        "has_token_blob": float(any(len(t) >= 20 and any(c.isdigit() for c in t) and any(c.isalpha() for c in t)
                                    for t in path_tokens + re.split(r"[^a-zA-Z0-9]+", query))),
        "is_ip": float(p.is_ip), "odd_port": float(p.port not in (None, 80, 443)),
        "https": float(p.scheme == "https"), "punycode": float("xn--" in host),
        "has_userinfo": float(bool(p.userinfo)), "double_slash": float("//" in path),
        "tld_len": len(p.suffix.split(".")[-1]) if p.suffix else 0,
        "shared_hosting": float(p.private_suffix), "shortener": float(p.site in SHORTENERS or p.apex in SHORTENERS),
        "is_homepage": float(path == "/" and not query),
        "ext_php": float(ext in ("php", "asp", "aspx", "jsp", "cgi")), "ext_html": float(ext in ("html", "htm", "shtml")),
        "ext_exec": float(ext in ("apk", "exe", "zip", "scr", "msi", "bat", "js", "rar", "iso", "dmg")),
        "sensitive_host": sum(w in own_host_tokens or (len(w) > 4 and any(w in t for t in own_host_tokens)) for w in SENSITIVE),
        "sensitive_path": sum(w in pq_tokens for w in SENSITIVE),
        # "sbi.co.in.evil.xyz": a TLD-looking label sitting inside the subdomain, after a first label
        "fake_tld_in_sub": float(any(t in _TLD_TOKENS for t in sub_tokens[1:])),
        "scheme_word_in_host": float(any(t in ("http", "https") for t in host_tokens)),
        "www_inside": float("www" in host_tokens[1:]),
        "brand_exact": float("exact" in kinds), "brand_typo": float("typosquat" in kinds),
        "brand_homoglyph": float("homoglyph" in kinds), "brand_path": float("path" in kinds),
        "brand_india": float(any(h.india for h in rep.hits)), "n_brands": len(rep.hits),
        "official_domain": float(rep.official is not None), "restricted_zone": float(bool(rep.restricted_zone)),
    }
    tld = p.suffix.split(".")[-1] if p.suffix else ("ip" if p.is_ip else "")
    return np.array([f[n] for n in NAMES], dtype=np.float32), tld, rep


def featurise_many(urls: list[str]) -> tuple[np.ndarray, list[str]]:
    X = np.zeros((len(urls), len(NAMES)), dtype=np.float32)
    tlds = []
    for i, u in enumerate(urls):
        p = parse(u)
        if p is None:
            tlds.append("")
            continue
        X[i], tld, _ = featurise(p)
        tlds.append(tld)
    return X, tlds
