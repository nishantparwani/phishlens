"""Query-time logic: take whatever the user pasted, return a verdict they can act on and the
evidence behind it. Three layers, kept separate so each can be explained:

  facts    who owns this address (allowlist, restricted zones), what the structure is
  model    the stacked detector's probability and the validation-derived thresholds
  reasons  rule evidence in plain words, what-if attribution, character saliency
"""
from __future__ import annotations

import json
from functools import lru_cache

import numpy as np

from . import brands, config
from .features import NAMES, SHORTENERS, featurise, top_domains
from .models import Detector, logit
from .urls import extract_urls, parse

FEATURE_WORDS = {
    "url_len": "overall length", "host_len": "hostname length", "path_len": "path length", "query_len": "query length",
    "n_subdomains": "number of subdomains", "host_hyphens": "hyphens in hostname", "host_digits": "digits in hostname",
    "host_digit_ratio": "share of digits in hostname", "label_len": "domain name length", "label_digits": "digits in domain name",
    "label_hyphens": "hyphens in domain name", "label_entropy": "randomness of domain name", "label_gibberish": "domain name does not look like a word",
    "label_vowel_ratio": "vowel share in domain name", "sub_len": "subdomain length", "path_depth": "folders in path",
    "path_entropy": "randomness of path", "path_digit_ratio": "digits in path", "longest_path_token": "longest word in path",
    "n_params": "number of query parameters", "query_entropy": "randomness of query", "n_special": "special characters",
    "n_pct_encoded": "percent-encoding", "max_digit_run": "longest run of digits", "has_token_blob": "long random token",
    "is_ip": "raw IP address", "odd_port": "unusual port", "https": "uses https", "punycode": "punycode (non-Latin) name",
    "has_userinfo": "'@' trick in address", "double_slash": "'//' inside path", "tld_len": "TLD length",
    "shared_hosting": "free / shared hosting", "shortener": "link shortener", "is_homepage": "bare homepage",
    "ext_php": "server script (.php)", "ext_html": "static page (.html)", "ext_exec": "downloadable file",
    "sensitive_host": "bait words in hostname", "sensitive_path": "bait words in path", "fake_tld_in_sub": "fake domain ending inside subdomain",
    "scheme_word_in_host": "'http' inside hostname", "www_inside": "'www' in the wrong place", "brand_exact": "brand name outside its own site",
    "brand_typo": "misspelt brand", "brand_homoglyph": "look-alike brand", "brand_path": "brand name in path",
    "brand_india": "Indian brand named", "n_brands": "brands named", "official_domain": "official brand domain",
    "restricted_zone": "restricted zone (gov.in, bank.in ...)", "tld_risk": "track record of this TLD",
}


@lru_cache(maxsize=1)
def detector() -> Detector:
    return Detector.load()


@lru_cache(maxsize=1)
def report() -> dict:
    return json.loads(config.REPORT_FILE.read_text(encoding="utf-8"))


def _evidence(p, rep, f: dict, rank: int | None) -> list[dict]:
    ev = []
    add = lambda level, title, detail: ev.append({"level": level, "title": title, "detail": detail})
    if rep.official:
        add("good", f"Belongs to {rep.official.name}", f"{p.site} is on the list of domains {rep.official.name} actually owns.")
    elif rep.restricted_zone:
        add("good", f"Restricted zone .{rep.restricted_zone}", f"The public cannot register names ending in .{rep.restricted_zone}; only verified organisations can.")
    for h in rep.hits:
        b = next(x for x in brands.BRANDS if x.name == h.brand)
        real = ", ".join(sorted(d for d in b.domains if "." in d)[:3])
        if rep.official or rep.restricted_zone:
            continue
        if h.kind == "exact":
            add("bad", f"Uses the name “{h.keyword}” but is not {h.brand}", f"The real sites are {real}. This link goes to {p.site}.")
        elif h.kind == "typosquat":
            add("bad", f"“{h.where}” is one typo away from “{h.keyword}”", f"A misspelling of {h.brand}. The real sites are {real}.")
        elif h.kind == "homoglyph":
            add("bad", f"“{h.where}” is drawn to look like “{h.keyword}”", f"Look-alike characters imitating {h.brand}. The real sites are {real}.")
        else:
            add("warn", f"Mentions {h.brand} in the path", f"Anyone can type a brand name after the slash. The site itself is {p.site}.")
    if p.is_ip:
        add("bad", "Address is a raw IP number", "Legitimate services send you names, not numbers.")
    if p.userinfo:
        add("bad", "The “@” trick", f"Everything before “@” ({p.userinfo[:30]}) is ignored by the browser. The real destination is {p.host}.")
    if f["punycode"]:
        add("bad", "Non-Latin look-alike letters", f"The hostname is really “{p.host}” (punycode). It displays as “{p.host_unicode}”.")
    if f["fake_tld_in_sub"] and not rep.official:
        add("bad", "A fake domain ending inside the subdomain", f"“{p.subdomain}” is only a label chosen by the owner of {p.site}.")
    if f["ext_exec"]:
        add("bad", "Downloads a file", f"The link ends in “.{p.path.rsplit('.', 1)[-1][:6]}”. Banks never send apps or archives by link.")
    if f["shortener"]:
        add("warn", "Link shortener", "The real destination is hidden. No tool can judge it from this string; ask the sender for the full link.")
    if f["shared_hosting"] and not rep.official:
        add("warn", "Free / shared hosting", f"Anyone can publish a page under {p.site.split('.', 1)[-1]} in minutes, without identity checks.")
    if f["odd_port"]:
        add("warn", f"Unusual port :{p.port}", "Public websites almost never need a port number in the link.")
    if f["n_subdomains"] >= 3 and not rep.official:
        add("warn", f"{int(f['n_subdomains'])} subdomains deep", "Long chains of subdomains push the real domain out of sight on a phone.")
    words = int(f["sensitive_host"] + f["sensitive_path"])
    if words and not rep.official and not rep.restricted_zone:
        add("warn", f"{words} bait word{'s' if words > 1 else ''}", "Words like login, verify, kyc, reward, update are over-represented in phishing links.")
    if f["label_gibberish"] > 3.3 and f["label_len"] >= 7 and not f["shared_hosting"]:
        add("warn", "Domain name looks machine-made", f"“{p.site.split('.')[0]}” does not resemble real words or names (surprise {f['label_gibberish']:.1f} nats/char; typical names are near 2.4).")
    if rank:
        add("good" if rank <= 10000 else "info", f"Popular site: rank {rank:,} worldwide",
            "Listed in the Tranco top-100k. Popularity is context, not proof: popular platforms also host user pages.")
    elif not rep.official and not rep.restricted_zone and not p.is_ip:
        add("info", "Not among the 100,000 most visited sites", "Most of the web is not, so this alone means little.")
    if p.scheme == "http":
        add("info", "No encryption (http)", "Weak evidence either way: scam sites get free certificates too.")
    return ev


def check_url(raw: str, explain: bool = True) -> dict:
    p = parse(raw)
    if p is None:
        return {"input": raw[:300], "ok": False, "verdict": "unreadable", "headline": "Not a web link",
                "advice": "This does not parse as an http(s) address."}
    det = detector()
    x, tld, rep = featurise(p)
    f = dict(zip(NAMES, x.tolist()))
    u = p.canonical
    sc = det.score([u], x[None, :], [tld])
    prob = float(sc.ensemble[0])
    thr = det.thresholds
    rank = top_domains().get(p.site) or top_domains().get(p.apex)

    if rep.official is not None:
        verdict, headline = "official", f"Official {rep.official.name} domain"
        advice = "The domain belongs to the organisation it claims to be. Still type addresses yourself for banking."
    elif rep.restricted_zone:
        verdict, headline = "official", f"Restricted .{rep.restricted_zone} domain"
        advice = "Only verified organisations can hold this kind of address."
    elif f["shortener"]:
        verdict, headline = "hidden", "Destination is hidden"
        advice = "Shortened links cannot be judged from the text. Do not open it from an unexpected message."
    elif prob >= thr["danger"]:
        verdict, headline = "danger", "Very likely phishing"
        advice = "Do not open. Do not enter OTP, PIN, card or login details. Report it at cybercrime.gov.in or call 1930."
    elif prob >= thr["suspicious"]:
        verdict, headline = "suspicious", "Suspicious"
        advice = "Treat as unsafe. Reach the organisation through its app or a link you typed yourself."
    else:
        verdict, headline = "clear", "No phishing pattern found"
        advice = "Nothing in the address matches known phishing patterns. That is not a guarantee about the page itself."

    out = {
        "input": raw[:300], "ok": True, "verdict": verdict, "headline": headline, "advice": advice,
        "score": round(prob, 4), "thresholds": {k: round(v, 4) for k, v in thr.items()},
        "url": p.defanged, "site": p.site,
        "parts": {"scheme": p.scheme, "userinfo": p.userinfo, "subdomain": p.subdomain, "site": p.site,
                  "port": p.port if p.port not in (None, 80, 443) else None,
                  "path": p.path if p.path != "/" else "", "query": p.query},
        "models": {"checklist": int(sc.checklist[0]), "features": round(float(sc.features[0]), 4),
                   "ngrams": round(float(sc.ngrams[0]), 4), "charcnn": round(float(sc.charcnn[0]), 4)},
        "rank": rank,
        "evidence": _evidence(p, rep, f, rank),
    }
    if explain:
        # what-if attribution: set one feature back to its typical legitimate value, see how the log-odds move
        names = det.fm.names
        row = np.concatenate([x, det.fm.enc.transform([tld])])
        base_row = np.concatenate([det.medians, [det.fm.enc.prior]])
        M = np.repeat(row[None, :], len(names) + 1, axis=0)
        for j in range(len(names)):
            M[j + 1, j] = base_row[j]
        z = logit(det.fm.gbm.predict_proba(M[:, det.fm.keep])[:, 1])
        deltas = z[0] - z[1:]
        top = np.argsort(-np.abs(deltas))[:7]
        out["attribution"] = [{"feature": FEATURE_WORDS.get(names[j], names[j]), "value": round(float(row[j]), 3),
                               "typical": round(float(base_row[j]), 3), "delta": round(float(deltas[j]), 3)}
                              for j in top if abs(deltas[j]) > 0.05]
        sal = det.cnn.saliency(u)
        out["saliency"] = {"text": u[: len(sal)], "values": [round(v, 3) for v in sal]}
    return out


def check_text(text: str) -> dict:
    """Accepts a bare URL or a whole message. Returns one result per link found, worst first."""
    text = text.strip()
    found = extract_urls(text) if (" " in text or "\n" in text) else [text]
    if not found and text:
        found = [text] if parse(text) else []
    results = [check_url(u) for u in found[:10]]
    sev = {"danger": 0, "suspicious": 1, "hidden": 2, "unreadable": 3, "clear": 4, "official": 5}
    results.sort(key=lambda r: (sev.get(r["verdict"], 9), -r.get("score", 0)))
    return {"n_links": len(results), "results": results, "is_message": len(found) != 1 or found[0] != text}


def overview() -> dict:
    r = report()
    m = r["main"]
    return {
        "generated": r["generated"], "data": r["data"], "gate": r["gate"],
        "ensemble": {k: v for k, v in m["models"]["ensemble"].items() if k != "roc"},
        "checklist": {k: v for k, v in m["models"]["checklist"].items() if k != "roc"},
        "operating_points": m["operating_points"], "n_brands": len(brands.BRANDS),
        "shorteners": len(SHORTENERS),
    }
