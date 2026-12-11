"""Download raw data. Every source is public, free and keyless.

Phishing (label 1)
  PhishTank          human-verified, currently-online phishing URLs with submission timestamps
  OpenPhish          community feed; kept completely out of training as an "unseen feed" test
  Phishing.Database  very large active list; used only to find India-targeted links

Legitimate (label 0)
  Hacker News        timestamped links people actually shared: deep paths, query strings, all TLDs
  Wikipedia          external links cited by random articles, plus India-focused articles
  Common Crawl       real pages on Indian bank / government / fintech sites: /login, /netbanking, ...
                     the hard negatives that a lazy model calls phishing
  Tranco             top-1M popularity list: homepages, the gibberish language model, and context

We never open any of the URLs we collect. Lists only.
"""
from __future__ import annotations

import gzip
import io
import json
import random
import re
import shutil
import time
import zipfile
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone

import requests

from . import config
from .brands import BRANDS

S = requests.Session()
S.headers["User-Agent"] = config.USER_AGENT
T0 = datetime(2023, 1, 1, tzinfo=timezone.utc).timestamp()


def log(msg: str):
    print(f"[fetch {datetime.now():%H:%M:%S}] {msg}", flush=True)


def _get(url: str, timeout=60, tries=3, **kw):
    for i in range(tries):
        try:
            r = S.get(url, timeout=timeout, **kw)
            if r.status_code == 200:
                return r
            if r.status_code in (403, 404, 410):
                return None
        except requests.RequestException:
            pass
        time.sleep(1.5 * (i + 1))
    return None


def _have(name: str, force: bool) -> bool:
    f = config.RAW / name
    return f.exists() and f.stat().st_size > 0 and not force


# ---------------------------------------------------------------- phishing
def phishtank(force=False):
    if _have("phishtank.csv.gz", force):
        return
    r = _get("http://data.phishtank.com/data/online-valid.csv.gz", timeout=180)
    if r:
        (config.RAW / "phishtank.csv.gz").write_bytes(r.content)
        log(f"phishtank {len(r.content) / 1e6:.1f} MB")


def openphish(force=False):
    if _have("openphish.txt", force):
        return
    r = _get("https://openphish.com/feed.txt")
    if r:
        (config.RAW / "openphish.txt").write_text(r.text, encoding="utf-8")
        log(f"openphish {len(r.text.splitlines())} urls")


def phishing_database(force=False):
    """Stream the big active list; keep India-keyword matches and a small random sample."""
    if _have("phishdb_india.txt", force):
        return
    kws = sorted({k for b in BRANDS if b.india for k in b.keywords if len(k) >= 5} | {"kyc", "sbi", "upi", "hdfc", "icici"})
    pat = re.compile("|".join(map(re.escape, kws)), re.IGNORECASE)
    url = "https://raw.githubusercontent.com/Phishing-Database/Phishing.Database/master/phishing-links-ACTIVE.txt"
    rng = random.Random(config.SEED)
    india, sample, n = [], [], 0
    try:
        with S.get(url, stream=True, timeout=300) as r:
            if r.status_code != 200:
                return
            for line in r.iter_lines(decode_unicode=True):
                if not line:
                    continue
                n += 1
                if pat.search(line):
                    india.append(line)
                elif rng.random() < 0.02:
                    sample.append(line)
    except requests.RequestException as e:
        log(f"phishing.database interrupted after {n} lines ({e})")
    if n:
        (config.RAW / "phishdb_india.txt").write_text("\n".join(india), encoding="utf-8")
        (config.RAW / "phishdb_sample.txt").write_text("\n".join(sample), encoding="utf-8")
        log(f"phishing.database scanned {n} lines: {len(india)} India-keyword, {len(sample)} sampled")


# ---------------------------------------------------------------- legitimate
def hackernews(force=False, windows=130):
    if _have("hn.jsonl", force):
        return
    now = time.time()
    step = (now - T0) / windows

    def one(i):
        a, b = int(T0 + i * step), int(T0 + (i + 1) * step)
        r = _get("https://hn.algolia.com/api/v1/search_by_date", params={
            "tags": "story", "hitsPerPage": 1000, "attributesToRetrieve": "url,created_at_i",
            "numericFilters": f"created_at_i>{a},created_at_i<{b},points>1"})
        if not r:
            return []
        return [(h["url"], h["created_at_i"]) for h in r.json().get("hits", []) if h.get("url")]

    rows = []
    with ThreadPoolExecutor(4) as ex:
        for chunk in ex.map(one, range(windows)):
            rows.extend(chunk)
    with open(config.RAW / "hn.jsonl", "w", encoding="utf-8") as f:
        for u, t in rows:
            f.write(json.dumps({"url": u, "ts": t}) + "\n")
    log(f"hackernews {len(rows)} urls")


_INDIA_SEARCHES = [
    "bank India", "Indian company", "Government of India ministry", "Indian university", "Indian newspaper",
    "Indian startup", "Reserve Bank of India", "Mumbai", "Bengaluru company", "Indian insurance", "NSE listed company",
    "Indian e-commerce", "Indian railway", "Indian state government scheme", "Indian fintech", "Indian mutual fund",
    "Delhi", "Indian telecom", "Indian film", "Indian cricket", "Hyderabad", "Chennai", "Pune", "Kolkata", "Indian hospital",
    "Indian airline", "Indian NGO", "Indian public sector undertaking", "UPI payment", "Indian stock broker",
]


def wikipedia(force=False, random_batches=300):
    """One polite request per second; Wikipedia rate-limits bursts (HTTP 429)."""
    if _have("wikipedia.txt", force):
        return
    api = "https://en.wikipedia.org/w/api.php"
    base = {"action": "query", "format": "json", "prop": "extlinks", "ellimit": "max", "maxlag": 5}
    jobs = []
    for q in _INDIA_SEARCHES:
        for off in range(0, 100, 20):
            jobs.append(dict(base, generator="search", gsrsearch=q, gsrlimit=20, gsroffset=off, _india=1))
    jobs += [dict(base, generator="random", grnnamespace=0, grnlimit=20) for _ in range(random_batches)]
    random.Random(config.SEED).shuffle(jobs)
    n = 0
    with open(config.RAW / "wikipedia.part", "w", encoding="utf-8") as f:
        for params in jobs:
            india = params.pop("_india", 0)
            for attempt in range(5):
                try:
                    r = S.get(api, params=params, timeout=40)
                except requests.RequestException:
                    time.sleep(5)
                    continue
                if r.status_code == 200:
                    pages = r.json().get("query", {}).get("pages", {})
                    for p in pages.values():
                        for l in p.get("extlinks", []):
                            f.write(str(india) + "\t" + l["*"] + "\n")
                            n += 1
                    break
                time.sleep(min(60, float(r.headers.get("Retry-After", 5 * (attempt + 1)))))
            time.sleep(1.0)
    (config.RAW / "wikipedia.part").replace(config.RAW / "wikipedia.txt")
    log(f"wikipedia {n} external links")


def commoncrawl(force=False, budget_s=900):
    """Real URLs on official Indian sites. The index server is slow and flaky, so this is best-effort
    inside a time budget; whatever arrives is used."""
    if _have("commoncrawl.txt", force):
        return
    info = _get("https://index.commoncrawl.org/collinfo.json")
    if not info:
        return
    indexes = [x["cdx-api"] for x in info.json()[:3]]
    targets = [(d, "domain") for b in BRANDS if b.india for d in sorted(b.domains) if "." in d]
    zones = [("*.gov.in", None), ("*.bank.in", None), ("*.nic.in", None), ("*.co.in", None), ("*.ac.in", None), ("*.org.in", None)]
    t_end = time.time() + budget_s
    out = []

    def query(target, match, page=None, limit=400):
        params = {"url": target, "output": "json", "fl": "url", "filter": "status:200", "limit": limit}
        if match:
            params["matchType"] = match
        if page is not None:
            params["page"] = page
        for api in indexes:
            if time.time() > t_end:
                return []
            try:
                r = S.get(api, params=params, timeout=45)
            except requests.RequestException:
                continue
            if r.status_code == 200:
                return [json.loads(x)["url"] for x in r.text.splitlines() if x.startswith("{")]
            time.sleep(2)
        return []

    rng = random.Random(config.SEED)
    part = config.RAW / "commoncrawl.part"
    n = 0
    with open(part, "w", encoding="utf-8") as f:       # written as it arrives: an interrupted run keeps its work
        def save(got):
            nonlocal n
            f.write("".join(u + chr(10) for u in got))
            f.flush()
            n += len(got)

        rng.shuffle(targets)
        for d, match in targets[:25]:                  # bank / UPI / government sites first: the valuable ones
            if time.time() > t_end - budget_s / 2:
                break
            save(query(d, match))
        log(f"commoncrawl official domains: {n}")
        for zone, _ in zones:                          # then random pages of each zone for a spread of sites
            for page in rng.sample(range(0, 300), 6):
                if time.time() > t_end:
                    break
                save(query(zone, None, page=page, limit=1500))
            log(f"commoncrawl {zone}: total {n}")
    part.replace(config.RAW / "commoncrawl.txt")
    log(f"commoncrawl {n} urls")


def tranco(force=False):
    if not _have("tranco.zip", force):
        r = _get("https://tranco-list.eu/top-1m.csv.zip", timeout=180)
        if r:
            (config.RAW / "tranco.zip").write_bytes(r.content)
    f = config.RAW / "tranco.zip"
    if f.exists():
        with zipfile.ZipFile(f) as z:
            lines = io.TextIOWrapper(z.open(z.namelist()[0]), encoding="utf-8").read().splitlines()
        doms = [x.split(",")[1] for x in lines[: config.TOP_DOMAINS_KEPT]]
        with gzip.open(config.TOP_DOMAINS_FILE, "wt", encoding="utf-8") as g:
            g.write("\n".join(doms))
        log(f"tranco top {len(doms)} saved")


def psl(force=False):
    if not _have("public_suffix_list.dat", force):
        r = _get("https://publicsuffix.org/list/public_suffix_list.dat")
        if r:
            (config.RAW / "public_suffix_list.dat").write_bytes(r.content)
    src = config.RAW / "public_suffix_list.dat"
    if src.exists():
        shutil.copyfile(src, config.PSL_FILE)


def run(force=False):
    config.RAW.mkdir(parents=True, exist_ok=True)
    psl(force)
    tranco(force)
    phishtank(force)
    openphish(force)
    with ThreadPoolExecutor(4) as ex:
        futs = [ex.submit(f, force) for f in (hackernews, wikipedia, phishing_database, commoncrawl)]
        for f in futs:
            f.result()
    (config.RAW / "fetched_at.txt").write_text(datetime.now(timezone.utc).isoformat(), encoding="utf-8")
    log("done")
