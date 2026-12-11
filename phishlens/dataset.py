"""Turn raw feeds into one clean table with an honest train / validation / test split.

Three rules, each of which removes a way of fooling yourself:

1. Canonicalise and de-duplicate, then cap rows per site. One phishing kit sprays thousands of
   near-identical URLs; uncapped, the score measures "have I seen this campaign" and nothing else.
2. Split by time. Train on the past, test on the future, because that is how it will be used.
3. Split by site. A site (registrable domain, private suffixes included) that appears in training
   never appears in validation or test. Every test URL is on a site the model has never seen.

Sources without timestamps (Wikipedia, Common Crawl, Tranco, Phishing.Database) are assigned to a
split by a hash of the site, in the same proportions. OpenPhish is never trained on.
"""
from __future__ import annotations

import gzip
import hashlib
import json
import random

import numpy as np
import pandas as pd

from . import brands, config
from .urls import parse


def _rows(urls, label, source, ts=None, india=None):
    out = []
    for i, u in enumerate(urls):
        p = parse(str(u))
        if p is None or len(p.canonical) > 2000:
            continue
        out.append((p.canonical, label, source, ts[i] if ts is not None else np.nan, p.site, p.host,
                    bool(india[i]) if india is not None else False))
    return out


def _load_raw() -> pd.DataFrame:
    R = config.RAW
    rows = []
    pt = pd.read_csv(R / "phishtank.csv.gz")
    ts = pd.to_datetime(pt.submission_time, utc=True).astype("int64") // 10 ** 9
    rows += _rows(pt.url.tolist(), 1, "phishtank", ts.tolist())
    if (R / "openphish.txt").exists():
        rows += _rows((R / "openphish.txt").read_text(encoding="utf-8").split(), 1, "openphish")
    for name, src in (("phishdb_india.txt", "phishdb_india"), ("phishdb_sample.txt", "phishdb")):
        if (R / name).exists():
            rows += _rows((R / name).read_text(encoding="utf-8", errors="ignore").split(), 1, src)
    if (R / "hn.jsonl").exists():
        hn = [json.loads(x) for x in (R / "hn.jsonl").read_text(encoding="utf-8").splitlines()]
        rows += _rows([h["url"] for h in hn], 0, "hackernews", [h["ts"] for h in hn])
    if (R / "wikipedia.txt").exists():
        wk = [x.split("\t", 1) for x in (R / "wikipedia.txt").read_text(encoding="utf-8").splitlines() if "\t" in x]
        wk = [(i, u if not u.startswith("//") else "https:" + u) for i, u in wk]
        rows += _rows([u for _, u in wk], 0, "wikipedia", india=[i == "1" for i, _ in wk])
    if (R / "commoncrawl.txt").exists():
        cc = (R / "commoncrawl.txt").read_text(encoding="utf-8").split()
        rows += _rows(cc, 0, "commoncrawl", india=[True] * len(cc))
    with gzip.open(config.TOP_DOMAINS_FILE, "rt", encoding="utf-8") as f:
        top = f.read().split()
    rng = random.Random(config.SEED)
    pick = rng.sample(top, 24000)
    rows += _rows([f"https://{'www.' if rng.random() < 0.5 else ''}{d}/" for d in pick], 0, "tranco")
    return pd.DataFrame(rows, columns=["url", "label", "source", "ts", "site", "host", "india_src"])


_ARCHIVES = ("web.archive.org", "archive.org", "archive.today", "archive.ph", "archive.is", "webcitation.org",
             "ghostarchive.org", "archive.md", "wayback.archive-it.org")


def _bucket(site: str) -> float:
    return int(hashlib.md5(site.encode()).hexdigest()[:8], 16) / 0xFFFFFFFF


def build(verbose=True) -> pd.DataFrame:
    df = _load_raw()
    n_raw = len(df)
    # A URL listed as both phishing and legitimate is phishing (legit lists are not verified).
    df = df.sort_values(["label", "ts"], ascending=[False, True]).drop_duplicates("url")
    # Archive links embed another URL in their path; they are not what a user would be sent.
    df = df[~df.host.isin(_ARCHIVES) & ~df.site.isin(_ARCHIVES)]
    # Note: a site can legitimately appear under both labels (a phishing form hosted on a big
    # platform). Both are kept; that ambiguity is real and the model has to live with it.

    # ---- cap per site (keep the earliest rows so the time split still means something)
    df["_r"] = np.random.default_rng(config.SEED).random(len(df))
    df = df.sort_values(["ts", "_r"], na_position="last")
    df = df[df.groupby(["site", "label"]).cumcount() < config.MAX_URLS_PER_SITE].copy()

    # ---- time cut-offs from the phishing timeline
    pt = df[df.source == "phishtank"].ts
    t_test = float(pt.quantile(1 - config.TEST_FRACTION))
    t_valid = float(pt[pt < t_test].quantile(1 - config.VALID_FRACTION))

    def by_time(ts):
        return np.where(ts >= t_test, "test", np.where(ts >= t_valid, "valid", "train"))

    def by_hash(site):
        b = _bucket(site)
        cut_test = 1 - config.TEST_FRACTION
        cut_valid = cut_test * (1 - config.VALID_FRACTION)
        return "test" if b >= cut_test else ("valid" if b >= cut_valid else "train")

    has_ts = df.ts.notna()
    df["time_split"] = ""
    df.loc[has_ts, "time_split"] = by_time(df.loc[has_ts, "ts"].values)
    df.loc[~has_ts, "time_split"] = df.loc[~has_ts, "site"].map(by_hash)
    df.loc[df.source == "openphish", "time_split"] = "test"

    # ---- site grouping: a site belongs to the earliest split it appears in
    order = {"train": 0, "valid": 1, "test": 2}
    first = df.assign(o=df.time_split.map(order)).groupby("site").o.min()
    df["split"] = np.where(df.time_split.map(order).values == df.site.map(first).values, df.time_split, "dropped")
    # Tranco homepages: a slice joins the main data, the rest is kept for the shortcut experiment.
    tr = df.index[(df.source == "tranco") & (df.split != "dropped")]
    extra = tr[6000:]
    df.loc[extra, "split"] = "tranco_extra"
    # OpenPhish rows on sites already seen in training would be "dropped" above; the rest are a clean
    # test of a feed the model was never trained on.
    # India-related: sits under .in, came from the Indian official-site crawl, or names an Indian brand
    df["india"] = df.host.str.endswith(".in") | (df.source == "commoncrawl") | df.url.map(_india_brand)
    df = df.drop(columns=["_r", "india_src"]).reset_index(drop=True)
    df.attrs.update(t_test=t_test, t_valid=t_valid, n_raw=n_raw)
    df.to_parquet(config.DATASET_FILE, index=False)
    (config.DATA / "dataset_meta.json").write_text(json.dumps({"t_test": t_test, "t_valid": t_valid, "n_raw": n_raw}))
    if verbose:
        print(f"raw rows {n_raw:,} -> kept {len(df):,}")
        print(pd.crosstab([df.label, df.source], df.split).to_string())
        print("test starts", pd.Timestamp(t_test, unit="s").date(), "| valid starts", pd.Timestamp(t_valid, unit="s").date())
    return df


def _india_brand(url: str) -> bool:
    p = parse(url)
    return bool(p) and any(h.india for h in brands.analyse(p).hits)


def load() -> pd.DataFrame:
    df = pd.read_parquet(config.DATASET_FILE)
    df.attrs.update(json.loads((config.DATA / "dataset_meta.json").read_text()))
    return df
