"""Train the detector and run every experiment. Output: data/model/ and data/report.json.

The report is the product's conscience. Each experiment answers one way a phishing classifier can
look better than it is:

  main        future, never-seen sites, low false-alarm operating points (not accuracy)
  leakage     the same models scored the easy way (random split) versus the honest way
  shortcut    what happens when the legitimate examples are just popular homepages
  robustness  cheap tricks an attacker can apply without changing where the link goes
  slices      who gets missed: by feed, by hosting type, by brand, by month
"""
from __future__ import annotations

import json
import random
import time
from datetime import datetime, timezone

import numpy as np
import pandas as pd
from sklearn.metrics import average_precision_score, roc_auc_score, roc_curve

from . import brands, config, dataset
from .features import NAMES, featurise_many
from .models import Detector, FeatureModel, NgramModel, augment, canonical, checklist_score, logit
from .urls import defang, parse

FPR_GRID = np.logspace(-4, 0, 60)


def log(msg):
    print(f"[build {datetime.now():%H:%M:%S}] {msg}", flush=True)


# ------------------------------------------------------------------ metrics
def tpr_at_fpr(y, s, fpr):
    f, t, _ = roc_curve(y, s)
    return float(np.interp(fpr, f, t))


def summarise(y, s, curve=True) -> dict:
    y = np.asarray(y)
    out = {
        "auc": round(float(roc_auc_score(y, s)), 4),
        "ap": round(float(average_precision_score(y, s)), 4),
        "tpr_at_1pct": round(tpr_at_fpr(y, s, 0.01), 4),
        "tpr_at_01pct": round(tpr_at_fpr(y, s, 0.001), 4),
    }
    if curve:
        f, t, _ = roc_curve(y, s)
        out["roc"] = [[round(float(x), 5), round(float(np.interp(x, f, t)), 4)] for x in FPR_GRID]
    return out


def calibration(y, p, bins=10) -> dict:
    y, p = np.asarray(y), np.asarray(p)
    edges = np.linspace(0, 1, bins + 1)
    rows, ece = [], 0.0
    for a, b in zip(edges[:-1], edges[1:]):
        m = (p >= a) & (p < b if b < 1 else p <= b)
        if m.sum():
            rows.append({"lo": round(float(a), 2), "hi": round(float(b), 2), "n": int(m.sum()),
                         "mean_pred": round(float(p[m].mean()), 4), "frac_phish": round(float(y[m].mean()), 4)})
            ece += m.mean() * abs(p[m].mean() - y[m].mean())
    return {"bins": rows, "ece": round(float(ece), 4)}


def precision_at_prevalence(tpr, fpr, prev):
    tp, fp = tpr * prev, fpr * (1 - prev)
    return tp / (tp + fp) if tp + fp > 0 else 0.0


# ------------------------------------------------------------------ evasions
def mutations(url: str) -> dict[str, str]:
    """Edits that keep the link working and landing on the same page."""
    p = parse(url)
    scheme, rest = url.split("://", 1)
    sep = "&" if "?" in rest else "?"
    host_end = min([i for i in (rest.find("/"), rest.find("?")) if i != -1] or [len(rest)])
    host, tail = rest[:host_end], rest[host_end:] or "/"
    out = {
        "upper-case host": f"{scheme.upper()}://{host.upper()}{tail}",
        "default port + trailing dot": f"{scheme}://{host}.:{443 if scheme == 'https' else 80}{tail}",
        "percent-encode path": f"{scheme}://{host}" + "".join(f"%{ord(c):02x}" if c.isalpha() and i % 2 else c for i, c in enumerate(tail)),
        "add #fragment": url + "#about-us/privacy-policy/contact",
        "switch to https": "https://" + rest,
        "add tracking params": url + sep + "utm_source=newsletter&utm_medium=email&utm_campaign=weekly",
        "add friendly words": url + sep + "ref=about-us&page=privacy-policy&lang=en&category=news-blog",
    }
    if p and not p.is_ip and not host.startswith("www."):
        out["prepend www."] = f"{scheme}://www.{rest}"
    return out


# ------------------------------------------------------------------ main
def run():
    t0 = time.time()
    log("assembling dataset")
    df = dataset.build(verbose=True)
    if config.FAST:
        attrs = dict(df.attrs)
        df = df.sample(frac=0.15, random_state=config.SEED).reset_index(drop=True)
        df.attrs.update(attrs)
        config.CNN_EPOCHS = 1
    log("computing features for every row")
    X_all, tld_all = featurise_many(df.url.tolist())
    tld_all = np.array(tld_all, dtype=object)
    urls = df.url.values
    y = df.label.values
    idx = {s: np.where(df.split.values == s)[0] for s in ("train", "valid", "test", "dropped", "tranco_extra")}
    tr, va, te = idx["train"], idx["valid"], idx["test"]
    report: dict = {"generated": datetime.now(timezone.utc).isoformat(timespec="seconds")}

    # ---- data summary
    ts = df.ts
    report["data"] = {
        "n_raw": int(df.attrs["n_raw"]), "n_kept": int(len(df)),
        "test_starts": str(pd.Timestamp(df.attrs["t_test"], unit="s").date()),
        "valid_starts": str(pd.Timestamp(df.attrs["t_valid"], unit="s").date()),
        "first": str(pd.Timestamp(ts.min(), unit="s").date()), "last": str(pd.Timestamp(ts.max(), unit="s").date()),
        "max_per_site": config.MAX_URLS_PER_SITE,
        "splits": {s: {"phish": int((y[i] == 1).sum()), "legit": int((y[i] == 0).sum()),
                       "sites": int(df.site.iloc[i].nunique())} for s, i in idx.items()},
        "sources": [{"source": s, "label": int(l), "n": int(n)} for (l, s), n in
                    df[df.split.isin(["train", "valid", "test"])].groupby(["label", "source"]).size().items()],
        "site_overlap_train_test": int(len(set(df.site.iloc[tr]) & set(df.site.iloc[te]))),
    }

    # ---- the detector
    log(f"training detector: train {len(tr):,}  valid {len(va):,}  test {len(te):,}")
    det = Detector().fit(urls[tr].tolist(), y[tr], urls[va].tolist(), y[va], log=log)
    det.save()
    sc = det.score(urls[te].tolist(), X_all[te], tld_all[te])
    yt = y[te]
    main = {"models": {
        "checklist": summarise(yt, sc.checklist), "features": summarise(yt, sc.features),
        "ngrams": summarise(yt, sc.ngrams), "charcnn": summarise(yt, sc.charcnn), "ensemble": summarise(yt, sc.ensemble)}}
    main["stack"] = {"weights": dict(zip(["features", "ngrams", "charcnn"], np.round(det.stack_w, 3).tolist())),
                     "bias": round(det.stack_b, 3)}
    main["cnn_history"] = det.cnn.history
    for k, m in main["models"].items():
        log(f"  {k:10s} AUC {m['auc']:.4f}  TPR@1% {m['tpr_at_1pct']:.3f}  TPR@0.1% {m['tpr_at_01pct']:.3f}")

    # ---- operating points: promised on validation, measured on test
    ops = {}
    for name, promised in (("suspicious", config.FPR_SUSPICIOUS), ("danger", config.FPR_DANGER)):
        thr = det.thresholds[name]
        fpr = float((sc.ensemble[yt == 0] >= thr).mean())
        tpr = float((sc.ensemble[yt == 1] >= thr).mean())
        ops[name] = {"threshold": round(thr, 4), "promised_fpr": promised, "test_fpr": round(fpr, 5), "test_tpr": round(tpr, 4),
                     "false_alarms": int((sc.ensemble[yt == 0] >= thr).sum()), "legit_tested": int((yt == 0).sum()),
                     "caught": int((sc.ensemble[yt == 1] >= thr).sum()), "phish_tested": int((yt == 1).sum()),
                     "precision_at_realistic_prevalence": round(precision_at_prevalence(tpr, fpr, config.REALISTIC_PREVALENCE), 4)}
    main["operating_points"] = ops
    main["realistic_prevalence"] = config.REALISTIC_PREVALENCE
    main["calibration"] = calibration(yt, sc.ensemble)
    # the same policy for the baseline: checklist threshold that keeps ~1% false alarms on validation
    Xva = X_all[va]
    cl_va = checklist_score(Xva)
    cl_thr = float(np.quantile(cl_va[y[va] == 0], 1 - config.FPR_SUSPICIOUS)) + 1e-9
    main["checklist_at_suspicious"] = {"threshold": cl_thr, "test_fpr": round(float((sc.checklist[yt == 0] > cl_thr).mean()), 5),
                                       "test_tpr": round(float((sc.checklist[yt == 1] > cl_thr).mean()), 4)}
    report["main"] = main
    thr_s, thr_d = det.thresholds["suspicious"], det.thresholds["danger"]

    # ---- slices
    dte = df.iloc[te].reset_index(drop=True)
    flag = sc.ensemble >= thr_s
    Xte = X_all[te]
    fi = {n: i for i, n in enumerate(NAMES)}

    def rate(mask):
        return {"n": int(mask.sum()), "rate": round(float(flag[mask].mean()), 4) if mask.sum() else None}

    ph, lg = (dte.label == 1).values, (dte.label == 0).values
    brand_any = (Xte[:, fi["brand_exact"]] + Xte[:, fi["brand_typo"]] + Xte[:, fi["brand_homoglyph"]]) > 0
    shared, is_ip = Xte[:, fi["shared_hosting"]] > 0, Xte[:, fi["is_ip"]] > 0
    official = Xte[:, fi["official_domain"]] > 0
    report["slices"] = {
        "caught_by_feed": {s: rate(ph & (dte.source == s).values) for s in ("phishtank", "openphish", "phishdb", "phishdb_india")},
        "caught_by_hosting": {
            "attacker's own domain": rate(ph & ~shared & ~is_ip & ~official),
            "free / shared hosting (vercel.app, weebly.com ...)": rate(ph & shared),
            "raw IP address": rate(ph & is_ip),
            "hosted on a big brand's own domain": rate(ph & official),
        },
        "caught_by_brand_signal": {"names a known brand in the host": rate(ph & brand_any), "no brand named": rate(ph & ~brand_any)},
        "caught_india_targeted": rate(ph & dte.india.values),
        "caught_homepage_only": rate(ph & (Xte[:, fi["is_homepage"]] > 0)),
        "false_alarms_by_source": {s: rate(lg & (dte.source == s).values) for s in ("hackernews", "wikipedia", "commoncrawl", "tranco")},
        "false_alarms_india_sites": rate(lg & dte.india.values),
        "false_alarms_login_pages": rate(lg & (Xte[:, fi["sensitive_path"]] > 0)),
    }
    # drift: detection rate month by month through the test period
    pt = dte[(dte.source == "phishtank")].copy()
    pt["month"] = pd.to_datetime(pt.ts, unit="s").dt.strftime("%Y-%m")
    pt["hit"] = flag[pt.index.values]
    report["drift"] = [{"month": m, "n": int(g.hit.size), "caught": round(float(g.hit.mean()), 4)} for m, g in pt.groupby("month") if len(g) >= 30]

    # ---- examples (defanged)
    order = np.argsort(sc.ensemble)
    miss = [i for i in order if yt[i] == 1][:10]
    fa = [i for i in order[::-1] if yt[i] == 0][:10]
    report["examples"] = {
        "missed_phish": [{"url": defang(urls[te][i])[:140], "score": round(float(sc.ensemble[i]), 4), "source": dte.source[i]} for i in miss],
        "false_alarms": [{"url": defang(urls[te][i])[:140], "score": round(float(sc.ensemble[i]), 4), "source": dte.source[i]} for i in fa],
    }

    # ---- leakage: random split vs honest split, same two models
    log("experiment: leakage (random split vs future + unseen sites)")
    pool = np.concatenate([tr, va, te, idx["dropped"]])
    pool = pool[df.source.values[pool] != "openphish"]
    rng = np.random.default_rng(config.SEED)
    perm = rng.permutation(pool)
    n_te = len(te)
    r_te, r_tr = perm[:n_te], perm[n_te:]
    honest_tr = np.concatenate([tr, va])

    def two_models(a, b):
        fm = FeatureModel().fit(X_all[a], tld_all[a], y[a])
        ng = NgramModel().fit(urls[a].tolist(), y[a])
        return {"features": summarise(y[b], fm.predict(X_all[b], tld_all[b]), curve=False),
                "ngrams": summarise(y[b], ng.predict(urls[b].tolist()), curve=False)}, fm, ng

    rnd, _, _ = two_models(r_tr, r_te)
    hon, fm_h, ng_h = two_models(honest_tr, te)
    seen = float(np.isin(df.site.values[r_te], df.site.values[r_tr]).mean())
    report["leakage"] = {"random_split": rnd, "honest_split": hon, "share_of_random_test_on_sites_seen_in_training": round(seen, 3)}
    log(f"  random  {rnd}")
    log(f"  honest  {hon}")

    # ---- shortcut: legit = popular homepages only
    log("experiment: shortcut (legit examples are homepages only)")
    home = np.concatenate([np.where((df.source.values == "tranco") & np.isin(df.split.values, ["train", "valid"]))[0], idx["tranco_extra"]])
    rng.shuffle(home)
    h_cal, h_fit = home[: len(home) // 6], home[len(home) // 6:]
    ph_tr = honest_tr[y[honest_tr] == 1]
    a = np.concatenate([ph_tr, h_fit])
    fm_s = FeatureModel().fit(X_all[a], tld_all[a], y[a])
    ng_s = NgramModel().fit(urls[a].tolist(), y[a])
    short = {}
    for name, pred in (("features", lambda i: fm_s.predict(X_all[i], tld_all[i])), ("ngrams", lambda i: ng_s.predict(urls[i].tolist()))):
        thr = float(np.quantile(pred(h_cal), 1 - config.FPR_SUSPICIOUS))
        p = pred(te)
        in_dist = np.concatenate([te[yt == 1], h_cal])
        short[name] = {
            "auc_on_its_own_kind_of_test": round(float(roc_auc_score(y[in_dist], pred(in_dist))), 4),
            "false_alarms_on_homepages": round(float((pred(h_cal) >= thr).mean()), 4),
            "false_alarms_on_real_test_links": round(float((p[yt == 0] >= thr).mean()), 4),
            "false_alarms_by_source": {s: round(float((p[(yt == 0) & (dte.source == s).values] >= thr).mean()), 4)
                                       for s in ("hackernews", "wikipedia", "commoncrawl") if ((yt == 0) & (dte.source == s).values).any()},
            "caught": round(float((p[yt == 1] >= thr).mean()), 4),
        }
    report["shortcut"] = {"n_homepages": int(len(h_fit)), "models": short}
    log(f"  {short}")

    # ---- robustness: same test before and after augmentation, then the shipped ensemble
    log("experiment: robustness to free evasions")

    class Pair:
        """Features + n-grams, averaged in log-odds. Cheap enough to train twice."""
        def __init__(self, tu, ty):
            X, t = featurise_many(tu)
            self.fm, self.ng = FeatureModel().fit(X, t, np.asarray(ty)), NgramModel().fit(tu, np.asarray(ty))
            self.thr = float(np.quantile(self.p(urls[va].tolist())[y[va] == 0], 1 - config.FPR_SUSPICIOUS))

        def p(self, us):
            X, t = featurise_many(us)
            return (logit(self.fm.predict(X, t)) + logit(self.ng.predict(us))) / 2

    tu, ty = urls[tr].tolist(), y[tr].tolist()
    au, ay = augment(tu, ty)
    plain, hard = Pair(tu, ty), Pair(tu + au, ty + ay)
    cand = te[(yt == 1) & (df.source.values[te] == "phishtank")]
    pyrng = random.Random(config.SEED)
    sample = pyrng.sample(list(cand), min(3000, len(cand)))
    orig = urls[sample].tolist()
    muts = [mutations(u) for u in orig]

    def caught3(us):
        return (round(float((plain.p(us) >= plain.thr).mean()), 4), round(float((hard.p(us) >= hard.thr).mean()), 4),
                round(float((det.score(us).ensemble >= thr_s).mean()), 4))

    # the same edits applied to legitimate test links: a fix must not work by flagging everything decorated
    legit = pyrng.sample(list(te[yt == 0]), min(3000, int((yt == 0).sum())))
    legit_u = urls[legit].tolist()
    legit_m = [mutations(u) for u in legit_u]
    fa = lambda us: round(float((det.score(us).ensemble >= thr_s).mean()), 4)

    a0, b0, c0 = caught3(orig)
    rob = [{"mutation": "none (original link)", "plain": a0, "augmented": b0, "ensemble": c0, "n": len(orig), "handled_by": "",
            "legit_flagged": fa(legit_u)}]
    for name in ("upper-case host", "default port + trailing dot", "percent-encode path", "add #fragment",
                 "prepend www.", "switch to https", "add tracking params", "add friendly words"):
        keep = [i for i, m in enumerate(muts) if name in m]
        mu = canonical([muts[i][name] for i in keep])
        same = float(np.mean([m == orig[i] for m, i in zip(mu, keep)]))
        ok = [m for m in mu if m]
        a1, b1, c1 = caught3(ok)
        rob.append({"mutation": name, "plain": a1, "augmented": b1, "ensemble": c1, "n": len(ok),
                    "handled_by": "canonicaliser (model sees the identical string)" if same > 0.99 else "model",
                    "legit_flagged": fa([x for x in canonical([m[name] for m in legit_m if name in m]) if x])})
    report["robustness"] = rob
    report["robustness_fpr"] = {
        "plain": round(float((plain.p(urls[te].tolist())[yt == 0] >= plain.thr).mean()), 5),
        "augmented": round(float((hard.p(urls[te].tolist())[yt == 0] >= hard.thr).mean()), 5)}
    for r in rob:
        log(f"  {r['mutation']:30s} plain {r['plain']:.3f}  augmented {r['augmented']:.3f}  ensemble {r['ensemble']:.3f}  legit flagged {r['legit_flagged']:.4f}  {r['handled_by']}")

    # ---- which evidence matters: permutation importance + group ablations (feature model, honest split)
    log("experiment: feature importance and ablations")
    base = tpr_at_fpr(yt, fm_h.predict(Xte, tld_all[te]), 0.01)
    names = FeatureModel.names
    imp = []
    M = np.column_stack([Xte, fm_h.enc.transform(tld_all[te])])
    for j, n in enumerate(names):
        drops = []
        for r in range(3):
            Mp = M.copy()
            Mp[:, j] = np.random.default_rng(r).permutation(Mp[:, j])
            drops.append(base - tpr_at_fpr(yt, fm_h.gbm.predict_proba(Mp)[:, 1], 0.01))
        imp.append({"feature": n, "drop": round(float(np.mean(drops)), 4)})
    imp.sort(key=lambda d: -d["drop"])
    groups = {
        "brand engine": tuple(n for n in names if n.startswith("brand") or n in ("n_brands", "official_domain", "restricted_zone")),
        "TLD risk": ("tld_risk", "tld_len"),
        "gibberish + entropy": ("label_gibberish", "label_entropy", "label_vowel_ratio", "path_entropy", "query_entropy"),
        "https flag": ("https",),
        "path + query shape": tuple(n for n in names if n.startswith(("path", "query", "n_params", "longest_path", "ext_", "is_homepage", "has_token", "n_special", "n_pct", "double_slash", "sensitive_path"))),
    }
    abl = [{"removed": "nothing", "tpr_at_1pct": round(base, 4), "auc": hon["features"]["auc"]}]
    for g, cols in groups.items():
        fm = FeatureModel(drop=cols).fit(X_all[honest_tr], tld_all[honest_tr], y[honest_tr])
        p = fm.predict(Xte, tld_all[te])
        abl.append({"removed": g, "tpr_at_1pct": round(tpr_at_fpr(yt, p, 0.01), 4), "auc": round(float(roc_auc_score(yt, p)), 4)})
    report["importance"] = {"permutation": imp[:18], "ablation": abl}

    # ---- brand watch (whole collection, defanged)
    log("brand watch")
    ph_all = df[(df.label == 1)].reset_index()
    seen_b: dict[str, dict] = {}
    te_pos = {int(i): k for k, i in enumerate(te)}
    for row in ph_all.itertuples():
        p = parse(row.url)
        if not p:
            continue
        rep = brands.analyse(p)
        if rep.official is not None:
            continue
        for h in rep.hits:
            if h.kind == "path":
                continue
            b = seen_b.setdefault(h.brand, {"brand": h.brand, "india": h.india, "n": 0, "kinds": {}, "tested": 0, "caught": 0, "examples": []})
            b["n"] += 1
            b["kinds"][h.kind] = b["kinds"].get(h.kind, 0) + 1
            if row.index in te_pos:
                b["tested"] += 1
                b["caught"] += int(flag[te_pos[row.index]])
            if len(b["examples"]) < 4 and len(row.url) < 90:
                b["examples"].append(defang(row.url))
    report["brands"] = sorted(seen_b.values(), key=lambda b: -b["n"])

    # ---- gate
    e, c = main["models"]["ensemble"], main["models"]["checklist"]
    singles = {k: main["models"][k]["tpr_at_1pct"] for k in ("features", "ngrams", "charcnn")}
    report["gate"] = {
        "rule": "The learned detector ships only if, on future never-seen sites, it catches more phishing than the red-flag checklist at the same 1% false-alarm budget.",
        "ensemble_tpr_at_1pct": e["tpr_at_1pct"], "checklist_tpr_at_1pct": c["tpr_at_1pct"],
        "best_single": max(singles, key=singles.get), "best_single_tpr_at_1pct": max(singles.values()),
        "passed": bool(e["tpr_at_1pct"] > c["tpr_at_1pct"]),
        "ensemble_beats_best_single": bool(e["tpr_at_1pct"] >= max(singles.values())),
    }
    report["build_seconds"] = round(time.time() - t0, 1)
    config.REPORT_FILE.write_text(json.dumps(report, indent=1), encoding="utf-8")
    log(f"gate passed: {report['gate']['passed']}  | wrote {config.REPORT_FILE.name} in {report['build_seconds']} s")
    return report
