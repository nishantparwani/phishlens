"""The detectors. Four views of the same string, then a stacker that learns whom to trust.

  checklist   the red flags from security-awareness posters, counted. The baseline to beat.
  features    gradient boosting on the hand-built features (features.py)
  ngrams      logistic regression on hashed character n-grams of host and path
  charcnn     a small 1-D convolutional network that reads raw characters (PyTorch)
  ensemble    logistic regression on the three models' log-odds, fitted on the validation period
"""
from __future__ import annotations

import json
from dataclasses import dataclass

import joblib
import numpy as np
import torch
import torch.nn as nn
from scipy.sparse import hstack
from sklearn.ensemble import HistGradientBoostingClassifier
from sklearn.feature_extraction.text import HashingVectorizer, TfidfTransformer
from sklearn.linear_model import LogisticRegression

from . import config
from .features import NAMES, featurise_many
from .urls import parse

EPS = 1e-6


def logit(p):
    p = np.clip(np.asarray(p, dtype=np.float64), EPS, 1 - EPS)
    return np.log(p / (1 - p))


def sigmoid(z):
    return 1 / (1 + np.exp(-np.asarray(z, dtype=np.float64)))


# ------------------------------------------------------------------ baseline
_F = {n: i for i, n in enumerate(NAMES)}


def checklist_score(X: np.ndarray) -> np.ndarray:
    """Count of classic red flags. No learning: this is what 'common sense' achieves."""
    g = lambda n: X[:, _F[n]]
    return (
        g("is_ip") + g("has_userinfo") + g("odd_port") + g("punycode") + (1 - g("https"))
        + (g("n_subdomains") >= 3) + (g("url_len") > 75) + (g("host_hyphens") >= 2)
        + (g("sensitive_host") + g("sensitive_path") > 0) + g("brand_exact") + g("brand_typo") + g("brand_homoglyph")
        + g("shortener") + g("fake_tld_in_sub")
    ).astype(np.float64)


# ------------------------------------------------------------------ gradient boosting on features
class TldEncoder:
    """Smoothed target encoding: P(phish | TLD) shrunk towards the overall rate for rare TLDs.
    Fitted on training rows only, so the test period cannot leak into it."""

    def __init__(self, m: float = 30.0):
        self.m, self.prior, self.table = m, 0.5, {}

    def fit(self, tlds, y):
        y = np.asarray(y, dtype=float)
        self.prior = float(y.mean())
        n, s = {}, {}
        for t, v in zip(tlds, y):
            n[t] = n.get(t, 0) + 1
            s[t] = s.get(t, 0.0) + v
        self.table = {t: (s[t] + self.m * self.prior) / (n[t] + self.m) for t in n}
        return self

    def transform(self, tlds):
        return np.array([self.table.get(t, self.prior) for t in tlds], dtype=np.float32)


class FeatureModel:
    names = NAMES + ["tld_risk"]

    def __init__(self, drop: tuple[str, ...] = ()):
        self.enc = TldEncoder()
        self.keep = [i for i, n in enumerate(self.names) if n not in drop]
        self.gbm = HistGradientBoostingClassifier(
            max_iter=300, learning_rate=0.1, max_leaf_nodes=48, min_samples_leaf=25, l2_regularization=1.0,
            early_stopping=False, random_state=config.SEED)

    def _mat(self, X, tlds):
        return np.column_stack([X, self.enc.transform(tlds)])[:, self.keep]

    def fit(self, X, tlds, y):
        self.enc.fit(tlds, y)
        self.gbm.fit(self._mat(X, tlds), y)
        return self

    def predict(self, X, tlds):
        return self.gbm.predict_proba(self._mat(X, tlds))[:, 1]


# ------------------------------------------------------------------ character n-grams
def _host_path(urls):
    hosts, paths = [], []
    for u in urls:
        rest = u.split("://", 1)[-1]
        i = min([x for x in (rest.find("/"), rest.find("?")) if x != -1] or [len(rest)])
        hosts.append(rest[:i])
        paths.append(rest[i:])
    return hosts, paths


class NgramModel:
    """Host and path get separate n-gram spaces: 'login' in a hostname and 'login' in a path are
    different evidence."""

    def __init__(self, C: float = 3.0):
        kw = dict(analyzer="char", lowercase=True, alternate_sign=False, norm=None)
        self.hv_host = HashingVectorizer(ngram_range=(2, 5), n_features=config.NGRAM_BUCKETS, **kw)
        self.hv_path = HashingVectorizer(ngram_range=(2, 4), n_features=config.NGRAM_BUCKETS, **kw)
        self.tfidf = TfidfTransformer(sublinear_tf=True)
        self.lr = LogisticRegression(C=C, solver="liblinear", max_iter=200)

    def _mat(self, urls):
        h, p = _host_path(urls)
        return hstack([self.hv_host.transform(["^" + x + "$" for x in h]), self.hv_path.transform(p)]).tocsr()

    def fit(self, urls, y):
        self.lr.fit(self.tfidf.fit_transform(self._mat(urls)), y)
        return self

    def predict(self, urls):
        return self.lr.predict_proba(self.tfidf.transform(self._mat(urls)))[:, 1]


# ------------------------------------------------------------------ character CNN
PAD, UNK = 0, 1
_CHARS = "abcdefghijklmnopqrstuvwxyz0123456789-._~:/?#[]@!$&'()*+,;=%"
_CIDX = {c: i + 2 for i, c in enumerate(_CHARS)}
VOCAB = len(_CHARS) + 2


def encode(urls, max_len=config.MAX_URL_CHARS) -> np.ndarray:
    """URL -> integer ids. Long URLs keep their head (host) and tail (file name / token)."""
    head = int(max_len * 0.7)
    out = np.zeros((len(urls), max_len), dtype=np.int64)
    for i, u in enumerate(urls):
        s = u.lower()
        if len(s) > max_len:
            s = s[:head] + s[-(max_len - head):]
        out[i, : len(s)] = [_CIDX.get(c, UNK) for c in s]
    return out


class CharCNN(nn.Module):
    def __init__(self, emb=32, filters=64, kernels=(2, 3, 4, 5, 7), hidden=128, dropout=0.3):
        super().__init__()
        self.emb = nn.Embedding(VOCAB, emb, padding_idx=PAD)
        self.convs = nn.ModuleList(nn.Conv1d(emb, filters, k, padding=k // 2) for k in kernels)
        self.head = nn.Sequential(nn.Dropout(dropout), nn.Linear(filters * len(kernels), hidden), nn.ReLU(),
                                  nn.Dropout(dropout), nn.Linear(hidden, 1))

    def forward(self, x):
        e = self.emb(x).transpose(1, 2)
        mask = (x == PAD).unsqueeze(1)
        pooled = []
        for conv in self.convs:
            h = torch.relu(conv(e))[:, :, : x.shape[1]]
            pooled.append(h.masked_fill(mask, 0.0).amax(dim=2))      # max over time: "did this pattern occur anywhere"
        return self.head(torch.cat(pooled, dim=1)).squeeze(1)


class CnnModel:
    def __init__(self):
        self.net = CharCNN()
        self.history: list[dict] = []

    def fit(self, urls, y, val_urls=None, val_y=None, epochs=None, log=print):
        epochs = epochs or config.CNN_EPOCHS
        from sklearn.metrics import roc_auc_score
        torch.manual_seed(config.SEED)
        torch.set_num_threads(max(1, torch.get_num_threads()))
        X = torch.from_numpy(encode(urls))
        Y = torch.from_numpy(np.asarray(y, dtype=np.float32))
        opt = torch.optim.AdamW(self.net.parameters(), lr=2e-3, weight_decay=1e-4)
        steps = epochs * ((len(X) + config.CNN_BATCH - 1) // config.CNN_BATCH)
        sched = torch.optim.lr_scheduler.OneCycleLR(opt, max_lr=3e-3, total_steps=steps)
        loss_fn = nn.BCEWithLogitsLoss()
        best, best_state = -1.0, None
        g = torch.Generator().manual_seed(config.SEED)
        for ep in range(epochs):
            self.net.train()
            perm = torch.randperm(len(X), generator=g)
            tot = 0.0
            for i in range(0, len(X), config.CNN_BATCH):
                idx = perm[i: i + config.CNN_BATCH]
                opt.zero_grad()
                loss = loss_fn(self.net(X[idx]), Y[idx])
                loss.backward()
                opt.step()
                sched.step()
                tot += loss.item() * len(idx)
            rec = {"epoch": ep + 1, "train_loss": round(tot / len(X), 4)}
            if val_urls is not None:
                auc = float(roc_auc_score(val_y, self.predict(val_urls)))
                rec["valid_auc"] = round(auc, 4)
                if auc > best:
                    best, best_state = auc, {k: v.clone() for k, v in self.net.state_dict().items()}
            self.history.append(rec)
            log(f"    cnn epoch {rec}")
        if best_state is not None:
            self.net.load_state_dict(best_state)
        return self

    @torch.no_grad()
    def predict_logit(self, urls, batch=2048) -> np.ndarray:
        self.net.eval()
        X = torch.from_numpy(encode(urls))
        return np.concatenate([self.net(X[i: i + batch]).numpy() for i in range(0, len(X), batch)]) if len(X) else np.zeros(0)

    def predict(self, urls):
        return sigmoid(self.predict_logit(urls))

    @torch.no_grad()
    def saliency(self, url: str) -> list[float]:
        """Occlusion: blank one character at a time and record how far the log-odds fall.
        Positive = this character pushed the network towards 'phishing'."""
        self.net.eval()
        x = encode([url])[0]
        n = min(len(url), config.MAX_URL_CHARS)
        batch = np.repeat(x[None, :], n + 1, axis=0)
        for i in range(n):
            lo, hi = max(0, i - 1), min(n, i + 2)        # 3-character window: single chars barely matter
            batch[i + 1, lo:hi] = UNK
        z = self.net(torch.from_numpy(batch)).numpy()
        return [float(z[0] - z[i + 1]) for i in range(n)]


# ------------------------------------------------------------------ augmentation
_FRIENDLY = ("utm_source=newsletter&utm_medium=email", "ref=homepage", "lang=en", "page=about-us", "source=share&id=1024",
             "category=news", "fbclid=IwAR2x9", "ref=privacy-policy&lang=en", "utm_campaign=weekly&utm_source=blog")


def augment(urls, y, seed=config.SEED):
    """Extra training rows that break three shortcuts the robustness test exposed:
    'www. means legitimate', 'https means legitimate', 'tidy query parameters mean legitimate'.
    Phishing links get the legitimate-looking decoration; some legitimate links lose their www."""
    import random as _r
    import re as _re
    rng = _r.Random(seed)
    out_u, out_y = [], []
    for u, label in zip(urls, y):
        r = rng.random()
        scheme, _, rest = u.partition("://")
        if label == 1:
            if r < 0.20 and not rest.startswith("www.") and not _re.match(r"[\d.]+(?:[:/]|$)", rest) and "@" not in rest.split("/")[0]:
                out_u.append(f"{scheme}://www.{rest}")
            elif r < 0.35 and scheme == "http":
                out_u.append("https://" + rest)
            elif r < 0.47:      # 12% of phishing rows, matching the 12% of legitimate rows below
                out_u.append(u + ("&" if "?" in u else "?") + rng.choice(_FRIENDLY))
            else:
                continue
            out_y.append(1)
        elif r < 0.12 and rest.startswith("www."):
            out_u.append(f"{scheme}://{rest[4:]}")
            out_y.append(0)
        elif 0.12 <= r < 0.24:
            # the same parameters go on legitimate links at the same rate, so the decoration itself
            # carries no label: otherwise the model just learns "utm_source = phishing"
            out_u.append(u + ("&" if "?" in u else "?") + rng.choice(_FRIENDLY))
            out_y.append(0)
    return out_u, out_y


# ------------------------------------------------------------------ ensemble
@dataclass
class Scores:
    checklist: np.ndarray
    features: np.ndarray
    ngrams: np.ndarray
    charcnn: np.ndarray
    ensemble: np.ndarray


class Detector:
    """Everything needed to score a URL. This exact object is what gets evaluated and what ships."""

    def __init__(self):
        self.fm, self.ng, self.cnn = FeatureModel(), NgramModel(), CnnModel()
        self.stack_w = np.array([1 / 3, 1 / 3, 1 / 3])
        self.stack_b = 0.0
        self.thresholds = {"suspicious": 0.5, "danger": 0.9}
        self.medians = np.zeros(len(NAMES), dtype=np.float32)

    def fit(self, tr_urls, tr_y, va_urls, va_y, log=print, augmented=True):
        tr_urls, tr_y = list(tr_urls), list(tr_y)
        if augmented:
            au, ay = augment(tr_urls, tr_y)
            log(f"  augmentation adds {len(au):,} rows")
            tr_urls, tr_y = tr_urls + au, tr_y + ay
        Xtr, ttr = featurise_many(tr_urls)
        Xva, tva = featurise_many(va_urls)
        tr_y, va_y = np.asarray(tr_y), np.asarray(va_y)
        log("  fitting gradient boosting on features")
        self.fm.fit(Xtr, ttr, tr_y)
        log("  fitting n-gram logistic regression")
        self.ng.fit(tr_urls, tr_y)
        log("  fitting character CNN")
        self.cnn.fit(tr_urls, tr_y, va_urls, va_y, log=log)
        Z = np.column_stack([logit(self.fm.predict(Xva, tva)), logit(self.ng.predict(va_urls)), self.cnn.predict_logit(va_urls)])
        st = LogisticRegression(C=1.0).fit(Z, va_y)
        self.stack_w, self.stack_b = st.coef_[0], float(st.intercept_[0])
        p = sigmoid(Z @ self.stack_w + self.stack_b)
        neg = np.sort(p[va_y == 0])
        self.thresholds = {
            "suspicious": float(np.quantile(neg, 1 - config.FPR_SUSPICIOUS)),
            "danger": float(np.quantile(neg, 1 - config.FPR_DANGER)),
        }
        self.medians = np.median(Xtr[tr_y == 0], axis=0).astype(np.float32)
        return self

    def score(self, urls, X=None, tlds=None) -> Scores:
        if X is None:
            X, tlds = featurise_many(urls)
        f, n, c = self.fm.predict(X, tlds), self.ng.predict(urls), self.cnn.predict(urls)
        z = np.column_stack([logit(f), logit(n), logit(c)]) @ self.stack_w + self.stack_b
        return Scores(checklist_score(X), f, n, c, sigmoid(z))

    # ---- persistence
    def save(self, d=config.MODEL_DIR):
        d.mkdir(parents=True, exist_ok=True)
        joblib.dump({"fm": self.fm, "tfidf": self.ng.tfidf, "lr": self.ng.lr}, d / "classic.joblib", compress=3)
        torch.save(self.cnn.net.state_dict(), d / "charcnn.pt")
        (d / "meta.json").write_text(json.dumps({
            "stack_w": self.stack_w.tolist(), "stack_b": self.stack_b, "thresholds": self.thresholds,
            "medians": self.medians.tolist(), "cnn_history": self.cnn.history}, indent=1))

    @classmethod
    def load(cls, d=config.MODEL_DIR) -> "Detector":
        self = cls()
        blob = joblib.load(d / "classic.joblib")
        self.fm, self.ng.tfidf, self.ng.lr = blob["fm"], blob["tfidf"], blob["lr"]
        self.cnn.net.load_state_dict(torch.load(d / "charcnn.pt", map_location="cpu"))
        meta = json.loads((d / "meta.json").read_text())
        self.stack_w, self.stack_b = np.array(meta["stack_w"]), meta["stack_b"]
        self.thresholds, self.medians = meta["thresholds"], np.array(meta["medians"], dtype=np.float32)
        self.cnn.history = meta.get("cnn_history", [])
        return self


def canonical(urls) -> list[str]:
    out = []
    for u in urls:
        p = parse(u)
        out.append(p.canonical if p else "")
    return out
