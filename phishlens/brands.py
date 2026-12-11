"""Brand impersonation engine.

A phishing link has to look like something the victim trusts. This module knows which names Indian
users trust (banks, UPI apps, government services) and where those names legitimately live, then
looks for the name appearing anywhere else:

  exact       hdfcbank.kyc-update.xyz              brand keyword outside its official domain
  typosquat   hdfcbnak.com                         one edit / swap away (Damerau-Levenshtein = 1)
  homoglyph   paytrn.com, sb1.co.in, xn--...       looks identical after confusable folding
  path        evil.xyz/sbi/netbanking/login        brand only in the path or query

Official domains are an allowlist, not a model output: `onlinesbi.sbi` is SBI because SBI owns it.
"""
from __future__ import annotations

import re
import unicodedata
from dataclasses import dataclass, field

from .urls import ParsedURL

# name, keywords (lower-case, alnum), official registrable domains, india flag
_CATALOGUE = [
    ("State Bank of India", ["sbi", "onlinesbi", "yonosbi", "sbicard", "statebankofindia"],
     ["sbi.co.in", "onlinesbi.sbi", "onlinesbi.com", "sbicard.com", "sbi", "sbi.bank.in", "yonobusiness.sbi"], True),
    ("HDFC Bank", ["hdfc", "hdfcbank"], ["hdfcbank.com", "hdfc.com", "hdfcbank.bank.in", "hdfc.bank.in", "hdfclife.com", "hdfcsec.com", "hdfcfund.com", "hdfcergo.com"], True),
    ("ICICI Bank", ["icici", "icicibank"], ["icicibank.com", "icici.bank.in", "icicibank.bank.in", "icicidirect.com", "iciciprulife.com", "icicilombard.com"], True),
    ("Axis Bank", ["axisbank"], ["axisbank.com", "axisbank.co.in", "axisbank.bank.in", "axis.bank.in"], True),
    ("Kotak Mahindra Bank", ["kotak", "kotakbank", "kotak811"], ["kotak.com", "kotak.bank.in", "kotaksecurities.com", "kotak811.com"], True),
    ("Punjab National Bank", ["pnb", "pnbindia", "netpnb"], ["pnbindia.in", "netpnb.com", "pnb.bank.in", "pnbnet.in"], True),
    ("Bank of Baroda", ["bankofbaroda", "bobibanking", "bobworld"], ["bankofbaroda.in", "bankofbaroda.com", "bobibanking.com", "bankofbaroda.bank.in"], True),
    ("Canara Bank", ["canarabank", "canara"], ["canarabank.com", "canarabank.in", "canarabank.bank.in"], True),
    ("Union Bank of India", ["unionbankofindia", "unionbank"], ["unionbankofindia.co.in", "unionbankonline.co.in", "unionbankofindia.bank.in"], True),
    ("IDFC FIRST Bank", ["idfcfirst", "idfcfirstbank", "idfcbank"], ["idfcfirstbank.com", "idfcbank.com", "idfcfirst.bank.in"], True),
    ("Yes Bank", ["yesbank"], ["yesbank.in", "yesbank.bank.in", "yes.bank.in"], True),
    ("IndusInd Bank", ["indusind"], ["indusind.com", "indusind.bank.in"], True),
    ("Bank of India", ["bankofindia"], ["bankofindia.co.in", "bankofindia.bank.in"], True),
    ("Indian Bank", ["indianbank"], ["indianbank.in", "indianbank.net.in", "indianbank.bank.in"], True),
    ("Paytm", ["paytm"], ["paytm.com", "paytm.in", "paytmbank.com", "paytmmoney.com", "paytmmall.com", "paytminsider.com"], True),
    ("PhonePe", ["phonepe"], ["phonepe.com"], True),
    ("Google Pay", ["gpay", "googlepay"], ["google.com", "gpay.app.goo.gl", "g.co"], True),
    ("UPI / NPCI / BHIM", ["npci", "bhimupi", "bhim", "upi", "rupay"], ["npci.org.in", "bhimupi.org.in", "upichalega.com", "rupay.co.in"], True),
    ("IRCTC", ["irctc"], ["irctc.co.in", "irctc.com", "irctctourism.com"], True),
    ("India Post", ["indiapost"], ["indiapost.gov.in", "ippbonline.com", "ippbonline.bank.in"], True),
    ("Income Tax Department", ["incometax", "incometaxindia", "efiling", "itrefund"], ["incometax.gov.in", "incometaxindia.gov.in"], True),
    ("Aadhaar / UIDAI", ["aadhaar", "aadhar", "uidai"], ["uidai.gov.in"], True),
    ("EPFO", ["epfo", "epfindia"], ["epfindia.gov.in"], True),
    ("Parivahan / e-Challan", ["parivahan", "echallan", "mparivahan"], ["parivahan.gov.in"], True),
    ("FASTag", ["fastag"], ["ihmcl.co.in", "netc.org.in", "npci.org.in"], True),
    ("LIC", ["licindia", "licofindia"], ["licindia.in"], True),
    ("Airtel", ["airtel"], ["airtel.in", "airtel.com", "airtelbank.com", "airtelpayments.bank.in"], True),
    ("Jio", ["jio", "myjio", "jiomart", "jiofiber"], ["jio.com", "jiomart.com", "jiocinema.com", "jiofinance.com", "jiosaavn.com", "jiohotstar.com"], True),
    ("Flipkart", ["flipkart"], ["flipkart.com", "flipkart.net", "flipkartwholesale.com"], True),
    ("Meesho", ["meesho"], ["meesho.com"], True),
    ("Myntra", ["myntra"], ["myntra.com"], True),
    ("Zerodha", ["zerodha"], ["zerodha.com", "zerodha.net", "kite.trade"], True),
    ("Groww", ["groww"], ["groww.in"], True),
    ("Upstox", ["upstox"], ["upstox.com"], True),
    ("Angel One", ["angelone", "angelbroking"], ["angelone.in", "angelbroking.com"], True),
    ("CRED", ["credclub"], ["cred.club"], True),
    ("Bajaj Finserv", ["bajajfinserv", "bajajfinance"], ["bajajfinserv.in", "bajajfinance.in"], True),
    ("Amazon", ["amazon", "amazonpay"], ["amazon.in", "amazon.com", "amazon.co.uk", "amazon.de", "amazon.co.jp", "amazon.fr", "amazon.ca", "amazon.com.au", "amazonpay.in", "amazon.es", "amazon.it", "amazon.com.br", "amazon.com.mx", "a.co", "amzn.to", "amazon.jobs", "amazon.science", "primevideo.com", "aboutamazon.com"], False),
    ("PayPal", ["paypal"], ["paypal.com", "paypal.me", "paypalobjects.com"], False),
    ("Microsoft", ["microsoft", "office365", "outlook", "onedrive", "sharepoint"], ["microsoft.com", "live.com", "office.com", "outlook.com", "microsoftonline.com", "office365.com", "onedrive.com", "windows.com", "msn.com", "azure.com", "microsoft.net", "msft.it", "aka.ms"], False),
    ("Apple", ["apple", "icloud", "appleid"], ["apple.com", "icloud.com", "apple.co", "me.com", "apple.news"], False),
    ("Google", ["google", "gmail"], ["google.com", "gmail.com", "google.co.in", "withgoogle.com", "google.dev", "googleblog.com", "goo.gl", "google.org", "google.co.uk", "google.de", "google.ca", "google.fr", "google.co.jp", "googlesource.com", "google.cloud", "g.co", "google", "youtube.com", "blog.google", "about.google"], False),
    ("Facebook / Meta", ["facebook"],["facebook.com", "fb.com", "meta.com", "fb.me", "fb.watch", "messenger.com", "facebook.net", "fbcdn.net"], False),
    ("Instagram", ["instagram"], ["instagram.com", "cdninstagram.com"], False),
    ("WhatsApp", ["whatsapp"], ["whatsapp.com", "whatsapp.net", "wa.me"], False),
    ("Netflix", ["netflix"], ["netflix.com", "netflix.net", "nflxvideo.net", "netflixtechblog.com"], False),
    ("Telegram", ["telegram"], ["telegram.org", "t.me", "telegram.me"], False),
    ("Binance", ["binance"], ["binance.com", "binance.us", "bnbchain.org", "binance.org"], False),
    ("Coinbase", ["coinbase"], ["coinbase.com"], False),
    ("DHL", ["dhl"], ["dhl.com", "dhl.de"], False),
    ("Allegro", ["allegro", "allegrolokalnie"], ["allegro.pl", "allegrolokalnie.pl", "allegro.tech"], False),
    ("Steam", ["steamcommunity", "steampowered"], ["steamcommunity.com", "steampowered.com"], False),
    ("LinkedIn", ["linkedin"], ["linkedin.com", "lnkd.in"], False),
]

# Zones the public cannot register in. A host that really ends in one of these is not a scam site.
RESTRICTED_ZONES = ("gov.in", "nic.in", "bank.in", "fin.in", "ac.in", "edu.in", "res.in", "mil.in",
                    "gov", "mil", "edu", "gov.uk", "ac.uk", "bank", "sbi", "google", "int")

# Short keywords only count as a whole token ("sbi" in "sbi-kyc", never inside "disbursement").
_MIN_SUBSTRING_LEN = 6
_MIN_TYPO_LEN = 5

# Words that are also ordinary English or common name parts: never matched in the path, and only
# matched in the host as an exact token.
_AMBIGUOUS = {"meta", "apple", "outlook", "amazon", "google", "upi", "bhim", "pnb", "jio", "dhl",
              "kotak", "canara", "steam", "telegram", "sbi", "gpay", "hdfc", "icici", "npci", "epfo"}

_CONFUSABLE = str.maketrans({
    "0": "o", "1": "l", "3": "e", "4": "a", "5": "s", "7": "t", "8": "b", "9": "g", "!": "i", "|": "l",
    "$": "s", "@": "a",
    "а": "a", "е": "e", "о": "o", "р": "p", "с": "c", "у": "y", "х": "x", "і": "i", "ј": "j", "ѕ": "s",
    "ԁ": "d", "ɡ": "g", "һ": "h", "ӏ": "l", "ո": "n", "ս": "u", "ν": "v", "ω": "w", "α": "a", "ο": "o",
    "ρ": "p", "τ": "t", "κ": "k", "ı": "i", "ɑ": "a", "ƅ": "b", "ⅼ": "l", "ｍ": "m",
})
_MULTI = (("rn", "m"), ("vv", "w"), ("cl", "d"), ("nn", "m"))


@dataclass(frozen=True)
class Brand:
    name: str
    keywords: tuple[str, ...]
    domains: frozenset[str]
    india: bool


BRANDS: list[Brand] = [Brand(n, tuple(k), frozenset(d), i) for n, k, d, i in _CATALOGUE]
OFFICIAL: dict[str, Brand] = {d: b for b in BRANDS for d in b.domains}
_KEYWORDS: list[tuple[str, Brand]] = sorted(((k, b) for b in BRANDS for k in b.keywords), key=lambda x: -len(x[0]))
_TYPO_KEYWORDS = [(k, b) for k, b in _KEYWORDS if len(k) >= _MIN_TYPO_LEN and k not in _AMBIGUOUS]


@dataclass
class BrandHit:
    brand: str
    india: bool
    kind: str            # exact | typosquat | homoglyph | path
    where: str           # the token or label that matched
    keyword: str


@dataclass
class BrandReport:
    official: Brand | None = None
    restricted_zone: str = ""
    hits: list[BrandHit] = field(default_factory=list)

    @property
    def impersonation(self) -> bool:
        return self.official is None and not self.restricted_zone and any(h.kind != "path" for h in self.hits)


def skeleton(s: str) -> str:
    """Fold a string to what it looks like: strip accents, map look-alike characters and pairs."""
    s = unicodedata.normalize("NFKD", s.lower())
    s = "".join(c for c in s if not unicodedata.combining(c)).translate(_CONFUSABLE)
    return s


def _skeleton_variants(s: str) -> set[str]:
    base = skeleton(s)
    out = {base}
    for a, b in _MULTI:
        if a in base:
            out.add(base.replace(a, b))
    return out


def damerau_levenshtein(a: str, b: str, cap: int = 2) -> int:
    """Optimal string alignment distance (insert, delete, substitute, adjacent swap), early exit at cap."""
    if a == b:
        return 0
    if abs(len(a) - len(b)) > cap:
        return cap + 1
    prev2: list[int] = []
    prev = list(range(len(b) + 1))
    for i, ca in enumerate(a, 1):
        cur = [i] + [0] * len(b)
        for j, cb in enumerate(b, 1):
            cost = 0 if ca == cb else 1
            cur[j] = min(prev[j] + 1, cur[j - 1] + 1, prev[j - 1] + cost)
            if i > 1 and j > 1 and ca == b[j - 2] and a[i - 2] == cb:
                cur[j] = min(cur[j], prev2[j - 2] + 1)
        if min(cur) > cap:
            return cap + 1
        prev2, prev = prev, cur
    return prev[-1]


def official_brand(p: ParsedURL) -> Brand | None:
    for cand in (p.site, p.apex, p.suffix):
        if cand in OFFICIAL:
            return OFFICIAL[cand]
    return None


def restricted_zone(p: ParsedURL) -> str:
    for z in RESTRICTED_ZONES:
        if p.host == z or p.host.endswith("." + z):
            return z
    return ""


def _tokens(s: str) -> list[str]:
    return [t for t in re.split(r"[^a-z0-9]+", s.lower()) if t]


def analyse(p: ParsedURL) -> BrandReport:
    rep = BrandReport(official=official_brand(p), restricted_zone=restricted_zone(p))
    if p.is_ip:
        host_tokens, host_labels = [], []
    else:
        own = p.host_unicode[: len(p.host_unicode) - len(p.suffix) - 1] if p.suffix else p.host_unicode
        host_labels = [x for x in re.split(r"[.\-_]", own) if x]
        host_tokens = _tokens(own)
    path_tokens = _tokens(p.path + " " + p.query)
    seen: set[str] = set()

    def add(brand: Brand, kind: str, where: str, kw: str):
        if brand.name in seen:
            return
        if rep.official is not None and brand.name == rep.official.name:
            return
        seen.add(brand.name)
        rep.hits.append(BrandHit(brand.name, brand.india, kind, where, kw))

    joined = "".join(host_tokens)
    token_set = set(host_tokens)
    blob = " ".join(host_tokens + [joined])
    for kw, brand in _KEYWORDS:
        if kw in token_set:
            add(brand, "exact", kw, kw)
        elif len(kw) >= _MIN_SUBSTRING_LEN and kw not in _AMBIGUOUS and kw in blob:
            add(brand, "exact", next((t for t in host_tokens if kw in t), joined), kw)
    # look-alikes and typos: fold each label once, then compare against candidate keywords only
    labels = [(t, t.lower(), _skeleton_variants(t.lower())) for t in host_labels if 4 <= len(t) <= 24]
    for kw, brand in _TYPO_KEYWORDS:
        if brand.name in seen:
            continue
        for t, low, skel in labels:
            if low == kw or abs(len(low) - len(kw)) > 1:
                continue
            if kw in skel:
                add(brand, "homoglyph", t, kw)
                break
            if len(kw) >= 6 and low[0] == kw[0] and low.isascii() and damerau_levenshtein(low, kw, 1) == 1:
                add(brand, "typosquat", t, kw)
                break
    if path_tokens:
        path_set = set(path_tokens)
        for kw, brand in _TYPO_KEYWORDS:
            if brand.name not in seen and kw in path_set:
                add(brand, "path", kw, kw)
    return rep
