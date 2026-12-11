"""Unit tests for the parts that must be exactly right: suffix logic, parsing, brand matching."""
import numpy as np
import pytest

from phishlens import brands, features
from phishlens.build import mutations
from phishlens.models import CnnModel, NgramModel, TldEncoder, augment, encode
from phishlens.psl import PublicSuffixList, get_psl
from phishlens.urls import defang, extract_urls, parse, refang


# ---------------------------------------------------------------- public suffix list
def test_psl_spec_rules():
    psl = PublicSuffixList("// ICANN\ncom\nin\nco.in\n*.ck\n!www.ck\n// ===BEGIN PRIVATE DOMAINS===\nvercel.app\napp\n")
    assert psl.split("a.b.example.com")["site"] == "example.com"
    assert psl.split("sbi.co.in")["site"] == "sbi.co.in"
    assert psl.split("x.y.co.in")["subdomain"] == "x"
    assert psl.split("a.b.foo.ck")["site"] == "b.foo.ck"          # wildcard: foo.ck is a suffix
    assert psl.split("www.ck")["site"] == "www.ck"                # exception rule
    s = psl.split("evil.vercel.app")
    assert (s["apex"], s["site"], s["private_suffix"]) == ("vercel.app", "evil.vercel.app", True)


def test_psl_real_list():
    psl = get_psl()
    assert psl.split("retail.onlinesbi.sbi")["site"] == "onlinesbi.sbi"
    assert psl.split("sbi.co.in.verify-kyc.xyz")["site"] == "verify-kyc.xyz"
    assert psl.split("portal.incometax.gov.in")["site"] == "incometax.gov.in"
    assert psl.split("foo.github.io")["private_suffix"]


# ---------------------------------------------------------------- url parsing
def test_userinfo_trick_points_to_real_host():
    p = parse("http://www.sbi.co.in@203.0.113.9:8080/login")
    assert p.host == "203.0.113.9" and p.is_ip and p.userinfo == "www.sbi.co.in" and p.port == 8080


@pytest.mark.parametrize("raw", ["http://3232235777/a", "http://0xC0.0xA8.1.1/a", "http://0300.0250.01.01/a"])
def test_disguised_ip(raw):
    assert parse(raw).host == "192.168.1.1"


def test_canonical_removes_free_evasions():
    base = parse("https://evil.example/login").canonical
    for variant in ("HTTPS://EVIL.EXAMPLE/login", "https://evil.example.:443/login", "https://evil.example/%6c%6fgin",
                    "https://evil.example/login#about", "hxxps://evil[.]example/login"):
        assert parse(variant).canonical == base
    assert parse(base).canonical == base


def test_defang_roundtrip():
    u = "https://a.b.example.com/x.php?y=1.2"
    d = defang(u)
    assert d == "hxxps://a[.]b[.]example[.]com/x.php?y=1.2" and refang(d) == u


def test_rejects_non_web():
    assert parse("javascript:alert(1)") is None and parse("mailto:a@b.com") is None and parse("") is None


def test_extract_urls_from_sms():
    text = "Dear customer your a/c is blocked. Update PAN at http://sbi-kyc.co.in/x, or yono-sbi.top/login now. See file.txt e.g. ok"
    got = extract_urls(text)
    assert got == ["http://sbi-kyc.co.in/x", "yono-sbi.top/login"]


def test_mutations_keep_destination():
    u = "http://evil.example/a/b?x=1"
    m = mutations(u)
    for name in ("upper-case host", "default port + trailing dot", "percent-encode path", "add #fragment"):
        assert parse(m[name]).canonical == u
    assert all(parse(v).site == "evil.example" for v in m.values())


# ---------------------------------------------------------------- brands
@pytest.mark.parametrize("url,kind,brand", [
    ("http://sbi.co.in.verify-kyc.xyz/login", "exact", "State Bank of India"),
    ("https://hdfcbnak.com/", "typosquat", "HDFC Bank"),
    ("https://paytrn.in/", "homoglyph", "Paytm"),
    ("https://paypa1.com/", "homoglyph", "PayPal"),
    ("https://xn--pypal-4ve.com/", "homoglyph", "PayPal"),          # Cyrillic 'а'
    ("https://evil.top/phonepe/login", "path", "PhonePe"),
    ("https://paytm-wallet.vercel.app/", "exact", "Paytm"),
])
def test_impersonation_kinds(url, kind, brand):
    hits = brands.analyse(parse(url)).hits
    assert (hits[0].kind, hits[0].brand) == (kind, brand)


@pytest.mark.parametrize("url", ["https://retail.onlinesbi.sbi/retail/login.htm", "https://netbanking.hdfcbank.com/netbanking/", "https://www.phonepe.com/"])
def test_official_domains_are_not_impersonation(url):
    rep = brands.analyse(parse(url))
    assert rep.official is not None and not rep.impersonation


@pytest.mark.parametrize("url", ["https://www.disbursement.org/", "https://en.wikipedia.org/wiki/Phishing", "https://upikar.example.com/", "https://github.com/a/b"])
def test_no_false_brand_hits(url):
    assert not brands.analyse(parse(url)).impersonation


def test_restricted_zone():
    assert brands.restricted_zone(parse("https://eportal.incometax.gov.in/")) == "gov.in"
    assert brands.restricted_zone(parse("https://incometax.gov.in.refund.top/")) == ""


def test_damerau_levenshtein():
    d = brands.damerau_levenshtein
    assert d("hdfcbank", "hdfcbnak") == 1          # adjacent swap is one edit
    assert d("paytm", "paytmm") == 1 and d("paytm", "patm") == 1 and d("paytm", "paytm") == 0
    assert d("flipkart", "amazon") > 2


# ---------------------------------------------------------------- features + models
def test_feature_vector():
    x, tld, _ = features.featurise(parse("http://sbi.co.in.verify-kyc.xyz/login.php?id=1"))
    f = dict(zip(features.NAMES, x))
    assert x.shape == (len(features.NAMES),) and tld == "xyz"
    assert f["brand_exact"] == 1 and f["fake_tld_in_sub"] == 1 and f["https"] == 0 and f["ext_php"] == 1 and f["n_subdomains"] == 3


def test_gibberish_orders_names():
    assert features.gibberish("google") < features.gibberish("xkq9zv2j") and features.gibberish("hdfcbank") < features.gibberish("q7x2zk9p")


def test_entropy():
    assert features.entropy("aaaa") == 0 and abs(features.entropy("abcd") - 2) < 1e-9


def test_tld_encoder_shrinks_rare():
    enc = TldEncoder(m=10).fit(["xyz"] * 100 + ["com"] * 100 + ["rare"], [1] * 100 + [0] * 100 + [1])
    assert enc.table["xyz"] > 0.9 and enc.table["com"] < 0.1
    assert 0.5 < enc.table["rare"] < 0.6                    # one example barely moves the prior
    assert enc.transform(["never-seen"])[0] == pytest.approx(enc.prior)


def test_ngram_model_learns_planted_pattern():
    rng = np.random.default_rng(0)
    w = lambda: "".join(rng.choice(list("abcdefghij"), 8))
    urls = [f"http://{w()}.com/{w()}" for _ in range(300)] + [f"http://{w()}-kyc.xyz/{w()}" for _ in range(300)]
    y = [0] * 300 + [1] * 300
    m = NgramModel().fit(urls, y)
    assert m.predict(["http://zzzzzz-kyc.xyz/q"])[0] > 0.8 > 0.2 > m.predict(["http://zzzzzz.com/q"])[0]


def test_cnn_shapes_and_saliency():
    assert encode(["http://a.b/c", "x" * 500]).shape == (2, 160)
    m = CnnModel()
    assert m.predict(["http://a.b/c", "https://example.com/"]).shape == (2,)
    assert len(m.saliency("http://a.b/c")) == len("http://a.b/c")


def test_augment_keeps_labels_and_destination():
    urls = [f"http://evil{i}.xyz/a" for i in range(200)] + [f"https://www.good{i}.com/x" for i in range(200)]
    y = [1] * 200 + [0] * 200
    au, ay = augment(urls, y)
    assert au and len(au) == len(ay)
    for u, label in zip(au, ay):
        site = parse(u).site
        assert site.startswith("evil") == (label == 1)
