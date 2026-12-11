"""Check the shipped model, report, and API. Split checks use the locally built dataset."""
import json

import pandas as pd
import pytest

from phishlens import config

@pytest.fixture(scope="module")
def df():
    if not config.DATASET_FILE.is_file():
        pytest.skip("requires a locally built training dataset")
    return pd.read_parquet(config.DATASET_FILE)


@pytest.fixture(scope="module")
def client():
    from fastapi.testclient import TestClient
    from phishlens.api import app
    return TestClient(app)


def test_no_site_crosses_splits(df):
    sites = {s: set(df.site[df.split == s]) for s in ("train", "valid", "test")}
    assert not sites["train"] & sites["test"] and not sites["train"] & sites["valid"] and not sites["valid"] & sites["test"]


def test_time_never_runs_backwards(df):
    meta = json.loads((config.DATA / "dataset_meta.json").read_text())
    timed = df[df.ts.notna() & df.split.isin(["train", "valid", "test"])]
    assert timed[timed.split == "train"].ts.max() < meta["t_valid"] <= timed[timed.split == "valid"].ts.min()
    assert timed[timed.split == "test"].ts.min() >= meta["t_test"]


def test_openphish_never_trained_on(df):
    assert set(df.split[df.source == "openphish"]) <= {"test", "dropped"}


def test_site_cap(df):
    assert df.groupby(["site", "label"]).size().max() <= config.MAX_URLS_PER_SITE


def test_report_is_valid_json_and_gate_recorded():
    r = json.loads(config.REPORT_FILE.read_text(encoding="utf-8"))          # strict: would fail on NaN
    assert isinstance(r["gate"]["passed"], bool)
    e = r["main"]["models"]["ensemble"]
    assert 0.5 < e["auc"] <= 1 and 0 <= e["tpr_at_01pct"] <= e["tpr_at_1pct"] <= 1
    assert r["data"]["site_overlap_train_test"] == 0


def test_check_flags_obvious_scam(client):
    r = client.post("/api/check", json={"text": "http://sbi.co.in.kyc-update.xyz/yono/login.php"}).json()["results"][0]
    assert r["verdict"] in ("danger", "suspicious") and r["site"] == "kyc-update.xyz"
    assert any("sbi" in e["title"].lower() for e in r["evidence"])
    assert r["url"].startswith("hxxp://") and "[.]" in r["url"]


def test_check_official_and_ordinary(client):
    r = client.post("/api/check", json={"text": "https://retail.onlinesbi.sbi/retail/login.htm"}).json()["results"][0]
    assert r["verdict"] == "official"
    r = client.post("/api/check", json={"text": "https://en.wikipedia.org/wiki/Phishing"}).json()["results"][0]
    assert r["verdict"] == "clear"


def test_check_message_sorts_worst_first(client):
    body = {"text": "Pay here http://paytm-kyc-verify.top/login.php or read https://en.wikipedia.org/wiki/UPI"}
    res = client.post("/api/check", json=body).json()
    assert res["n_links"] == 2 and res["is_message"]
    assert res["results"][0]["site"] == "paytm-kyc-verify.top"


def test_check_rejects_empty_and_linkless(client):
    assert client.post("/api/check", json={"text": ""}).status_code == 422
    assert client.post("/api/check", json={"text": "hello there, no links here"}).status_code == 422


def test_explanations_present(client):
    r = client.post("/api/check", json={"text": "http://secure-login-hdfcbank.xyz/verify"}).json()["results"][0]
    assert len(r["saliency"]["values"]) == len(r["saliency"]["text"]) and r["attribution"]


def test_overview_and_pages(client):
    assert client.get("/api/overview").json()["gate"]["rule"]
    assert client.get("/").status_code == 200 and client.get("/app.js").status_code == 200
    assert isinstance(client.get("/api/brands").json(), list)
