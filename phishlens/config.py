"""Every tunable number and path in one place."""
import os
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
DATA = ROOT / "data"
RAW = DATA / "raw"                 # downloaded feeds (git-ignored, rebuilt by `fetch`)
WEB = ROOT / "web"

PSL_FILE = DATA / "public_suffix_list.dat"
TOP_DOMAINS_FILE = DATA / "top_domains.txt.gz"   # Tranco top 100k, one per line, rank order
DATASET_FILE = DATA / "dataset.parquet"
REPORT_FILE = DATA / "report.json"
MODEL_DIR = DATA / "model"

USER_AGENT = "phishlens-research/1.0 (phishing-detection study; public feeds only)"

# ---- dataset -----------------------------------------------------------------------------------
MAX_URLS_PER_SITE = 8        # cap per registrable site, both classes: stops one campaign or one
                             # big website from dominating training or the test score
TEST_FRACTION = 0.25         # newest quarter of the timeline is the test set
VALID_FRACTION = 0.15        # slice of the training period held back for stacking + calibration
TOP_DOMAINS_KEPT = 100_000
SEED = 7

# ---- models ------------------------------------------------------------------------------------
MAX_URL_CHARS = 160          # char-CNN input length (longer URLs are truncated: head + tail)
CNN_EPOCHS = 5
CNN_BATCH = 256
NGRAM_BUCKETS = 2 ** 18

# ---- decision policy ---------------------------------------------------------------------------
# Thresholds are not hand-picked probabilities. They are read off the validation set so that
# the false-alarm rate on legitimate links is what we promise.
FPR_DANGER = 0.001           # "Dangerous": at most 1 in 1,000 legitimate links gets this
FPR_SUSPICIOUS = 0.01        # "Suspicious": at most 1 in 100
REALISTIC_PREVALENCE = 0.001 # assume 1 link in 1,000 seen in the wild is phishing

# Developer switch: PHISHLENS_FAST=1 trains on a 15% sample with one CNN epoch, to smoke-test the pipeline.
FAST = bool(os.environ.get("PHISHLENS_FAST"))
