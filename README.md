<div align="center">

# 🔎 PhishLens

**Phishing detection for Indian bank and UPI messages**

Paste a link or a whole SMS. PhishLens highlights the destination domain and the brand the sender may be impersonating, without opening the link.

<img src="docs/check.png" alt="PhishLens inspects an SBI-themed message and highlights its destination domain" width="850">

</div>

## Try it locally

From a Python 3.10+ environment, clone the project and start the app. The trained models and evaluation report are included.

```bash
git clone https://github.com/nishantparwani/phishlens.git
cd phishlens
python -m pip install -r requirements.txt
python -m phishlens serve
```

Open **http://127.0.0.1:8000** and choose **SMS scam** to try the example above. The API docs are at `/docs`.

For a terminal check, paste a message in quotes. PhishLens also accepts defanged addresses.

```bash
python -m phishlens check "Update your PAN at hxxp://sbi.co.in.kyc-update[.]example/login"
```

<details>
<summary>Docker, browser extension, and rebuilding the model</summary>

```bash
docker build -t phishlens .
docker run -p 127.0.0.1:8000:8000 phishlens
```

For Chrome or Edge, enable developer mode on the extensions page and load the `extension/` folder. The popup checks the current tab or a pasted link using the local server.

To build a local training dataset and rerun the evaluation on fresh public feeds, run these commands from the repository root.

```bash
python -m phishlens fetch
python -m phishlens build
python -m pytest
```

</details>

## What you can explore

| Screen | What it shows |
| --- | --- |
| **Check a link** | The domain behind the message, signs of impersonation, and the parts of the address that influenced each model. |
| **Evidence** | Detection and false-alarm rates, performance on unseen sites, and examples the detector got wrong. |
| **Brand watch** | The brands found in the phishing feeds, how their names were imitated, and how often the detector caught those links. |

| Evidence | Brand watch |
| --- | --- |
| ![Detection rates across false-alarm budgets](docs/evidence.png) | ![Impersonated brands found in the feeds](docs/brands.png) |

## What it found (feeds up to 11 Nov 2026)

Trained on links seen before 21 May 2026, tuned on 21 May to 16 July, then tested once on
**9,234 phishing and 10,069 legitimate links from 16 July onward, on 15,057 sites none of which appear
in training**. All numbers come from `python -m phishlens build` and will change when the feeds are refreshed.

| Detector | Phishing caught at 1% false alarms | at 0.1% false alarms | AUC |
|---|---|---|---|
| Red-flag checklist (the advice on awareness posters) | 6.5% | 1.7% | 0.616 |
| Gradient boosting on 52 analyst features | 69.4% | 38.9% | 0.971 |
| Character n-gram logistic regression | 77.8% | 47.5% | 0.983 |
| Character CNN (PyTorch) | 73.9% | 51.8% | 0.977 |
| **Stacked ensemble (shipped)** | **82.1%** | **59.0%** | **0.988** |

Six findings, each backed by an experiment you can re-run:

1. **AUC hides the difference that matters.** The three learned models are within 0.012 AUC of each
   other, yet at a 0.1% false-alarm budget they range from 39% to 52% caught, and stacking adds 7 points
   more. The low false-alarm region is the only one a real user lives in.
2. **A flag is usually wrong, and the app is worded accordingly.** If 1 link in 1,000 is phishing, a
   "Suspicious" flag is right 7% of the time and a "Dangerous" flag 29% of the time. Thresholds were
   fixed on validation to allow 1% and 0.1% false alarms; the test period delivered 1.11% and 0.16%.
3. **Random splits flatter the model.** The same n-gram model catches 86.7% at 1% false alarms when
   links are shuffled, 79.9% when tested on the future and unseen sites. In the shuffled split 43% of
   test links sit on a site that is also in training.
4. **Train on homepages and the model learns "has a path = phishing".** A model trained with popular
   homepages as its legitimate examples scores AUC 0.991 on its own kind of test, then flags **77%** of
   real legitimate links.
5. **The first model could be dodged by typing `www.`** Detection fell from 80.5% to 71.3%. It had
   learned "www means legitimate". Training on phishing links wearing the same decoration brought it
   back to 82.3% without raising false alarms (1.08% vs 1.20%). My first fix created a new shortcut
   ("tracking parameters = phishing"), which the same experiment caught; it is in the experiment log below.
6. **The real `onlinesbi.sbi` scores 0.998.** SBI's own unusual top-level domain looks like phishing to
   every model. It is saved by the allowlist, which is why facts about ownership are a separate layer
   from the statistics.

## How it works

```
pasted text ─► extract links ─► parse + canonicalise ─► Public Suffix List ─► registrable "site"
                                 (kills free evasions)                              │
                                                                                    ▼
              ┌──────────── facts ───────────┐       ┌───────────── models ──────────────┐
              │ official-domain allowlist    │       │ 52 features ─► gradient boosting  │
              │ restricted zones (gov.in ...)│       │ char n-grams ─► logistic regression│─► stacker ─► P(phishing)
              │ brand engine: exact / typo / │       │ raw chars ─► 1-D CNN              │      │
              │   homoglyph / path           │       └────────────────────────────────────┘      ▼
              └──────────────┬───────────────┘                         thresholds = validation quantiles
                             ▼                                         (1% and 0.1% false alarms)
                  verdict + evidence + what-if attribution + occlusion saliency
                             │
                 FastAPI ─► JSON ─► no-build JavaScript UI (hand-written SVG charts)
```

1. **Parse like a browser, not like a regex.** A hand-written parser handles the `@` userinfo trick,
   integer / hex / octal IPs, punycode and defanged text, then rewrites every equivalent spelling to one
   canonical string. Case, default ports, trailing dots, needless percent-encoding and fragments are
   gone before any model runs.
2. **Find what the attacker actually registered.** The Public Suffix List is implemented from the spec
   (wildcards, exceptions, ICANN vs private sections). In `sbi.co.in.kyc-update.xyz` only
   `kyc-update.xyz` was bought.
3. **Brand engine.** 53 brands (37 Indian banks, UPI apps and government services) with the domains
   they really own. Impersonation is found by token match, Damerau-Levenshtein distance 1
   (`hdfcbnak`), and confusable folding (`paytrn`, `paypa1`, Cyrillic `а`).
4. **Three views of the string.** Gradient boosting on analyst features (entropy, a character-bigram
   "does this look like a word" score, smoothed TLD risk, structure flags); logistic regression on
   hashed character n-grams with separate spaces for host and path; a small character CNN.
5. **Stacking.** A logistic regression on the three models' log-odds, fitted on the validation period.
6. **An honest split.** At most 8 links per site, train on the past and test on the future, and a site
   never crosses splits. OpenPhish is never trained on.
7. **A gate.** The learned detector ships only if it beats the red-flag checklist at the same 1%
   false-alarm budget on the test period. It did (82.1% vs 6.5%); the result is recorded either way.

**[UNDERSTAND.md](UNDERSTAND.md)** walks through all of this from the first click down to the maths,
with interview questions.

## Project layout

```
phishlens/
  config.py     every tunable number in one place
  psl.py        Public Suffix List from the spec                              <- core
  urls.py       parser, canonicaliser, defang / refang, link extraction      <- core
  brands.py     catalogue, allowlist, typosquat and homoglyph detection      <- core
  features.py   52 features, entropy, bigram language model
  fetch.py      public feeds: phishing and legitimate
  dataset.py    canonicalise, de-duplicate, cap per site, time + site split
  models.py     checklist, gradient boosting, n-grams, char-CNN, stacker, augmentation
  build.py      trains the detector and runs every experiment -> report.json
  engine.py     verdict policy, evidence, what-if attribution, saliency
  api.py        FastAPI endpoints with Pydantic validation
web/            index.html, app.js, charts.js (dependency-free SVG), style.css
extension/      Chrome / Edge popup that calls the local API
tests/          unit tests for the core; checks that the built split is leak-free; API tests
data/           trained models, evaluation report, suffix list, top-domain list
```

## API

| Endpoint | Purpose |
|---|---|
| `POST /api/check` | `{text}`: a link or a whole message. One result per link, worst first. |
| `GET /api/overview` | headline numbers and the gate |
| `GET /api/report` | every experiment, in full |
| `GET /api/brands` | impersonated brands with defanged examples |

## Experiment log

| # | What I tried | Result | Decision |
|---|---|---|---|
| 1 | Red-flag checklist | 6.5% caught at 1% FA | Kept as the baseline to beat |
| 2 | Three learned models, stacked | 82.1% | Shipped |
| 3 | Robustness test | `www.` prefix cut detection from 80.5% to 71.3% | Needed a fix |
| 4 | Augmentation v1: decorate phishing links only | 100% caught after adding tracking parameters | **Rejected**: the model had learned "tracking parameters = phishing" |
| 5 | Augmentation v2: same decoration on legitimate links at the same rate | `www.` 82.3%, friendly words 60.5% → 81.4%, false alarms 1.08% | Shipped |

## Limitations

- **Address only.** A phishing form hosted on a reputable platform's own domain cannot be seen (4 such
  links in the test set, 0 caught), and a shortened link is reported as "destination hidden" rather than
  guessed at.
- **India-targeted phishing is under-represented.** Public feeds are dominated by global brands. Only
  107 test phishing links are India-related (78.5% caught) and the Indian rows of Brand watch are small
  (SBI: 10 links). Scams that travel by SMS and WhatsApp are rarely submitted to these feeds.
- **Indian official sites are thinly sampled.** Common Crawl returned usable pages from only 6 sites, so
  the "legitimate Indian bank page" case rests mostly on the allowlist and on 613 `.in` / Indian-brand
  links in the test set (0 flagged).
- **Tracking parameters still raise false alarms.** Adding `utm_…` parameters to legitimate test links
  raises the flag rate from 1.3% to 4.5%. Known weakness, shown on the Evidence page.
- **Legitimate labels are unverified.** Hacker News and Wikipedia links are assumed legitimate; a few of
  the listed "false alarms" look doubtful, so the measured false-alarm rate is probably an overestimate.
- **Feed bias.** Phishing and legitimate links come from different sources, so some of what the models
  learn is about the sources. The split, the cap and the robustness tests reduce this; they do not remove it.
- **It decays.** Monthly detection ranged from 75% to 87% over four months with no clear trend, but
  attackers change habits; refresh the feeds and rebuild.

## Safety

PhishLens never requests a URL it analyses. Links are displayed defanged (`hxxp://evil[.]com`), never as
anchors, and every URL-derived string is escaped in the UI. Feed URLs may contain credentials.
The raw feeds and generated `data/dataset.parquet` stay local and are excluded from Git and Docker builds.

## Disclaimer

Educational and research software. A "clear" result is not a guarantee that a page is safe. Report fraud
in India at [cybercrime.gov.in](https://cybercrime.gov.in) or call 1930. Data: PhishTank, OpenPhish,
Phishing.Database, Hacker News (Algolia API), Wikipedia, Common Crawl, Tranco, publicsuffix.org.

## References

- Le, Pham, Sahoo, Hoi (2018). *URLNet: learning a URL representation with deep learning for malicious URL detection.*
- Sahoo, Liu, Hoi (2017). *Malicious URL detection using machine learning: a survey.*
- Arp et al. (2022). *Dos and don'ts of machine learning in computer security.* (sampling bias, temporal leakage, base-rate fallacy)
- Pendlebury et al. (2019). *TESSERACT: eliminating experimental bias in malware classification across space and time.*
- Axelsson (2000). *The base-rate fallacy and the difficulty of intrusion detection.*
- Geirhos et al. (2020). *Shortcut learning in deep neural networks.*
- Damerau (1964). *A technique for computer detection and correction of spelling errors.*
- Weinberger et al. (2009). *Feature hashing for large scale multitask learning.*
- Mozilla Foundation. *Public Suffix List* specification.

MIT licence.
