# Understanding PhishLens, from the click down to the maths

Follow a link from the moment someone presses *Check* to the explanation that appears on screen.
The second half walks through training, evaluation, and the decisions behind the warning thresholds.

**Contents**
1. The problem in one minute
2. What happens when you press *Check* (the full request path)
3. Reading a URL like an attacker: parsing and the Public Suffix List
4. The brand engine: exact, typosquat, homoglyph
5. Features: 52 numbers an analyst would look at
6. The three models and the stacker
7. How the test was made honest (the part interviewers care about most)
8. Thresholds, base rates and why there are two warning levels
9. Robustness: the weakness I found and how I fixed it
10. Explanations: what-if attribution and occlusion saliency
11. Results (numbers from the last build)
12. Interview questions and answers
13. Glossary

---

## 1. The problem in one minute

A scam SMS says *"Your SBI YONO account will be blocked, update PAN: http://sbi.co.in.kyc-update.xyz/login"*.
The victim sees `sbi.co.in` and taps. Blocklists (Google Safe Browsing, PhishTank) only know a link
**after** somebody reports it, and a phishing site does most of its damage in its first hours.

**PhishLens decides from the address string alone**, before anyone has reported it, without opening the link.
That makes it instant, private (nothing is sent to a third party) and safe to run on live scams.

The honest limit: a string cannot tell you what the page contains. PhishLens says "this address is built
like a phishing address", not "this page is malicious".

## 2. What happens when you press *Check*

```
browser  POST /api/check {text}
  api.py        validates length (Pydantic), calls engine.check_text
  engine.py     extract_urls(text)            pull links out of an SMS, also defanged / bare ones
                for each link:
  urls.py         parse()                     hand-written parser -> ParsedURL, canonical form
  psl.py          split()                     find the registrable domain ("site")
  brands.py       analyse()                   allowlist, restricted zones, impersonation hits
  features.py     featurise()                 52 numbers + TLD
  models.py       Detector.score()            GBM, n-gram LR, char-CNN -> stacker -> probability
  engine.py       verdict policy              facts first (official / shortener), then thresholds
                  evidence, attribution, saliency
browser  renders verdict card, URL anatomy, evidence, model table
```

Three layers are kept apart on purpose, because each needs a different kind of justification:

| Layer | Example | Justified by |
|---|---|---|
| **Facts** | `onlinesbi.sbi` belongs to SBI; `.gov.in` cannot be bought | a list a human can audit |
| **Model** | probability 0.97 | measured error rates on unseen future data |
| **Reasons** | "uses the name sbi but is not SBI" | rules and what-if tests, shown to the user |

## 3. Reading a URL like an attacker (`urls.py`, `psl.py`)

```
http://www.sbi.co.in@login.secure.kyc-update.xyz:8080/yono/login.php?id=7#top
\__/   \__________/ \__________/ \____________/ \__/\_____________/ \__/ \_/
scheme   userinfo    subdomain        SITE      port     path       query fragment
```

Only **SITE** had to be registered. Everything else is free text the attacker typed.

**Tricks the parser handles** (each has a unit test in `tests/test_core.py`):

| Trick | Example | What the browser really does |
|---|---|---|
| Userinfo | `http://sbi.co.in@203.0.113.9/` | goes to `203.0.113.9`; text before the last `@` is a username |
| Integer / hex / octal IP | `http://3232235777/` | same as `192.168.1.1` |
| Case, default port, trailing dot | `HTTP://EVIL.COM.:80/` | identical to `http://evil.com/` |
| Needless percent-encoding | `/%6c%6fgin` | identical to `/login` |
| Fragment | `#about-us` | never sent to the server |
| Punycode | `xn--pypal-4ve.com` | displays as `pаypal.com` with a Cyrillic а |
| Defanged text | `hxxp://evil[.]com` | analysts write links this way; we read them back |

**Canonicalisation** means rewriting every equivalent spelling into one standard string *before* any model
sees it. That removes a whole family of evasions for free: the model cannot be fooled by upper case
because it never sees upper case.

**The Public Suffix List (PSL).** Where does the registrable domain start? "Last two labels" is wrong:
`sbi.co.in` would give `co.in`. The PSL is the list of suffixes under which the public can register
(`com`, `co.in`, `gov.in`, and private ones such as `vercel.app`, `github.io`). The algorithm, implemented
from the spec in `psl.py`:

1. Find the **longest** rule that matches the right-hand end of the host.
2. A wildcard rule `*.ck` makes every `x.ck` a suffix. An exception rule `!www.ck` cancels it.
3. Registrable domain = public suffix **plus one label**.

PhishLens computes two answers:

- **apex** uses ICANN rules only: `evil.vercel.app` → `vercel.app`
- **site** also uses private suffixes: `evil.vercel.app` → `evil.vercel.app`

`site` is the unit of ownership (one customer, one site), so the dataset is capped and split by `site`.

## 4. The brand engine (`brands.py`)

A catalogue of 53 brands (37 Indian: banks, UPI apps, IRCTC, Income Tax, Aadhaar, e-Challan, ...) with
their keywords and the domains they really own.

| Kind | Example | How it is found |
|---|---|---|
| **exact** | `sbi-kyc.xyz`, `hdfcbank.login.top` | keyword is a hostname token, or a substring if it is 6+ letters |
| **typosquat** | `hdfcbnak.com`, `fllipkart.shop` | Damerau-Levenshtein distance exactly 1, same first letter |
| **homoglyph** | `paytrn.in`, `paypa1.com`, Cyrillic `pаypal` | fold look-alikes, then compare |
| **path** | `evil.top/phonepe/login` | keyword only after the slash (weak evidence) |

**Damerau-Levenshtein distance** = fewest single-character edits (insert, delete, substitute, **swap two
neighbours**) to turn one word into another. Plain Levenshtein counts a swap as 2; Damerau counts it as 1,
which matters because swaps (`bnak`) are the commonest typo. It is a dynamic programme:

```
d[i][j] = min( d[i-1][j] + 1,                    delete
               d[i][j-1] + 1,                    insert
               d[i-1][j-1] + (a[i] != b[j]),     substitute
               d[i-2][j-2] + 1  if swap )        transpose
```

The code keeps only three rows and stops early once the distance must exceed 1.

**Homoglyph folding (the "skeleton").** Normalise Unicode (NFKD), drop accents, map look-alike characters
(`0→o`, `1→l`, Cyrillic `а→a`), and try pair rewrites (`rn→m`, `vv→w`). If the folded label equals a
brand keyword but the original did not, somebody drew the brand name with the wrong letters.

**False-positive control.** Short or ordinary words (`sbi`, `upi`, `apple`, `jio`) match only as a whole
token, never inside a longer word, so `disbursement.org` is not SBI. There are tests for this.

**Allowlist and restricted zones.** If `site` is one the brand owns, the verdict is "official" regardless of
the score. Zones such as `gov.in`, `nic.in`, `bank.in` cannot be registered by the public (RBI moved banks
to `.bank.in` for exactly this reason), so a host that truly ends there is not a throwaway scam domain.
Note `incometax.gov.in.refund.top` does **not** end in `gov.in`; the PSL step makes that distinction.

## 5. Features (`features.py`)

52 numbers, in families:

- **Size and shape**: lengths of URL / host / path / query, subdomain count, path depth, parameter count.
- **Character statistics**: digit ratios, hyphens, special characters, longest digit run, **Shannon entropy**.
- **Does the name look like language?** A **character bigram model** trained on the 50,000 most popular
  domain names gives the average surprise per character. `google` ≈ 2.3 nats, `xk2jq9vz` ≈ 4+.
- **Structure flags**: raw IP, odd port, `@` trick, punycode, fake TLD inside the subdomain
  (`sbi.co.in.evil.xyz`), `http` inside the hostname, shared hosting, shortener, file extension.
- **Bait words**: login, verify, kyc, reward, otp ... counted separately in host and path.
- **Brand engine outputs**: exact / typo / homoglyph / path, Indian brand, official, restricted zone.
- **TLD risk**: see below.

**Shannon entropy** `H = −Σ p(c) log₂ p(c)` measures how evenly characters are spread. `aaaa` → 0 bits,
`abcd` → 2 bits. Random tokens score high.

**Bigram model.** Count how often each character follows each other one in real domain names, add 1 to
every count (**Laplace smoothing**, so unseen pairs are unlikely, not impossible), and convert to
probabilities. Score of a name = average of `−log P(next | previous)`.

**Target encoding of the TLD.** There are hundreds of TLDs, too many for one-hot columns. Replace each by
"share of training links with this TLD that were phishing", **shrunk towards the overall rate**:

```
risk(tld) = (phish_count + m × prior) / (total_count + m)        m = 30
```

A TLD seen once barely moves from the prior; a TLD seen 5,000 times is trusted. It is fitted on
training rows only. Fitting it on all data would leak test labels into a feature.

## 6. The three models and the stacker (`models.py`)

| Model | Sees | Why include it |
|---|---|---|
| **Checklist** (baseline) | 14 red flags, counted | what "common sense" achieves; everything must beat it |
| **Gradient boosting** | the 52 features | interactions between analyst signals; explainable |
| **N-gram logistic regression** | character 2–5-grams of host, 2–4-grams of path | memorises thousands of small tell-tale strings |
| **Character CNN** | raw characters | learns its own patterns, position-independent |
| **Stacked ensemble** | the three models' log-odds | learns how much to trust each |

**Gradient boosting** builds trees one after another, each fitted to the errors of the sum so far.
`HistGradientBoosting` first buckets every feature into 255 bins, which makes split search fast.

**Hashed n-grams.** An n-gram is a run of n characters (`-kyc`, `.xyz`, `login`). There are millions, so
instead of a dictionary each n-gram is hashed into one of 2¹⁸ columns (the **hashing trick**; collisions
are rare enough not to matter). **TF-IDF** then down-weights n-grams that appear everywhere (`.com`).
Host and path get separate column spaces: `login` in a hostname is much stronger evidence than `login`
in a path.

**Character CNN.** Each character becomes a 32-number vector (embedding). Five banks of 1-D convolutions
with widths 2, 3, 4, 5, 7 slide along the string; each filter is a learned pattern detector. **Global max
pooling** keeps only each filter's strongest response, which answers "did this pattern occur anywhere?",
so the network does not care where in the URL it was. Two dense layers produce one logit. Training:
AdamW, one-cycle learning-rate schedule, dropout 0.3, best epoch chosen by validation AUC.

**Stacking.** Fit a logistic regression on the three models' **log-odds** using the *validation* period
(data none of the three trained on):

```
z = w₁·logit(p_gbm) + w₂·logit(p_ngram) + w₃·logit(p_cnn) + b,   p = sigmoid(z)
```

Why log-odds rather than probabilities: probabilities squash near 0 and 1, so 0.99 and 0.999 look
alike; in log-odds they are 4.6 and 6.9. Why validation: stacking on training data would reward
whichever model overfitted most.

## 7. How the test was made honest (`dataset.py`, `build.py`)

A phishing classifier can score 99% and be useless. Four separate mistakes cause that, and the project
demonstrates each one with an experiment rather than just avoiding it.

**(a) Campaign duplication.** One phishing kit emits thousands of near-identical URLs. Fix: canonicalise,
de-duplicate, and keep at most 8 links per site.

**(b) Site leakage.** With a random split, the same site lands in train and test, so the model can score
by recognising sites, which a blocklist already does. Fix: **group split**. A site belongs to exactly
one of train / validation / test.

**(c) Time leakage.** Training on October to predict September uses knowledge of the future. Fix:
**temporal split**. Train on the oldest links, validate on the next slice, test on the newest quarter.

**(d) Shortcut learning.** If the legitimate examples are homepages (`https://google.com/`) and the
phishing examples are deep links, the model learns "has a path = phishing". Fix: legitimate examples are
links people really share (Hacker News, Wikipedia citations) and real pages on Indian bank and government
sites, login pages included.

The *leakage* experiment retrains the same two models on a random split and shows the gap. The *shortcut*
experiment trains on homepages only and shows the false-alarm rate on real links.

**Metric.** Accuracy and even AUC are the wrong headline. What matters is **how much phishing is caught
when false alarms are held to a tiny budget**: TPR at 1% FPR and at 0.1% FPR. The ROC curve is therefore
drawn with a logarithmic x-axis so that the left edge is visible.

**Model gate.** The learned detector ships only if it beats the checklist at the same 1% false-alarm
budget on the test period. The result is recorded in `report.json` and shown in the app either way.

## 8. Thresholds and base rates

The thresholds are not 0.5. They are **quantiles of the legitimate scores on the validation period**:

- *Suspicious* = the score that only 1% of legitimate validation links exceed
- *Dangerous* = the score that only 0.1% exceed

Then they are frozen and the test set measures whether the promise held ("promised 1%, delivered x%").

**Base-rate arithmetic (Bayes).** Suppose 1 link in 1,000 is phishing, the detector catches 80% and
flags 1% of legitimate links. Out of 100,000 links: 100 phishing → 80 flagged; 99,900 legitimate → 999
flagged. A flag is right 80 / (80 + 999) ≈ **7%** of the time. Same detector at 0.1% false alarms and
60% caught: 60 / (60 + 100) ≈ **38%**. That is why "Suspicious" is worded cautiously, "Dangerous"
strongly, and why the false-alarm rate matters more than the catch rate.

## 9. Robustness: the weakness I found and fixed

`build.py` applies eight edits to test phishing links that keep them working:

| Edit | Reaches the model? |
|---|---|
| upper-case host, default port + trailing dot, percent-encode path, add `#fragment` | No, the canonicaliser erases them |
| prepend `www.`, switch to `https`, add tracking parameters, add friendly words | Yes |

First result: typing `www.` in front of a phishing host let a large share through. The model had learned
"www = legitimate", a **spurious correlation** (true in the data, not causal).

Fix: **data augmentation**. Add training copies of phishing links wearing legitimate-looking decoration
(www, https, tidy query strings), and copies of legitimate links without their www. The model can no
longer use those cues. The experiment trains the same pair of models with and without augmentation and
reports both, plus the false-alarm rate of each so the fix is not bought by flagging more.

This is a small-scale version of **adversarial training**.

## 10. Explanations (`engine.py`)

**What-if attribution (feature model).** For each feature, reset it to its median on legitimate training
links, re-score, and record the change in log-odds. Big positive change = this feature was pushing
towards phishing. It is simple and honest about what it is: a one-at-a-time counterfactual, not SHAP
(it ignores interactions between features).

**Occlusion saliency (CNN).** Replace a 3-character window with "unknown", re-score, record how far the
logit falls; slide along the URL. The app paints characters red where blanking them lowered the score.
Occlusion needs no gradients and measures the real model output.

## 11. Results

From the build of 11 Nov 2026 (`data/report.json`). Learn these; they are the answers to "so, did it work?"

**Data.** 295,878 raw rows → 137,302 after canonicalising, de-duplicating and capping at 8 per site.
Train 88,637 links (plus 21,948 augmented copies), validation 8,543, test 19,303 (9,234 phishing,
10,069 legitimate, 15,057 sites, **0 sites shared with training**). Test period starts 16 July 2026.

| Detector | Caught at 1% FA | Caught at 0.1% FA | AUC |
|---|---|---|---|
| Checklist | 6.5% | 1.7% | 0.616 |
| Features (GBM) | 69.4% | 38.9% | 0.971 |
| N-grams (LR) | 77.8% | 47.5% | 0.983 |
| Char CNN | 73.9% | 51.8% | 0.977 |
| **Ensemble** | **82.1%** | **59.0%** | **0.988** |

- **Stacker weights** on log-odds: n-grams 0.92, features 0.52, CNN 0.25. Gate passed; stacking beat the best single model (77.8%).
- **Promise vs delivery:** Suspicious promised 1% → measured 1.11% (112 of 10,069), catches 83.4%. Dangerous promised 0.1% → measured 0.16% (16 of 10,069), catches 65.2%.
- **Base rate (1 in 1,000):** a Suspicious flag is right 7% of the time, a Dangerous flag 29%.
- **Calibration error (ECE):** 0.0096.
- **Leakage:** n-grams 86.7% (random split) vs 79.9% (honest) at 1% FA; features 78.8% vs 72.6%. 43% of random-split test links were on sites also in training.
- **Shortcut:** homepage-trained feature model: AUC 0.991 on its own test, flags 76.8% of real legitimate links (n-gram model: 66.7%).
- **Robustness (features + n-grams pair, before → after augmentation):** `www.` 71.3% → 82.3%; friendly words 60.5% → 81.4%; https 79.5% → 78.3%; tracking parameters 96.5% → 90.5%. Baseline 80.5% → 79.2%. False alarms 1.20% → 1.08%.
- **Shipped ensemble under the same edits:** www 81.5%, https 80.0%, tracking 91.6%, friendly words 73.5% (original 80.9%). Legitimate links flagged after the edit: 2.4%, 1.3%, 4.5%, 0.7% (unedited 1.3%). The 4.5% is a remaining weakness.
- **Slices:** own domain 78.8%, free hosting 93.1%, raw IP 100% (40 links), brand named in host 98.5%, no brand 80.8%, OpenPhish (never trained on) 85.9%, India-related 78.5% (only 107 links), bare homepage 80.9%. False alarms: Hacker News 2.0%, Wikipedia 0.5%, popular homepages 1.5%, pages with login/bank words 3.9%, `.in` / Indian-brand links 0 of 613.
- **Drift:** monthly catch rate Jul 86.7%, Aug 81.5%, Sep 74.6%, Oct 78.3%, Nov 83.5%. No steady decline in four months.
- **Ablation (feature model, caught at 1% FA, baseline 72.6%):** remove path + query shape → 61.2%; remove TLD risk → 66.7%; remove brand engine → 71.4%; remove https flag → 71.5%; remove gibberish + entropy → 71.8%.

**Two things to be ready to explain:**

1. *The brand engine barely moves the average (72.6% → 71.4%), so why build it?* Because only 15% of test
   phishing names a known brand, and on those the catch rate is 98.5%. It matters for the Indian banking
   lures the product is for, and it produces the evidence a user can understand. An average over a
   feed dominated by one Polish marketplace campaign is not the product's use case.
2. *The real `onlinesbi.sbi` gets a model score of 0.998.* The `.sbi` TLD is rare and the models have
   never seen a legitimate one. The allowlist overrides it. This is the cleanest example of why ownership
   facts and statistics are separate layers.

## 12. Interview questions and answers

**Q1. Why not just use a blocklist?**
A blocklist has **zero recall on links nobody has reported yet**, and phishing sites live for hours.
Under my site-grouped test, every test site is unseen, so a blocklist would catch 0% by construction.
The two are complementary: blocklist for known, model for new.

**Q2. Why URL-only? Wouldn't page content or WHOIS help?**
Yes for accuracy, but fetching the page tells the attacker a scanner looked, can trigger downloads, is
slow, and many kits **cloak** (serve a harmless page to scanners). WHOIS is rate-limited and often
redacted. URL-only is instant, private, and a sensible first stage; content analysis is listed as future work.

**Q3. Your AUC is high. Why do you say it is the wrong metric?**
AUC averages over all false-alarm rates, including 30% or 50%, which no product could ship. Models
that differ little in AUC differ a lot at 0.1% FPR. I report **TPR at fixed low FPR** and plot the ROC
on a log axis.

**Q4. What is data leakage and how did you prevent it?**
Information reaching the model in training that it will not have in use. Three kinds here: same site in
train and test (group split), future in train (temporal split), and statistics fitted on all data (the
TLD encoder and thresholds are fitted on train / validation only). There is a test asserting zero site
overlap and that time never runs backwards.

**Q5. What is shortcut learning? Give your example.**
The model solves the dataset, not the task. Two examples from this project: "has a path = phishing"
when legitimate data is homepages, and "www = legitimate". I showed the first with an experiment and
fixed the second with augmentation.

**Q6. Why three models instead of one big one?**
They make different errors: the feature model generalises through analyst concepts, n-grams memorise
strings, the CNN finds patterns nobody named. Stacking works when errors are not perfectly correlated.
The report states whether the ensemble actually beat the best single model.

**Q7. Why logistic regression as the stacker and not something bigger?**
Three inputs and a few thousand validation rows. A bigger stacker would overfit, and three weights are
readable.

**Q8. How are thresholds chosen?**
From the validation period, as quantiles of legitimate scores, to hit a promised false-alarm rate.
Then verified on test. Never tuned on test.

**Q9. Explain the base-rate fallacy with your numbers.**
See section 8. At a prevalence of 1 in 1,000, even a 1% false-alarm rate means most flags are false.
Precision depends on prevalence; TPR and FPR do not.

**Q10. What is the Public Suffix List and why did you implement it?**
The list of suffixes under which names can be registered. Without it you cannot find the registrable
domain, which is the single most important fact about a phishing URL. Implementing it (wildcards,
exceptions, ICANN vs private) is about 60 lines and shows I understand it rather than importing it.

**Q11. Typosquatting vs homoglyph attack?**
Typosquat: a different string that a hurried reader or typist confuses (`hdfcbnak`). Homoglyph: different
characters that *render* almost the same (`paytrn`, Cyrillic а). Detected by edit distance and by
confusable folding respectively.

**Q12. What can an attacker still do?**
Host the page on a reputable platform's own domain (Google Forms, a hacked legitimate site), use a
shortener, or register a clean neutral name with no brand or bait words and put everything in the page.
The slices table shows the catch rate on free hosting and on bare homepages, which is where this bites.

**Q13. How would you deploy this for real?**
As the first stage of a pipeline: canonicalise → allowlist → blocklist lookup → this model →
(suspicious only) sandboxed page fetch and visual similarity. Retrain weekly from feeds; monitor the
monthly catch rate (the drift chart) and the false-alarm rate on a fixed legitimate panel.

**Q14. What is concept drift and did you see it?**
The data distribution changes over time: attackers change TLDs, kits and hosting. The drift chart shows
the monthly catch rate after the training cut-off; the answer is in the report.

**Q15. Why PyTorch for one model and scikit-learn for the others?**
Right tool for each: tabular data → boosted trees; sparse high-dimensional text → linear model;
sequence patterns → convolution. The CNN is about 86,000 parameters and trains on a laptop CPU.

**Q16. How do you know the legitimate labels are right?**
I do not, fully. Hacker News and Wikipedia links are unverified, and a few test "false alarms" look
genuinely dubious. That makes the measured false-alarm rate an upper bound. PhishTank labels are
human-verified.

**Q17. Is the front end safe, given it displays hostile strings?**
Every URL-derived string is HTML-escaped before insertion, links are shown defanged and never as
anchors, and the server never requests them.

## 13. Glossary

| Term | Meaning |
|---|---|
| **Phishing** | Impersonating a trusted party to steal credentials or money |
| **Registrable domain / eTLD+1** | Public suffix plus one label; what you actually buy |
| **Canonicalisation** | Rewriting equivalent inputs to one standard form |
| **Defang** | Make a link unclickable in text: `hxxp://evil[.]com` |
| **TPR / recall** | Share of phishing that is flagged |
| **FPR** | Share of legitimate links that are flagged |
| **Precision** | Share of flags that are right; depends on prevalence |
| **ROC / AUC** | TPR against FPR over all thresholds / area under it |
| **Group split** | All rows of a group (site) go to the same split |
| **Temporal split** | Train on the past, test on the future |
| **Target encoding** | Replace a category by a smoothed average of the label |
| **Hashing trick** | Map features to a fixed number of columns with a hash |
| **Stacking** | A second model that combines the outputs of first-level models |
| **Calibration** | Predicted 0.8 should be phishing about 80% of the time |
| **Spurious correlation** | True in the data, not causal; breaks when the attacker changes it |
| **Augmentation** | Adding modified training copies to remove a shortcut |
| **Concept drift** | The world changing after the model was trained |
