/* PhishLens front end. No framework, no build step. Every string that came from a URL is escaped:
   the input here is hostile by definition. */
const { lineChart, barChart, esc, pct } = Charts;
const $ = s => document.querySelector(s);
const h = (tag, cls, html) => { const n = document.createElement(tag); if (cls) n.className = cls; if (html != null) n.innerHTML = html; return n; };
const api = async (path, body) => {
  const r = await fetch(path, body ? { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify(body) } : undefined);
  if (!r.ok) throw new Error((await r.json().catch(() => ({}))).detail || r.statusText);
  return r.json();
};
const n0 = v => Number(v).toLocaleString("en-IN");

/* ---------- tabs + theme ---------- */
document.querySelectorAll("nav [role=tab]").forEach(b => b.addEventListener("click", () => {
  document.querySelectorAll("nav [role=tab]").forEach(x => x.setAttribute("aria-selected", x === b));
  ["check", "lab", "brands"].forEach(t => { $("#tab-" + t).hidden = t !== b.dataset.tab; });
  if (b.dataset.tab === "lab") loadLab();
  if (b.dataset.tab === "brands") loadBrands();
}));
$("#theme").addEventListener("click", () => {
  const dark = getComputedStyle(document.documentElement).colorScheme.includes("dark");
  document.documentElement.dataset.theme = dark ? "light" : "dark";
});

/* ---------- check ---------- */
const SAMPLES = [
  ["SMS scam", "Dear customer, your SBI YONO account will be blocked today. Please update your PAN: http://sbi.co.in.kyc-update.xyz/yono/login.php"],
  ["Typo domain", "https://hdfcbnak.com/netbanking"],
  ["Free hosting", "paytm-wallet-kyc-verify.vercel.app/signin"],
  ["APK lure", "http://echallan-parivahan.top/mParivahan.apk"],
  ["Real bank", "https://retail.onlinesbi.sbi/retail/login.htm"],
  ["Ordinary link", "https://en.wikipedia.org/wiki/Phishing"],
];
SAMPLES.forEach(([name, text]) => {
  const c = h("button", "chip", esc(name)); c.type = "button";
  c.addEventListener("click", () => { $("#text").value = text; run(); });
  $("#samples").append(c);
});
$("#form").addEventListener("submit", e => { e.preventDefault(); run(); });
$("#text").addEventListener("keydown", e => { if (e.key === "Enter" && (e.ctrlKey || e.metaKey)) run(); });

async function run() {
  const text = $("#text").value.trim();
  const box = $("#results");
  if (!text) return;
  box.innerHTML = "";
  try {
    const res = await api("/api/check", { text });
    if (res.is_message) box.append(h("p", "note", `Found ${res.n_links} link${res.n_links > 1 ? "s" : ""} in that message. Worst first.`));
    res.results.forEach(r => box.append(renderResult(r)));
  } catch (err) { box.append(h("p", "err", esc(err.message))); }
}

const ICON = { danger: "✕", suspicious: "!", hidden: "?", clear: "–", official: "✓", unreadable: "?" };
const EV_ICON = { bad: "✕", warn: "!", good: "✓", info: "i" };

function renderResult(r) {
  const card = h("div", "card v-" + r.verdict);
  card.append(h("div", "verdict", `<div class="badge" aria-hidden="true">${ICON[r.verdict]}</div><div><h2>${esc(r.headline)}</h2><p>${esc(r.advice)}</p></div>`));
  if (!r.ok) return card;
  const p = r.parts;
  card.append(h("h3", "", "Where this link really goes"));
  card.append(h("div", "anatomy",
    `<span class="dim">${esc(p.scheme)}://</span>` +
    (p.userinfo ? `<span class="strike">${esc(p.userinfo)}@</span>` : "") +
    (p.subdomain ? `<span class="dim">${esc(p.subdomain)}.</span>` : "") +
    `<span class="site">${esc(p.site)}</span>` +
    (p.port ? `<span class="dim">:${p.port}</span>` : "") +
    `<span class="dim">${esc(p.path)}${p.query ? "?" + esc(p.query) : ""}</span>`));
  card.append(h("p", "note", `Only the highlighted part is the destination. It is the one thing the sender had to register; everything around it is free text they chose.`));

  const grid = h("div", "grid2");
  const left = h("div"), right = h("div");
  left.append(h("h3", "", "What stands out"));
  if (!r.evidence.length) left.append(h("p", "note", "Nothing notable in the structure."));
  r.evidence.forEach(e => left.append(h("div", "ev " + e.level, `<span class="ic" aria-hidden="true">${EV_ICON[e.level]}</span><div><b>${esc(e.title)}</b><span class="d">${esc(e.detail)}</span></div>`)));

  right.append(h("h3", "", "Model score"));
  const t = r.thresholds, pos = v => (Math.pow(v, 0.5) * 100).toFixed(1) + "%";   // sqrt scale: thresholds sit near 1
  right.append(h("div", "meter",
    `<span class="zone" style="left:${pos(t.suspicious)};right:${100 - parseFloat(pos(t.danger))}%;background:var(--serious);opacity:.55"></span>` +
    `<span class="zone" style="left:${pos(t.danger)};right:0;background:var(--critical);border-radius:0 5px 5px 0"></span>` +
    `<i style="left:calc(${pos(r.score)} - 2px)"></i><span class="val" style="left:min(${pos(r.score)}, 96%)">${r.score.toFixed(3)}</span>` +
    ""));
  right.append(h("p", "note", `Suspicious from ${t.suspicious.toFixed(3)}, dangerous from ${t.danger.toFixed(3)}. Both lines were set so that only 1% and 0.1% of legitimate links cross them. The scale is stretched towards 1.`));
  const m = r.models;
  right.append(h("table", "", `<tr><th>Detector</th><th class="num">P(phishing)</th></tr>
    <tr><td>Gradient boosting on 52 analyst features</td><td class="num">${m.features.toFixed(3)}</td></tr>
    <tr><td>Character n-gram logistic regression</td><td class="num">${m.ngrams.toFixed(3)}</td></tr>
    <tr><td>Character CNN</td><td class="num">${m.charcnn.toFixed(3)}</td></tr>
    <tr><td><b>Stacked ensemble</b></td><td class="num"><b>${r.score.toFixed(3)}</b></td></tr>
    <tr><td>Red-flag checklist (baseline)</td><td class="num">${m.checklist} flag${m.checklist === 1 ? "" : "s"}</td></tr>`));
  if (["official", "hidden"].includes(r.verdict)) right.append(h("p", "note", "The verdict above comes from a fact about the domain, not from the score."));
  grid.append(left, right); card.append(grid);

  const det = h("details"); det.append(h("summary", "", "Why the models said that"));
  if (r.attribution && r.attribution.length) {
    det.append(h("h3", "", "Feature model: what-if attribution"));
    const mx = Math.max(...r.attribution.map(a => Math.abs(a.delta)));
    const rows = r.attribution.map(a => {
      const w = (Math.abs(a.delta) / mx * 100).toFixed(0);
      return `<tr><td>${esc(a.feature)} <span class="hint">(${a.value}, typical ${a.typical})</span></td><td class="mid"><div class="split"><div>${a.delta < 0 ? `<div class="bar neg" style="width:${w}%"></div>` : ""}</div><div>${a.delta > 0 ? `<div class="bar" style="width:${w}%"></div>` : ""}</div></div></td><td class="num">${a.delta > 0 ? "+" : ""}${a.delta.toFixed(2)}</td></tr>`;
    }).join("");
    det.append(h("table", "attr", rows));
    det.append(h("p", "note", "Each row resets one feature to its typical value on legitimate links and reports the change in log-odds. Right (blue) pushed towards phishing, left (green) towards legitimate."));
  }
  if (r.saliency) {
    det.append(h("h3", "", "Character CNN: where it looked"));
    const v = r.saliency.values, mx = Math.max(0.01, ...v.map(Math.abs));
    const spans = [...r.saliency.text].map((c, i) => {
      const a = Math.min(1, Math.abs(v[i]) / mx) * 0.75;
      return `<span style="background:rgba(${v[i] > 0 ? "var(--hot)" : "var(--cold)"},${a.toFixed(2)})">${esc(c)}</span>`;
    }).join("");
    det.append(h("div", "sal", spans));
    det.append(h("p", "note", "Occlusion test: blank three characters at a time and measure how far the score falls. Red characters raised the score, blue lowered it."));
  }
  card.append(det);
  return card;
}

/* ---------- overview tiles ---------- */
api("/api/overview").then(o => {
  const s = o.operating_points.suspicious, d = o.operating_points.danger, sp = o.data.splits;
  const tiles = [
    ["Phishing caught at a 1% false-alarm budget", pct(o.ensemble.tpr_at_1pct, 1), `red-flag checklist: ${pct(o.checklist.tpr_at_1pct, 1)}`],
    ["Caught when only 1 in 1,000 legit links may be flagged", pct(o.ensemble.tpr_at_01pct, 1), `checklist: ${pct(o.checklist.tpr_at_01pct, 1)}`],
    ["Tested on", n0(sp.test.phish + sp.test.legit) + " links", `${n0(sp.test.sites)} sites, none seen in training; from ${o.data.test_starts}`],
    ["False alarms at the “Suspicious” line", pct(s.test_fpr, 2), `promised ${pct(s.promised_fpr, 0)} · ${s.false_alarms} of ${n0(s.legit_tested)} legit links`],
  ];
  tiles.forEach(([k, v, sub]) => $("#tiles").append(h("div", "tile", `<div class="k">${esc(k)}</div><div class="v">${esc(v)}</div><div class="s">${esc(sub)}</div>`)));
}).catch(() => {});

/* ---------- lab ---------- */
let labLoaded = false;
async function loadLab() {
  if (labLoaded) return; labLoaded = true;
  const R = await api("/api/report"), M = R.main, D = R.data, lab = $("#lab");
  const C = { ensemble: "var(--s1)", charcnn: "var(--s2)", ngrams: "var(--s3)", features: "var(--s4)", checklist: "var(--ref)" };
  const NAME = { ensemble: "Ensemble", charcnn: "Char CNN", ngrams: "N-grams", features: "Features", checklist: "Checklist" };
  $("#lab-intro").textContent = `Trained on links seen before ${D.valid_starts}, tuned on ${D.valid_starts} to ${D.test_starts}, then tested once on ${n0(D.splits.test.phish)} phishing and ${n0(D.splits.test.legit)} legitimate links from ${D.test_starts} onward, all on sites the models had never seen (${D.site_overlap_train_test} sites overlap).`;

  const finding = (num, title, html) => {
    const card = h("div", "card"), f = h("div", "finding"), a = h("div"), b = h("div");
    a.innerHTML = `<span class="num-tag">FINDING ${num}</span><h2>${title}</h2>${html}`;
    f.append(a, b); card.append(f); lab.append(card); return b;
  };
  const legend = (host, items, sq) => host.append(h("div", "legend", items.map(([n, c]) => `<span><i class="${sq ? "sq" : ""}" style="background:${c}"></i>${esc(n)}</span>`).join("")));

  const g = R.gate; const e = M.models.ensemble, c = M.models.checklist;
  lab.append(h("div", "gate" + (g.passed ? "" : " fail"), `<b>${g.passed ? "✓ Gate passed." : "✕ Gate failed."}</b> ${esc(g.rule)} Ensemble ${pct(g.ensemble_tpr_at_1pct, 1)} vs checklist ${pct(g.checklist_tpr_at_1pct, 1)}. Best single model: ${esc(NAME[g.best_single])} at ${pct(g.best_single_tpr_at_1pct, 1)}${g.ensemble_beats_best_single ? "; stacking beats it." : "; stacking does not beat it, and the report says so."}`));

  // 1 ROC
  let b = finding(1, "Accuracy is the wrong number. Look at the left edge.",
    `<p class="big">With false alarms held to 1 in 100 legitimate links, the ensemble catches <b>${pct(e.tpr_at_1pct, 1)}</b> of future phishing. Held to 1 in 1,000, it catches <b>${pct(e.tpr_at_01pct, 1)}</b>.</p>
     <p>The poster-style red-flag checklist manages ${pct(c.tpr_at_1pct, 1)} and ${pct(c.tpr_at_01pct, 1)}. AUC makes the models look alike (${Object.keys(NAME).map(k => NAME[k] + " " + M.models[k].auc.toFixed(3)).join(", ")}); the low false-alarm region is where they separate, and it is the only region a real user lives in.</p>
     <p>Stacker weights on log-odds: ${Object.entries(M.stack.weights).map(([k, v]) => NAME[k] + " " + v).join(", ")}.</p>`);
  legend(b, Object.keys(NAME).map(k => [NAME[k], C[k]]));
  lineChart(b, { logX: true, xLabel: "False-alarm rate on legitimate links (log scale)", yLabel: "Phishing caught",
    xTicks: [0.0001, 0.001, 0.01, 0.1, 1], xFmt: v => v >= 0.01 ? pct(v, 0) : pct(v, v < 0.001 ? 2 : 1),
    marks: [{ x: 0.001, label: "0.1%" }, { x: 0.01, label: "1%" }],
    series: Object.keys(NAME).map(k => ({ name: NAME[k], color: C[k], dash: k === "checklist" ? "5 4" : "", points: M.models[k].roc, labelAt: 22 })) });

  // 2 promise vs delivery
  const op = M.operating_points;
  b = finding(2, "A threshold is a promise. Was it kept?",
    `<p class="big">Thresholds were set on the validation period to allow 1% and 0.1% false alarms, then frozen. On the test period they delivered <b>${pct(op.suspicious.test_fpr, 2)}</b> and <b>${pct(op.danger.test_fpr, 2)}</b>.</p>
     <p>Base rates decide what a warning is worth. If 1 link in ${n0(1 / M.realistic_prevalence)} a person meets is phishing, a “Suspicious” flag is right <b>${pct(op.suspicious.precision_at_realistic_prevalence, 0)}</b> of the time and a “Dangerous” flag <b>${pct(op.danger.precision_at_realistic_prevalence, 0)}</b> of the time, even though the model is far more accurate than that on a balanced test set. That is why the app has two levels and words them differently.</p>`);
  b.append(h("table", "", `<tr><th>Verdict</th><th class="num">Threshold</th><th class="num">False alarms promised</th><th class="num">measured</th><th class="num">Phishing caught</th><th class="num">Flag is right*</th></tr>` +
    ["suspicious", "danger"].map(k => `<tr><td>${k === "danger" ? "Dangerous" : "Suspicious or worse"}</td><td class="num">${op[k].threshold}</td><td class="num">${pct(op[k].promised_fpr, 1)}</td><td class="num">${pct(op[k].test_fpr, 2)} <span class="hint">(${op[k].false_alarms}/${n0(op[k].legit_tested)})</span></td><td class="num">${pct(op[k].test_tpr, 1)}</td><td class="num">${pct(op[k].precision_at_realistic_prevalence, 0)}</td></tr>`).join("")));
  b.append(h("p", "note", `*at an assumed prevalence of 1 phishing link per ${n0(1 / M.realistic_prevalence)}. Calibration error (ECE) of the ensemble probability on the test set: ${M.calibration.ece}.`));

  // 3 leakage
  const L = R.leakage;
  b = finding(3, "The usual way of testing flatters the model.",
    `<p class="big">Shuffle all links and split at random, and the n-gram model catches <b>${pct(L.random_split.ngrams.tpr_at_1pct, 1)}</b> at 1% false alarms. Test the same model on the future and on unseen sites, and it catches <b>${pct(L.honest_split.ngrams.tpr_at_1pct, 1)}</b>. The feature model goes from ${pct(L.random_split.features.tpr_at_1pct, 1)} to ${pct(L.honest_split.features.tpr_at_1pct, 1)}.</p>
     <p>In the random split ${pct(L.share_of_random_test_on_sites_seen_in_training, 0)} of test links sit on a site that is also in training, so the model is partly recognising sites, which a blocklist already does. The gap here is modest only because links are already capped at ${D.max_per_site} per site; without the cap it is far larger. Every other number on this page is measured the harder way.</p>`);
  legend(b, [["Random split", "var(--s2)"], ["Future + unseen sites", "var(--s1)"]], true);
  const G = [{ name: "Random split", color: "var(--s2)" }, { name: "Future + unseen sites", color: "var(--s1)" }];
  barChart(b, { groups: G, labelWidth: 200, rows: [
    { label: "N-grams, caught at 0.1% FA", values: [L.random_split.ngrams.tpr_at_01pct, L.honest_split.ngrams.tpr_at_01pct] },
    { label: "Features, caught at 0.1% FA", values: [L.random_split.features.tpr_at_01pct, L.honest_split.features.tpr_at_01pct] },
    { label: "N-grams, caught at 1% FA", values: [L.random_split.ngrams.tpr_at_1pct, L.honest_split.ngrams.tpr_at_1pct] },
    { label: "Features, caught at 1% FA", values: [L.random_split.features.tpr_at_1pct, L.honest_split.features.tpr_at_1pct] }] });

  // 4 shortcut
  const S = R.shortcut.models;
  b = finding(4, "Train on homepages and the model learns “has a path = phishing”.",
    `<p class="big">Many public datasets pair phishing links with the homepages of popular sites. A feature model trained that way scores AUC <b>${S.features.auc_on_its_own_kind_of_test.toFixed(3)}</b> on its own kind of test, then flags <b>${pct(S.features.false_alarms_on_real_test_links, 0)}</b> of real-world legitimate links.</p>
     <p>It never learned what phishing looks like. It learned that legitimate means short. PhishLens’s legitimate examples are mostly links people actually share and cite (Hacker News submissions, Wikipedia references), with deep paths, query strings and login pages included.</p>`);
  legend(b, [["Homepages (what it was tuned on)", "var(--s3)"], ["Real legitimate links", "var(--s2)"]], true);
  barChart(b, { labelWidth: 200, groups: [{ name: "False alarms on homepages", color: "var(--s3)" }, { name: "False alarms on real links", color: "var(--s2)" }],
    rows: [{ label: "Feature model", values: [S.features.false_alarms_on_homepages, S.features.false_alarms_on_real_test_links] },
           { label: "N-gram model", values: [S.ngrams.false_alarms_on_homepages, S.ngrams.false_alarms_on_real_test_links] }] });

  // 5 robustness
  const RB = R.robustness, www = RB.find(r => r.mutation === "prepend www.") || RB[0];
  b = finding(5, "Can an attacker dodge it for free? At first, yes.",
    `<p class="big">Eight edits that keep a link working were applied to ${n0(RB[0].n)} test phishing links. The first version of the model fell from <b>${pct(RB[0].plain, 1)}</b> to <b>${pct(www.plain, 1)}</b> when the attacker simply typed <span class="mono">www.</span> in front.</p>
     <p>It had learned “www means legitimate”, because legitimate links often have it and phishing links rarely do. The fix was to train on phishing links wearing the same decoration (www, https, tidy query parameters). After that the same edit leaves <b>${pct(www.augmented, 1)}</b> caught, at a measured false-alarm rate of ${pct(R.robustness_fpr.augmented, 2)} (was ${pct(R.robustness_fpr.plain, 2)}).</p>
     <p>Four of the eight edits never reach a model: the canonicaliser erases case, default ports, percent-encoding and fragments first. The decoration was added to legitimate training links at the same rate, so it carries no label of its own: with the same edits applied to legitimate test links, the shipped ensemble flags ${RB.filter(r => r.handled_by === "model").map(r => pct(r.legit_flagged, 1)).join(", ")} (unedited: ${pct(RB[0].legit_flagged, 1)}). Hover a bar for details.</p>`);
  legend(b, [["Before augmentation", "var(--s2)"], ["After augmentation", "var(--s1)"]], true);
  barChart(b, { labelWidth: 200, groups: [{ name: "Before augmentation", color: "var(--s2)" }, { name: "After augmentation", color: "var(--s1)" }],
    rows: RB.map(r => ({ label: r.mutation, values: [r.plain, r.augmented], r })),
    tipFmt: (row, k) => `<b>${esc(row.label)}</b><br>features + n-grams, before: ${pct(row.r.plain, 1)}<br>features + n-grams, after: ${pct(row.r.augmented, 1)}<br>shipped ensemble: ${pct(row.r.ensemble, 1)}<br>legitimate links flagged after this edit: ${pct(row.r.legit_flagged, 2)}${row.r.handled_by ? "<br>handled by: " + esc(row.r.handled_by) : ""}` });

  // 6 slices
  const SL = R.slices, rows = o => Object.entries(o).filter(([, v]) => v.n >= 15).map(([k, v]) => ({ label: k, values: [v.rate], note: `${n0(v.n)} links` }));
  b = finding(6, "Who gets missed, and who gets wrongly flagged.",
    `<p class="big">Averages hide the hard cases. Phishing on free hosting has no suspicious domain to find, and a phishing form on a big platform’s own domain is invisible to any address-only method.</p>
     <p>OpenPhish is a feed the models never trained on. India-targeted means the link names an Indian brand or sits under .in. On the legitimate side, the hard cases are real pages with login or banking words, and links on .in sites or naming Indian brands (${SL.false_alarms_india_sites.n ? pct(SL.false_alarms_india_sites.rate, 2) + " flagged of " + n0(SL.false_alarms_india_sites.n) : "none in test"}).</p>`);
  b.append(h("h3", "", "Phishing caught (Suspicious or worse)"));
  barChart(b, { labelWidth: 230, groups: [{ name: "caught", color: "var(--s1)" }], rows: [
    ...rows(SL.caught_by_hosting), ...rows({ "feed: PhishTank (test period)": SL.caught_by_feed.phishtank, "feed: OpenPhish (never trained on)": SL.caught_by_feed.openphish,
      "India-targeted": SL.caught_india_targeted, "bare homepage, no path": SL.caught_homepage_only, ...SL.caught_by_brand_signal })] });
  b.append(h("h3", "", "Legitimate links wrongly flagged"));
  const fa = { ...Object.fromEntries(Object.entries(SL.false_alarms_by_source).map(([k, v]) => [({ hackernews: "Hacker News links", wikipedia: "Wikipedia citations", commoncrawl: "Indian official sites", tranco: "Popular homepages" })[k], v])),
    "Pages with login / verify / bank words": SL.false_alarms_login_pages };
  const famax = Math.max(0.02, ...Object.values(fa).map(v => v.rate || 0));
  barChart(b, { labelWidth: 230, max: famax * 1.15, fmt: v => pct(v, 2), groups: [{ name: "flagged", color: "var(--s2)" }], rows: rows(fa) });

  // 7 drift
  if (R.drift.length > 1) {
    b = finding(7, "Does it decay as attackers move on?",
      `<p class="big">Detection month by month through the test period, with the model frozen at ${D.test_starts}.</p><p>A falling line would mean the patterns the model learned are going stale and it needs retraining on fresh feeds (<span class="mono">python -m phishlens fetch</span>, then <span class="mono">build</span>).</p>`);
    lineChart(b, { height: 230, xLabel: "Month", yLabel: "Phishing caught", xFmt: i => R.drift[i].month, xTicks: R.drift.map((_, i) => i).filter((i, _, a) => i % Math.ceil(a.length / 5) === 0),
      series: [{ name: "Ensemble", color: "var(--s1)", points: R.drift.map((d, i) => [i, d.caught]) }] });
  }

  // 8 importance
  const I = R.importance;
  b = finding(8, "Which evidence carries the weight?",
    `<p class="big">Shuffle one feature across the test set and count how much detection is lost (feature model, 1% false alarms).</p>
     <p>Then the stricter test: delete a whole group, retrain, and re-measure.</p>` +
    `<table><tr><th>Group removed, model retrained</th><th class="num">Caught at 1% FA</th><th class="num">AUC</th></tr>${I.ablation.map(a => `<tr><td>${esc(a.removed)}</td><td class="num">${pct(a.tpr_at_1pct, 1)}</td><td class="num">${a.auc.toFixed(4)}</td></tr>`).join("")}</table>`);
  const top = I.permutation.filter(p => p.drop > 0).slice(0, 12);
  barChart(b, { labelWidth: 170, max: Math.max(...top.map(p => p.drop)) * 1.2, fmt: v => "−" + (v * 100).toFixed(1) + " pts", groups: [{ name: "detection lost", color: "var(--s1)" }],
    rows: top.map(p => ({ label: p.feature, values: [p.drop] })) });

  // 9 examples + data
  const ex = h("div", "card");
  const tbl = (title, list) => `<h3>${title}</h3><table><tr><th>Link (defanged)</th><th>Source</th><th class="num">Score</th></tr>${list.map(x => `<tr><td class="mono">${esc(x.url)}</td><td>${esc(x.source)}</td><td class="num">${x.score.toFixed(3)}</td></tr>`).join("")}</table>`;
  ex.innerHTML = `<h2>The mistakes, in full</h2><p class="sub">The ten worst errors on each side. Several “false alarms” are worth a second look: legitimate lists are not verified.</p>` + tbl("Phishing it was most sure was fine", R.examples.missed_phish) + tbl("Legitimate links it was most sure were phishing", R.examples.false_alarms);
  lab.append(ex);

  const dc = h("div", "card");
  const src = { phishtank: "PhishTank (verified, timestamped)", openphish: "OpenPhish (test only)", phishdb: "Phishing.Database sample", phishdb_india: "Phishing.Database, India keywords", hackernews: "Hacker News submissions (timestamped)", wikipedia: "Wikipedia external links", commoncrawl: "Common Crawl: Indian official sites", tranco: "Tranco top-100k homepages" };
  dc.innerHTML = `<h2>Data</h2><p class="sub">${n0(D.n_raw)} raw rows from public feeds became ${n0(D.n_kept)} after canonicalising, de-duplicating and capping at ${D.max_per_site} links per site. Timeline ${D.first} to ${D.last}. Built ${esc(R.generated.slice(0, 10))}.</p>
    <table><tr><th>Source</th><th>Label</th><th class="num">Links used</th></tr>${D.sources.map(s => `<tr><td>${esc(src[s.source] || s.source)}</td><td>${s.label ? "phishing" : "legitimate"}</td><td class="num">${n0(s.n)}</td></tr>`).join("")}</table>
    <h3>Split</h3><table><tr><th></th><th class="num">Phishing</th><th class="num">Legitimate</th><th class="num">Sites</th></tr>${["train", "valid", "test"].map(k => `<tr><td>${k}</td><td class="num">${n0(D.splits[k].phish)}</td><td class="num">${n0(D.splits[k].legit)}</td><td class="num">${n0(D.splits[k].sites)}</td></tr>`).join("")}</table>`;
  lab.append(dc);
}

/* ---------- brands ---------- */
let brandData = null;
async function loadBrands() {
  if (!brandData) brandData = await api("/api/brands");
  const only = $("#india-only").checked, box = $("#brands");
  const list = brandData.filter(b => !only || b.india);
  const kind = { exact: "name used", typosquat: "misspelling", homoglyph: "look-alike" };
  box.innerHTML = "";
  const card = h("div", "card");
  card.innerHTML = `<table><tr><th>Brand</th><th class="num">Phishing links</th><th>How</th><th class="num">Caught in test</th><th>Examples</th></tr>` +
    list.map(b => `<tr><td><b>${esc(b.brand)}</b></td><td class="num">${n0(b.n)}</td><td>${Object.entries(b.kinds).map(([k, v]) => `<span class="pill">${kind[k]} ${v}</span>`).join("")}</td>
      <td class="num">${b.tested ? `${b.caught}/${b.tested}` : "–"}</td><td class="mono">${b.examples.slice(0, 3).map(esc).join("<br>")}</td></tr>`).join("") + `</table>`;
  box.append(card);
  if (!list.length) box.append(h("p", "note", "No matches."));
}
$("#india-only").addEventListener("change", loadBrands);

/* ---------- deep links: #lab, #brands, ?demo=<n> runs sample n (used for screenshots) ---------- */
(function () {
  const q = new URLSearchParams(location.search).get("theme");
  if (q === "light" || q === "dark") document.documentElement.dataset.theme = q;
  const tab = location.hash.slice(1);
  if (["lab", "brands"].includes(tab)) document.querySelector(`nav [data-tab=${tab}]`).click();
  const demo = new URLSearchParams(location.search).get("demo");
  if (demo !== null && SAMPLES[+demo]) { $("#text").value = SAMPLES[+demo][1]; run().then(() => { const d = document.querySelector("details"); if (d) d.open = true; }); }
})();
