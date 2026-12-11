/* Two small dependency-free SVG charts with hover tooltips: lines and horizontal bars. */
(function () {
  const NS = "http://www.w3.org/2000/svg";
  const el = (tag, attrs = {}, text) => {
    const n = document.createElementNS(NS, tag);
    for (const k in attrs) n.setAttribute(k, attrs[k]);
    if (text != null) n.textContent = text;
    return n;
  };
  const tip = () => document.getElementById("tip");
  function showTip(evt, html) {
    const t = tip();
    t.innerHTML = html; t.hidden = false;
    const x = Math.min(evt.clientX + 14, window.innerWidth - t.offsetWidth - 8);
    t.style.left = x + "px"; t.style.top = (evt.clientY + 14) + "px";
  }
  const hideTip = () => { tip().hidden = true; };
  const esc = s => String(s).replace(/[&<>"']/g, c => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]));
  const pct = (v, d = 0) => (v * 100).toFixed(d) + "%";

  /* series: [{name, color, dash, points:[[x,y],...]}]; x may be log-scaled */
  function lineChart(host, { series, logX = false, xTicks, yTicks = [0, .25, .5, .75, 1], xFmt = String, yFmt = pct, xLabel = "", yLabel = "", height = 300, marks = [] }) {
    const W = 520, H = height, m = { l: 46, r: 96, t: 12, b: 40 };
    const svg = el("svg", { viewBox: `0 0 ${W} ${H}`, width: "100%", role: "img" });
    const xs = series[0].points.map(p => p[0]);
    const tx = v => logX ? Math.log10(v) : v;
    const x0 = tx(Math.min(...xs)), x1 = tx(Math.max(...xs));
    const y0 = Math.min(...yTicks), y1 = Math.max(...yTicks);
    const X = v => m.l + (tx(v) - x0) / (x1 - x0) * (W - m.l - m.r);
    const Y = v => H - m.b - (v - y0) / (y1 - y0) * (H - m.t - m.b);
    yTicks.forEach(v => {
      svg.append(el("line", { x1: m.l, x2: W - m.r, y1: Y(v), y2: Y(v), stroke: "var(--grid)" }));
      svg.append(el("text", { x: m.l - 7, y: Y(v) + 4, "text-anchor": "end" }, yFmt(v)));
    });
    (xTicks || xs).forEach(v => svg.append(el("text", { x: X(v), y: H - m.b + 16, "text-anchor": "middle" }, xFmt(v))));
    svg.append(el("line", { x1: m.l, x2: W - m.r, y1: Y(y0), y2: Y(y0), stroke: "var(--axis)" }));
    if (xLabel) svg.append(el("text", { x: (m.l + W - m.r) / 2, y: H - 5, "text-anchor": "middle" }, xLabel));
    if (yLabel) svg.append(el("text", { x: 12, y: (m.t + H - m.b) / 2, "text-anchor": "middle", transform: `rotate(-90 12 ${(m.t + H - m.b) / 2})` }, yLabel));
    marks.forEach(mk => {
      svg.append(el("line", { x1: X(mk.x), x2: X(mk.x), y1: m.t, y2: H - m.b, stroke: "var(--axis)", "stroke-dasharray": "3 3" }));
      svg.append(el("text", { x: X(mk.x) + 4, y: m.t + 10, class: "lbl" }, mk.label));
    });
    const ends = [];
    series.forEach(s => {
      const d = s.points.map((p, i) => (i ? "L" : "M") + X(p[0]).toFixed(1) + " " + Y(p[1]).toFixed(1)).join("");
      svg.append(el("path", { d, fill: "none", stroke: s.color, "stroke-width": 2, "stroke-linejoin": "round", "stroke-dasharray": s.dash || "" }));
      ends.push({ s, y: Y(s.points[s.points.length - 1][1]) });
    });
    // direct labels at line ends, nudged apart
    const lab = series.map(s => ({ s, y: Y(s.labelAt != null ? s.points[s.labelAt][1] : s.points[Math.floor(s.points.length * .45)][1]) })).sort((a, b) => a.y - b.y);
    for (let i = 1; i < lab.length; i++) if (lab[i].y - lab[i - 1].y < 14) lab[i].y = lab[i - 1].y + 14;
    lab.forEach(l => {
      svg.append(el("line", { x1: W - m.r + 6, x2: W - m.r + 18, y1: l.y, y2: l.y, stroke: l.s.color, "stroke-width": 2, "stroke-dasharray": l.s.dash || "" }));
      svg.append(el("text", { x: W - m.r + 22, y: l.y + 4, class: "lbl" }, l.s.name));
    });
    // crosshair
    const cross = el("line", { y1: m.t, y2: H - m.b, stroke: "var(--axis)", visibility: "hidden" });
    const dots = series.map(s => el("circle", { r: 4, fill: s.color, stroke: "var(--surface)", "stroke-width": 2, visibility: "hidden" }));
    svg.append(cross, ...dots);
    const hit = el("rect", { x: m.l, y: m.t, width: W - m.l - m.r, height: H - m.t - m.b, fill: "transparent" });
    hit.addEventListener("mousemove", e => {
      const r = svg.getBoundingClientRect(), px = (e.clientX - r.left) / r.width * W;
      let bi = 0, bd = 1e9;
      xs.forEach((v, i) => { const d = Math.abs(X(v) - px); if (d < bd) { bd = d; bi = i; } });
      cross.setAttribute("x1", X(xs[bi])); cross.setAttribute("x2", X(xs[bi])); cross.setAttribute("visibility", "visible");
      let html = `<b>${esc(xLabel || "x")}: ${esc(xFmt(xs[bi]))}</b>`;
      series.forEach((s, k) => {
        dots[k].setAttribute("cx", X(xs[bi])); dots[k].setAttribute("cy", Y(s.points[bi][1])); dots[k].setAttribute("visibility", "visible");
        html += `<br>${esc(s.name)}: ${yFmt(s.points[bi][1], 1)}`;
      });
      showTip(e, html);
    });
    hit.addEventListener("mouseleave", () => { hideTip(); cross.setAttribute("visibility", "hidden"); dots.forEach(d => d.setAttribute("visibility", "hidden")); });
    svg.append(hit);
    host.append(svg);
  }

  /* rows: [{label, values:[v,...], note}]; groups: [{name,color}] ; values in [0,max] */
  function barChart(host, { rows, groups, max = 1, fmt = v => pct(v, 1), labelWidth = 190, tipFmt }) {
    const g = groups.length, bh = g > 1 ? 11 : 14, gap = 2, rowH = g * bh + (g - 1) * gap + 14;
    const W = 520, H = rows.length * rowH + 6, m = { l: labelWidth, r: 54 };
    const svg = el("svg", { viewBox: `0 0 ${W} ${H}`, width: "100%", role: "img" });
    const X = v => (Math.max(0, v) / max) * (W - m.l - m.r);
    svg.append(el("line", { x1: m.l, x2: m.l, y1: 0, y2: H, stroke: "var(--axis)" }));
    rows.forEach((r, i) => {
      const y = i * rowH + 7;
      const words = String(r.label);
      const t = el("text", { x: m.l - 8, y: y + (g * bh + (g - 1) * gap) / 2 + 4, "text-anchor": "end", class: "lbl" }, words.length > 34 ? words.slice(0, 33) + "…" : words);
      svg.append(t);
      r.values.forEach((v, k) => {
        if (v == null) return;
        const yy = y + k * (bh + gap), w = Math.max(X(v), 1.5);
        const bar = el("path", { d: `M${m.l} ${yy}h${Math.max(w - 4, 0)}a4 4 0 0 1 4 4v${bh - 8}a4 4 0 0 1 -4 4h${-Math.max(w - 4, 0)}z`, fill: groups[k].color });
        const hit = el("rect", { x: m.l, y: yy - 1, width: W - m.l, height: bh + 2, fill: "transparent" });
        hit.addEventListener("mousemove", e => showTip(e, tipFmt ? tipFmt(r, k) : `<b>${esc(r.label)}</b><br>${g > 1 ? esc(groups[k].name) + ": " : ""}${fmt(v)}${r.note ? "<br>" + esc(r.note) : ""}`));
        hit.addEventListener("mouseleave", hideTip);
        svg.append(bar, el("text", { x: m.l + w + 6, y: yy + bh - 2, class: "val" }, fmt(v)), hit);
      });
    });
    host.append(svg);
  }

  window.Charts = { lineChart, barChart, esc, pct };
})();
