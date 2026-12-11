// Talks only to the PhishLens server on this machine. Nothing leaves the computer.
const API = "http://127.0.0.1:8000/api/check";
const out = document.getElementById("out"), box = document.getElementById("u");
const add = (tag, cls, text) => { const n = document.createElement(tag); if (cls) n.className = cls; n.textContent = text; out.append(n); return n; };

async function check() {
  out.textContent = "";
  const text = box.value.trim();
  if (!text) return;
  try {
    const res = await fetch(API, { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ text }) });
    if (!res.ok) { add("small", "", "No link found in that text."); return; }
    const r = (await res.json()).results[0];
    add("div", "v " + r.verdict, r.headline);
    if (!r.ok) return;
    add("div", "site", "Real destination: " + r.site);
    const ul = document.createElement("ul"); out.append(ul);
    r.evidence.slice(0, 5).forEach(e => { const li = document.createElement("li"); li.textContent = e.title; ul.append(li); });
    add("small", "", r.advice + "  (score " + r.score.toFixed(3) + ")");
  } catch (e) {
    add("small", "", "PhishLens server is not running. Start it with:  python -m phishlens serve");
  }
}
document.getElementById("go").addEventListener("click", check);
box.addEventListener("keydown", e => { if (e.key === "Enter") check(); });
chrome.tabs.query({ active: true, currentWindow: true }, tabs => {
  if (tabs[0] && /^https?:/.test(tabs[0].url || "")) { box.value = tabs[0].url; check(); }
});
