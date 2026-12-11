"""Command line: python -m phishlens {check,serve,fetch,build}"""
from __future__ import annotations

import argparse
import sys


def main(argv=None):
    for stream in (sys.stdout, sys.stderr):
        if hasattr(stream, "reconfigure"):
            stream.reconfigure(encoding="utf-8", errors="replace")
    ap = argparse.ArgumentParser(prog="phishlens", description="Catch phishing links from the URL string alone.")
    sub = ap.add_subparsers(dest="cmd", required=True)
    c = sub.add_parser("check", help="score a link or a whole message")
    c.add_argument("text", nargs="+")
    s = sub.add_parser("serve", help="run the web app and API")
    s.add_argument("--host", default="127.0.0.1")
    s.add_argument("--port", type=int, default=8000)
    f = sub.add_parser("fetch", help="download fresh public feeds (about 30 min)")
    f.add_argument("--force", action="store_true", help="re-download even if a raw file exists")
    sub.add_parser("build", help="rebuild dataset, train models, run all experiments (about 15 min on CPU)")
    a = ap.parse_args(argv)

    if a.cmd == "fetch":
        from . import fetch
        fetch.run(force=a.force)
    elif a.cmd == "build":
        from . import build
        build.run()
    elif a.cmd == "serve":
        import uvicorn
        uvicorn.run("phishlens.api:app", host=a.host, port=a.port)
    elif a.cmd == "check":
        from . import engine
        res = engine.check_text(" ".join(a.text))
        if not res["n_links"]:
            print("No link found.")
            return 1
        mark = {"danger": "DANGER", "suspicious": "SUSPICIOUS", "hidden": "HIDDEN", "clear": "clear", "official": "OFFICIAL", "unreadable": "?"}
        for r in res["results"]:
            if not r["ok"]:
                print(f"[?] {r['input']}: {r['headline']}")
                continue
            print(f"\n[{mark[r['verdict']]}] {r['url']}")
            print(f"  {r['headline']}  (score {r['score']:.3f}; suspicious >= {r['thresholds']['suspicious']:.3f}, danger >= {r['thresholds']['danger']:.3f})")
            print(f"  real destination: {r['site']}")
            m = r["models"]
            print(f"  models: features {m['features']:.3f} | n-grams {m['ngrams']:.3f} | char-CNN {m['charcnn']:.3f} | red flags {m['checklist']}")
            for e in r["evidence"]:
                print(f"  {'!!' if e['level'] == 'bad' else ' !' if e['level'] == 'warn' else ' +' if e['level'] == 'good' else ' .'} {e['title']}")
            print(f"  -> {r['advice']}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
