"""Public Suffix List, implemented from the spec (https://publicsuffix.org/list/).

Why this matters for phishing: in `sbi.co.in.verify-kyc.xyz/login` the only part an attacker had to
buy is `verify-kyc.xyz`. Everything to its left is free text. Finding that boundary needs the PSL,
because "the last two labels" is wrong for `co.in`, `gov.in`, `vercel.app`, `weebly.com` ...

Two answers are returned for every host:
  apex  registrable domain under ICANN rules only        (foo.vercel.app -> vercel.app)
  site  registrable domain including private suffixes    (foo.vercel.app -> foo.vercel.app)
`site` is the unit of ownership (one attacker, one site), so it is what we group and split on.
"""
from __future__ import annotations

from functools import lru_cache

from . import config


# Site builders and hosts where every subdomain is a different customer but which are missing
# from the list's private section. Treated exactly like listed private suffixes.
EXTRA_PRIVATE = (
    "weebly.com", "wixsite.com", "wixstudio.com", "framer.app", "framer.website", "godaddysites.com", "webflow.io",
    "square.site", "mystrikingly.com", "yolasite.com", "jimdosite.com", "webnode.page", "webcindario.com",
    "000webhostapp.com", "tilda.ws", "carrd.co", "bubbleapps.io", "glitch.me", "replit.app", "repl.co", "r2.dev",
    "pages.dev", "workers.dev", "web.app", "firebaseapp.com", "netlify.app", "vercel.app", "github.io", "gitbook.io",
    "notion.site", "duckdns.org", "ngrok-free.app", "trycloudflare.com", "lovable.app", "plesk.page", "hostingersite.com",
    "azurewebsites.net", "sharepoint.com", "blob.core.windows.net", "web.core.windows.net", "appspot.com", "cloudfront.net",
    "codeanyapp.com", "mybluehost.me", "softr.app", "canva.site", "wpengine.com", "wpenginepowered.com", "wordpress.com",
    "blogspot.com", "edgeone.app", "surge.sh", "onrender.com", "fly.dev", "herokuapp.com", "myshopify.com", "typedream.app",
    "website.com", "weeblysite.com", "builderall.net", "ucraft.site", "odoo.com", "zohosites.com", "hubspotpagebuilder.com",
    "amplifyapp.com", "cloudwaysapps.com", "cprapid.com", "dweb.link", "ipfs.io", "teachable.com", "jotform.com",
)


class PublicSuffixList:
    def __init__(self, text: str):
        self.icann: set[str] = set()
        self.private: set[str] = set()
        self.exceptions: set[str] = set()
        self.wild_icann: set[str] = set()
        self.wild_private: set[str] = set()
        section = self.icann
        wild = self.wild_icann
        for line in text.splitlines():
            line = line.strip()
            if "===BEGIN PRIVATE DOMAINS===" in line:
                section, wild = self.private, self.wild_private
            if not line or line.startswith("//"):
                continue
            rule = line.split()[0].lower()
            try:
                rule = rule.encode("idna").decode("ascii") if not rule.isascii() else rule
            except UnicodeError:
                pass
            if rule.startswith("!"):
                self.exceptions.add(rule[1:])
            elif rule.startswith("*."):
                wild.add(rule[2:])
            else:
                section.add(rule)
        self.private.update(EXTRA_PRIVATE)

    def _suffix_len(self, labels: list[str], private: bool) -> int:
        """Number of labels in the public suffix (longest matching rule wins; default rule is 1)."""
        best = 1
        n = len(labels)
        for i in range(n):
            cand = ".".join(labels[i:])
            size = n - i
            if cand in self.exceptions:
                return size - 1
            if cand in self.icann or (private and cand in self.private):
                best = max(best, size)
            parent = ".".join(labels[i + 1:])
            if i + 1 < n and (parent in self.wild_icann or (private and parent in self.wild_private)):
                best = max(best, size)
        return best

    def split(self, host: str) -> dict:
        """host -> {suffix, apex, site, subdomain, private_suffix}. Empty apex if host IS a suffix."""
        labels = [x for x in host.lower().strip(".").split(".") if x]
        if not labels:
            return {"suffix": "", "apex": "", "site": "", "subdomain": "", "private_suffix": False}
        k_icann = min(self._suffix_len(labels, False), len(labels))
        k_priv = min(self._suffix_len(labels, True), len(labels))
        suffix = ".".join(labels[-k_icann:])
        apex = ".".join(labels[-(k_icann + 1):]) if len(labels) > k_icann else ""
        site = ".".join(labels[-(k_priv + 1):]) if len(labels) > k_priv else (apex or host)
        sub_n = len(labels) - len(site.split("."))
        return {
            "suffix": suffix,
            "apex": apex or host,
            "site": site,
            "subdomain": ".".join(labels[:sub_n]) if sub_n > 0 else "",
            "private_suffix": k_priv > k_icann,
        }


@lru_cache(maxsize=1)
def get_psl() -> PublicSuffixList:
    return PublicSuffixList(config.PSL_FILE.read_text(encoding="utf-8"))
