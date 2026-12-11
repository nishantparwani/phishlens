"""Regenerate the README screenshots (needs the server running and Chrome or Edge installed).

    python -m phishlens serve --port 8765
    python docs/screenshot.py
"""
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

BASE = "http://127.0.0.1:8765"
OUT = Path(__file__).parent
CANDIDATES = [
    r"C:\Program Files\Google\Chrome\Application\chrome.exe",
    r"C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe",
    r"C:\Program Files\Microsoft\Edge\Application\msedge.exe",
    shutil.which("google-chrome") or "", shutil.which("chromium") or "",
]


def shot(browser: str, url: str, name: str, height: int) -> None:
    with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as prof:
        cmd = [browser, "--headless=new", "--disable-gpu", "--hide-scrollbars", f"--user-data-dir={prof}",
               f"--window-size=1180,{height}", "--virtual-time-budget=8000", f"--screenshot={OUT / name}"]
        subprocess.run(cmd + [url], check=True, capture_output=True, timeout=120)
    print("wrote", OUT / name)


def main() -> None:
    browser = next((c for c in CANDIDATES if c and Path(c).exists()), None)
    if not browser:
        sys.exit("No Chrome/Edge found")
    shot(browser, BASE + "/?theme=light&demo=0", "check.png", 925)
    shot(browser, BASE + "/?theme=light#lab", "evidence.png", 890)
    shot(browser, BASE + "/?theme=light#brands", "brands.png", 890)


if __name__ == "__main__":
    main()
