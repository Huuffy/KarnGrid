"""Fetch CERT-In security advisories (CIAD) by year and parse them into JSONL.

Usage: .venv/Scripts/python -I tools/data/fetch_certin_advisories.py --years 2020-2026
Raw HTML -> data/raw/certin/html/<code>.html ; parsed -> data/raw/certin/advisories.jsonl
Polite: 3 s between requests, skips cached pages, stops on 403/429/503.
"""
import argparse
import html
import json
import re
import sys
import time
import urllib.error
import urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
BASE = "https://www.cert-in.org.in/s2cMainServlet"
UA = "Karna-research/0.1 (+https://github.com/Huuffy)"
DELAY_S = 3.0
SECTIONS = ["Software Affected", "Overview", "Target Audience", "Risk Assessment", "Impact Assessment",
            "Description", "Solution", "Vendor Information", "References", "CVE Name", "Disclaimer"]


def get(url: str) -> str:
    req = urllib.request.Request(url, headers={"User-Agent": UA})
    with urllib.request.urlopen(req, timeout=60) as r:
        return r.read().decode("latin-1")


def to_text(page: str) -> str:
    page = re.sub(r"<script.*?</script>|<style.*?</style>", "", page, flags=re.S | re.I)
    t = html.unescape(re.sub(r"<[^>]+>", "\n", page)).replace("\xa0", " ")
    return re.sub(r"\n\s*\n+", "\n", t)


def parse(code: str, page: str) -> dict:
    t = to_text(page)
    start = t.find(code)
    t = t[start:] if start >= 0 else t
    lines = [ln.strip() for ln in t.split("\n") if ln.strip()]
    rec = {"code": code, "title": lines[1] if len(lines) > 1 else None}
    m = re.search(r"Original Issue Date:\s*([A-Za-z]+\s+\d{1,2},\s*\d{4})", t)
    rec["issued"] = re.sub(r"\s+", " ", m.group(1)) if m else None
    m = re.search(r"Severity Rating:\s*([A-Za-z]+)", t)
    rec["severity"] = m.group(1) if m else None
    for i, sec in enumerate(SECTIONS[:-1]):
        nxt = "|".join(re.escape(s) for s in SECTIONS[i + 1:])
        m = re.search(rf"{re.escape(sec)}:?\s*\n(.*?)\n(?:{nxt})", t, re.S)
        rec[sec.lower().replace(" ", "_")] = m.group(1).strip() if m else None
    rec["cves"] = sorted(set(re.findall(r"CVE-\d{4}-\d{4,7}", t)))
    return rec


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--years", default="2020-2026")
    a = ap.parse_args()
    y0, y1 = map(int, a.years.split("-"))
    out = ROOT / "data" / "raw" / "certin"
    (out / "html").mkdir(parents=True, exist_ok=True)
    codes: list[str] = []
    for year in range(y0, y1 + 1):
        idx = out / f"index_{year}.html"
        if not idx.exists():
            try:
                idx.write_text(get(f"{BASE}?pageid=PUBADVLIST02&year={year}"), encoding="utf-8")
            except urllib.error.HTTPError as e:
                print(f"index {year}: HTTP {e.code}; stopping")
                return 1
            time.sleep(DELAY_S)
        found = sorted(set(re.findall(rf"CIAD-{year}-\d{{4}}", idx.read_text(encoding="utf-8"))))
        # The index page is paginated (latest 15); codes are sequential, so enumerate 0001..max.
        top = max((int(c[-4:]) for c in found), default=0)
        print(f"{year}: index shows {len(found)}, enumerating 1..{top}", flush=True)
        codes += [f"CIAD-{year}-{n:04d}" for n in range(1, top + 1)]
    records = []
    for code in codes:
        f = out / "html" / f"{code}.html"
        if not f.exists():
            try:
                f.write_text(get(f"{BASE}?pageid=PUBVLNOTES02&VLCODE={code}"), encoding="utf-8")
            except urllib.error.HTTPError as e:
                print(f"{code}: HTTP {e.code}")
                if e.code in (403, 429, 503):
                    return 1
                continue
            except (urllib.error.URLError, OSError) as e:
                print(f"{code}: network error {e}; skipping")
                continue
            time.sleep(DELAY_S)
        page = f.read_text(encoding="utf-8")
        if code not in page:  # unknown code -> site returns the index page; drop it
            f.unlink()
            continue
        records.append(parse(code, page))
    with (out / "advisories.jsonl").open("w", encoding="utf-8") as fh:
        for r in records:
            fh.write(json.dumps(r, ensure_ascii=False) + "\n")
    sev = {}
    for r in records:
        sev[r["severity"]] = sev.get(r["severity"], 0) + 1
    print(f"parsed={len(records)} with_cves={sum(bool(r['cves']) for r in records)} severity={sev}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
