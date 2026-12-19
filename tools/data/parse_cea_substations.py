"""Parse CEA 'Sub-Stations Completed During FY' PDFs (NPP trans7) into a substation table.

Usage: .venv/Scripts/python -I tools/data/parse_cea_substations.py data/raw/cea_transmission --out data/interim/cea_substations.parquet
Each record: fy_file, sector (CENTRAL/STATE/PRIVATE), name text, kv_ratio, hv_kv, agency, ists, capacity_mva, month.
Name cells wrap across lines in the layout text; continuation lines are appended until the next numbered row.
"""
import argparse
import re
import subprocess
from pathlib import Path

import pandas as pd

PDFTOTEXT = "/mingw64/bin/pdftotext" if Path("C:/Program Files/Git/mingw64/bin/pdftotext.exe").exists() else "pdftotext"
ROW = re.compile(
    r"^\s*(?P<sl>\d{1,4})\s+(?P<name>.+?)\s{2,}(?P<kv>\d{2,4}\s*/\s*\d{2,3}(?:\s*/\s*\d{2,3})?)\s+"
    r"(?P<agency>.+?)\s{2,}(?P<ists>ISTS|Intra[\s-]*State|Intra)\s+(?P<cap>[\d.,]+)?\s*(?P<month>[A-Za-z]{3}[-\s]?\d{2})?\s*$",
    re.I)
SECTOR = re.compile(r"^\s*(CENTRAL|STATE|PRIVATE|JOINT VENTURE|JV)\s+SECTOR", re.I)


def pdf_text(p: Path) -> str:
    exe = "C:/Program Files/Git/mingw64/bin/pdftotext.exe"
    exe = exe if Path(exe).exists() else "pdftotext"
    return subprocess.run([exe, "-layout", str(p), "-"], capture_output=True, text=True, encoding="utf-8",
                          errors="replace").stdout


LOOSE_ROW = re.compile(r"^\s{0,3}(?P<sl>\d{1,4})\s+(?P<name>[A-Za-z0-9(].+?)(?:\s{2,}(?P<rest>.*))?$")
KV_SECTION = re.compile(r"^\s*(\d{3})\s*kV\s*$", re.I)
AGENCY = re.compile(r"\b(?!(?:JAN|FEB|MAR|APR|MAY|JUN|JUL|AUG|SEP|OCT|NOV|DEC)\b)"
                    r"(PGCIL|POWERGRID|[A-Z][A-Z&]{2,}(?:\s?LTD)?)\b")


def parse(p: Path) -> list[dict]:
    rows, sector, cur, section_kv = [], None, None, None
    for line in pdf_text(p).splitlines():
        k = KV_SECTION.match(line)
        if k:
            section_kv = int(k.group(1))
            continue
        s = SECTOR.search(line)
        if s:
            sector = s.group(1).upper()
        if re.search(r"TOTAL|Page \d+ of|Report generated|Sl\s+Name|^\s*\d\.\s+\d\.", line):
            continue
        m = ROW.match(line)
        if not m:
            lm = LOOSE_ROW.match(line)
            if lm and not re.match(r"^\d+(\.\d+)?$", lm.group("name").strip()):
                if cur:
                    rows.append(cur)
                rest = lm.group("rest") or ""
                kvm = re.search(r"(\d{3})\s*/\s*(\d{2,3})", rest)
                ag = AGENCY.search(re.sub(r"\d{3}\s*/\s*\d{2,3}", "", rest))
                cur = {"source_file": p.name, "sector": sector, "sl": int(lm.group("sl")),
                       "name": lm.group("name").strip(),
                       "kv_ratio": f"{kvm.group(1)}/{kvm.group(2)}" if kvm else None,
                       "hv_kv": int(kvm.group(1)) if kvm else section_kv,
                       "agency": ag.group(1) if ag else None,
                       "ists": "ISTS" if "ISTS" in rest.upper() else ("INTRA" if "INTRA" in rest.upper() else None),
                       "capacity_mva": None, "month": None}
                continue
        if m:
            if cur:
                rows.append(cur)
            kv = re.sub(r"\s", "", m.group("kv"))
            cur = {"source_file": p.name, "sector": sector, "sl": int(m.group("sl")),
                   "name": m.group("name").strip(), "kv_ratio": kv, "hv_kv": int(kv.split("/")[0]),
                   "agency": re.sub(r"\s+", " ", m.group("agency")).strip(),
                   "ists": "ISTS" if m.group("ists").upper() == "ISTS" else "INTRA",
                   "capacity_mva": float(m.group("cap").replace(",", "")) if m.group("cap") else None,
                   "month": m.group("month")}
        elif cur and line.startswith("     ") and line.strip() and not re.match(r"^\s*\d{3}\s*kV\s*$", line):
            # continuation of the wrapped name cell (left column only)
            frag = re.split(r"\s{3,}", line.strip())[0]
            if frag and not re.match(r"^\d{2,4}/\d{2,3}$", frag):
                cur["name"] += " " + frag
    if cur:
        rows.append(cur)
    return rows


def site_name(text: str) -> str | None:
    """Extract the substation site, e.g. '... ICT at Fatehgarh-III under Project ...' -> 'Fatehgarh-III'."""
    m = re.search(r"\bat\s+([A-Z][\w().\- ]{2,40}?)(?:\s+(?:under|S/S|SS|substation|\(|,)|$)", text)
    return m.group(1).strip() if m else None


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("src")
    ap.add_argument("--out", default="data/interim/cea_substations.parquet")
    a = ap.parse_args()
    files = sorted(Path(a.src).glob("*.pdf"))
    df = pd.DataFrame([r for f in files for r in parse(f)])
    if len(df):
        df["site"] = df["name"].map(site_name)
    Path(a.out).parent.mkdir(parents=True, exist_ok=True)
    df.to_parquet(a.out, index=False)
    print(f"files={len(files)} records={len(df)}")
    if len(df):
        print("per file:", df.groupby("source_file").size().to_dict())
        print("hv_kv:", df.hv_kv.value_counts().to_dict())
        print("agency top:", df.agency.value_counts().head(12).to_dict())
        print("ists:", df.ists.value_counts().to_dict(), "| site parsed:", int(df.site.notna().sum()))
        print(df[["name", "kv_ratio", "agency", "site"]].head(5).to_string())


if __name__ == "__main__":
    main()
