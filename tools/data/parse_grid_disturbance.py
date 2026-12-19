"""Parse NLDC monthly "Grid Events" PDFs (2017 -> today) into one events table.

Usage: .venv/Scripts/python -I tools/data/parse_grid_disturbance.py data/raw/grid_india/grid_disturbance --out data/interim/grid_events.parquet

Two layout families exist and are handled by mapping columns from the table HEADER text (not by position):
  * legacy (Mar 2017 -> ~mid 2020): S.No | Region | [State(s) Involved / Affected Area] | Name of Elements | Owner/Agency |
    Outage Date | Time | [Date & Time] | Revival Date | Time | [Date & Time] | Duration | Event | Gen loss MW | Load loss MW |
    [MU columns] | Category | [Energy unserved MU]   (column order and presence vary month to month)
  * current (~2020 -> today): Sl No | Category | Affected Area | Start | Restore | Duration | Gen loss | Load loss | % gen |
    % load | Antecedent gen | Antecedent load | Details | Elements tripped; region comes from the heading above the table.
Header-less continuation tables reuse the last header of the same width in the same file. Rows without a serial number
continue the previous event (text appended). Region falls back to the affected state's RLDC (data/seed/sldcs.csv).
Categories are normalised to GD-1..GD-5, GI-1, GI-2, NEAR-MISS; anything else is kept in category_raw.
"""
from __future__ import annotations

import argparse
import re
from pathlib import Path

import pandas as pd
import pdfplumber

ROOT = Path(__file__).resolve().parents[2]
LIGATURES = {"(cid:415)": "ti", "(cid:426)": "tt", "(cid:425)": "tt", "(cid:414)": "ft", "(cid:332)": "fi", "(cid:378)": "fl"}
REGION_RE = re.compile(r"(Northern|Western|Southern|Eastern|North[\s-]*Eastern)\s+Region", re.I)
REGION_WORD = {"northern": "NR", "western": "WR", "southern": "SR", "eastern": "ER", "northeastern": "NER"}
REGION_CODES = {"NR", "WR", "SR", "ER", "NER"}
ROMAN = {"V": "5", "IV": "4", "III": "3", "II": "2", "I": "1"}
VALID_CATEGORIES = {"GD-1", "GD-2", "GD-3", "GD-4", "GD-5", "GI-1", "GI-2", "NEAR-MISS"}
STATE_FIX = {"UTTRAKHAND": "Uttarakhand", "ORISSA": "Odisha", "J&K": "Jammu & Kashmir", "JAMMU AND KASHMIR": "Jammu & Kashmir",
             "PONDICHERRY": "Puducherry", "CHATTISGARH": "Chhattisgarh", "TAMILNADU": "Tamil Nadu", "A&N": "Andaman & Nicobar Islands"}


def clean(s) -> str:
    s = s or ""
    for k, v in LIGATURES.items():
        s = s.replace(k, v)
    s = re.sub(r"\(cid:\d+\)", "", s)
    s = re.sub("[‐‑‒–—−]", "-", s)  # unicode hyphens in 2017-18 PDFs
    return re.sub(r"\s+", " ", s).strip()


def category(s: str) -> str | None:
    """'GD-I' / 'GDI' / 'GD 1' / 'GI-II' / 'Near Miss' -> canonical; None if not a category."""
    t = re.sub(r"[\s\-_.]", "", clean(s).upper())
    if t.startswith("NEARMISS") or t == "NM":
        return "NEAR-MISS"
    m = re.match(r"^(GD|GI)(V|IV|III|II|I|[1-5])\b", t) or re.match(r"^(GD|GI)(V|IV|III|II|I|[1-5])$", t)
    if not m:
        m = re.match(r"^(GD|GI)(V|IV|III|II|I|[1-5])", t)
    if not m:
        return None
    cat = f"{m.group(1)}-{ROMAN.get(m.group(2), m.group(2))}"
    return cat if cat in VALID_CATEGORIES else None


def num(s) -> float | None:
    s = clean(s).replace(",", "").rstrip("%").strip()
    if re.fullmatch(r"(?i)nil|-+|0+|none|no", s):
        return 0.0
    m = re.match(r"^~?\s*(-?\d+(\.\d+)?)", s)
    return float(m.group(1)) if m else None


# --------------------------------------------------------------------------------------------- header mapping
def classify(top: str, sub: str) -> str | None:
    t, s = top.lower(), sub.lower()
    both = f"{t} {s}"
    if re.match(r"^s\.?\s*l?\.?\s*no|^sl\.?\s*no|^s\.\s*no", t):
        return "sl"
    if "antecedent" in both:
        if "gen" in s:
            return "antecedent_gen_mw"
        if "load" in s or s.startswith("antecedent l"):
            return "antecedent_load_mw"
        return "antecedent_gen_mw"
    if "%" in both or "regional gri" in s or "ring the gri" in s:
        return "gen_loss_pct" if ("gen" in s or "regional gri" in s) else "load_loss_pct"
    if "loss of generation" in t and s:
        return "gen_loss_mw" if "gen" in s else "load_loss_mw"
    if "categor" in t:
        return "category"
    if " in mu" in both or "unserve" in both:
        return "energy_unserved_mu" if ("load" in both or "unserve" in both) else None
    if t.startswith("region") or t.startswith("regio n"):
        return "region"
    if "state(s)" in t or "affected area" in t or "state involved" in t:
        return "area"
    if "name of" in t or "elements tripped" in t or "element" in t and "tripped" in t:
        return "elements_tripped"
    if "owner" in t:
        return "owner"
    if "duration" in t:
        return "duration"
    if "event" in t and "category" not in t and ("brief" in t or t.startswith("event")):
        return "details"
    if "brief details" in t:
        return "details"
    if re.search(r"generat\s*i?o?\s*n?\s*loss|genera\s*tion\s*loss|generation", t) and "loss" in t.replace(" ", ""):
        return "gen_loss_mw"
    if "load" in t and "loss" in t:
        return "load_loss_mw"
    start = any(k in t for k in ("outage", "occur", "tripp"))
    rest = any(k in t for k in ("revival", "restor"))
    if start or rest:
        p = "start" if start and not rest else "restore"
        if s == "date":
            return f"{p}_date"
        if s.startswith("time"):
            return f"{p}_time"
        return f"{p}_dt"
    if t in ("date & time", "date and time"):
        return "dt_combined"
    return None


def build_layout(header: list[str], sub: list[str] | None) -> list[str | None]:
    sub = sub or [""] * len(header)
    out, last_top = [], ""
    for i, h in enumerate(header):
        top = h
        s = sub[i] if i < len(sub) else ""
        if not top and (s.lower() in ("date",) or s.lower().startswith("time") or "loss" in s.lower() or "%" in s or
                        "antecedent" in s.lower() or "regional gri" in s.lower() or "ring the gri" in s.lower()):
            top = last_top
        if h:
            last_top = h
        out.append(classify(top, s))
    # combined "Date & Time" column right after Outage/Revival date+time pairs
    for i, c in enumerate(out):
        if c == "dt_combined":
            prev = next((out[j] for j in range(i - 1, -1, -1) if out[j]), "")
            out[i] = "start_dt" if prev.startswith("start") else "restore_dt"
    # untitled columns between details and category are gen/load loss (merged header text lost)
    if "gen_loss_mw" not in out and "details" in out and "category" in out:
        d, c = out.index("details"), out.index("category")
        blanks = [i for i in range(d + 1, c) if out[i] is None]
        for name, i in zip(("gen_loss_mw", "load_loss_mw"), blanks):
            out[i] = name
    # second time-column mis-labelled duration ("Outage Duration | Time")
    return out


def is_header(cells: list[str]) -> bool:
    c0 = cells[0].lower() if cells else ""
    return bool(re.match(r"^s\.?\s*l?\.?\s*n\s*o|^sl\.?\s*no", c0)) and any("categor" in c.lower() or "region" in c.lower() or "affected" in c.lower() for c in cells)


def is_subheader(cells: list[str]) -> bool:
    low = [c.lower() for c in cells]
    return (not cells[0]) and (("date" in low and any(c.startswith("time") for c in low)) or any("generation l" in c or "load loss" in c for c in low)
                               or any(c.startswith("( gi") or c.startswith("(gi") or c.startswith("( gd") for c in low))


def to_ts(date: str | None, time: str | None) -> pd.Timestamp | None:
    d = clean(date)
    t = re.sub(r"[^0-9:]", "", clean(time) or "")
    if not d:
        return None
    if re.fullmatch(r"\d{1,2}:\d{2}(:\d{2})?", t):
        s = f"{d} {t}"
    else:
        s = d
    for fmt in (None, "%d-%b-%y %H:%M", "%d-%m-%Y %H:%M", "%d.%m.%Y %H:%M"):
        try:
            v = pd.to_datetime(s, dayfirst=True, errors="raise", format=fmt) if fmt else pd.to_datetime(s, dayfirst=True, errors="raise", format="mixed")
            if 2010 <= v.year <= 2030:
                return v
        except (ValueError, TypeError, OverflowError):
            continue
    return None


def parse_dt(s: str | None) -> pd.Timestamp | None:
    s = clean(s)
    if not s:
        return None
    m = re.search(r"(\d{1,2}[-/.](\d{1,2}|[A-Za-z]{3,9})[-/.]\d{2,4})", s)
    tm = re.search(r"(\d{1,2}:\d{2}(:\d{2})?)", s)
    if not m:
        return None
    return to_ts(m.group(1), tm.group(1) if tm else None)


def file_period(name: str) -> tuple[int | None, int | None]:
    months = {m: i for i, m in enumerate(["jan", "feb", "mar", "apr", "may", "jun", "jul", "aug", "sep", "oct", "nov", "dec"], 1)}
    n = name.lower()
    mm = next((v for k, v in months.items() if re.search(rf"(?<![a-z]){k}", n)), None)
    y = re.search(r"(20\d{2})", n)
    yy = int(y.group(1)) if y else None
    if yy is None:
        y2 = re.search(r"(?:[a-z_ ])(\d{2})(?:[_. ]|$)", n)
        yy = 2000 + int(y2.group(1)) if y2 and 16 <= int(y2.group(1)) <= 30 else None
    return yy, mm


def parse_pdf(path: Path) -> list[dict]:
    rows: list[dict] = []
    layouts: dict[int, list] = {}
    region = None
    with pdfplumber.open(path) as pdf:
        for pno, page in enumerate(pdf.pages):
            prev_bottom = 0
            for tbl in page.find_tables():
                x0, top, x1, bottom = tbl.bbox
                try:
                    above = page.crop((0, prev_bottom, page.width, max(top, prev_bottom + 1))).extract_text() or ""
                except ValueError:
                    above = ""
                prev_bottom = bottom
                ms = list(REGION_RE.finditer(above))
                if ms:
                    region = REGION_WORD.get(re.sub(r"[\s-]+", "", ms[-1].group(1).lower()))
                table = [[clean(c) for c in r] for r in tbl.extract()]
                layout = layouts.get(len(table[0])) if table else None
                i = 0
                while i < len(table):
                    cells = table[i]
                    joined = " ".join(cells)
                    if is_header(cells):
                        sub = table[i + 1] if i + 1 < len(table) and is_subheader(table[i + 1]) else None
                        layout = build_layout(cells, sub)
                        layouts[len(cells)] = layout
                        i += 2 if sub else 1
                        continue
                    if is_subheader(cells):
                        i += 1
                        continue
                    m = REGION_RE.search(joined)
                    if m and not re.match(r"^\d+\.?$", cells[0]) and len([c for c in cells if c]) <= 2:
                        region = REGION_WORD.get(re.sub(r"[\s-]+", "", m.group(1).lower()))
                        i += 1
                        continue
                    if layout is None or len(cells) != len(layout):
                        i += 1
                        continue
                    rec = {k: v for k, v in zip(layout, cells) if k}
                    if re.match(r"^\d+\.?$", cells[0] or ""):
                        rec["_page"] = pno + 1
                        rec["_region_ctx"] = region
                        rows.append(rec)
                    elif rows and rows[-1].get("_page") in (pno, pno + 1) and any(cells[1:]):
                        last = rows[-1]  # continuation of the previous event across a page/row break
                        for k in ("elements_tripped", "details", "area", "owner"):
                            if rec.get(k):
                                last[k] = (last.get(k, "") + " " + rec[k]).strip()
                    i += 1
    out = []
    yy, mm = file_period(path.name)
    for r in rows:
        start = to_ts(r.get("start_date"), r.get("start_time")) if r.get("start_date") else parse_dt(r.get("start_dt"))
        if start is None and r.get("start_dt"):
            start = parse_dt(r.get("start_dt"))
        restore = to_ts(r.get("restore_date"), r.get("restore_time")) if r.get("restore_date") else parse_dt(r.get("restore_dt"))
        if restore is None and r.get("restore_dt"):
            restore = parse_dt(r.get("restore_dt"))
        reg_raw = (r.get("region") or "").upper().replace(" ", "")
        reg = reg_raw if reg_raw in REGION_CODES else REGION_WORD.get(re.sub(r"region", "", reg_raw.lower()))
        cat_raw = r.get("category") or ""
        out.append({
            "source_file": path.name, "source_page": r["_page"], "file_year": yy, "file_month": mm,
            "sl": int(re.sub(r"\D", "", r.get("sl", "0")) or 0),
            "region": reg or r.get("_region_ctx"), "region_source": "column" if reg else ("heading" if r.get("_region_ctx") else None),
            "category": category(cat_raw), "category_raw": cat_raw,
            "area": r.get("area"), "owner_agency": r.get("owner"),
            "start": start, "restore": restore, "duration": r.get("duration"),
            "gen_loss_mw": num(r.get("gen_loss_mw")), "load_loss_mw": num(r.get("load_loss_mw")),
            "gen_loss_pct": num(r.get("gen_loss_pct")), "load_loss_pct": num(r.get("load_loss_pct")),
            "antecedent_gen_mw": num(r.get("antecedent_gen_mw")), "antecedent_load_mw": num(r.get("antecedent_load_mw")),
            "energy_unserved_mu": num(r.get("energy_unserved_mu")),
            "details": r.get("details"), "elements_tripped": r.get("elements_tripped"),
            "layout": "legacy" if ("region" in r or "start_date" in r) else "current",
        })
    return out


def region_from_area(df: pd.DataFrame) -> pd.DataFrame:
    sl = pd.read_csv(ROOT / "data" / "seed" / "sldcs.csv")
    m = {s.lower(): r for s, r in zip(sl.state_ut, sl.rldc) if isinstance(r, str)}
    m.update({k.lower(): m.get(v.lower()) for k, v in STATE_FIX.items() if m.get(v.lower())})
    m.update({"dadra and nagar haveli and daman and diu": "WRLDC", "dnhddpdcl": "WRLDC", "dvc": "ERLDC"})
    code = {"NRLDC": "NR", "WRLDC": "WR", "SRLDC": "SR", "ERLDC": "ER", "NERLDC": "NER"}

    def guess(area):
        if not isinstance(area, str):
            return None
        a = area.lower()
        for k, v in sorted(m.items(), key=lambda kv: -len(kv[0])):
            if k in a:
                return code.get(v)
        return None
    need = df.region.isna()
    g = df.loc[need, "area"].map(guess)
    df.loc[need, "region"] = g
    df.loc[need & g.reindex(df.index).notna(), "region_source"] = "area_state"
    return df


def parse_dir(src: Path) -> tuple[pd.DataFrame, list]:
    pdfs = sorted(src.glob("*.pdf")) if src.is_dir() else [src]
    all_rows, failures = [], []
    for p in pdfs:
        try:
            r = parse_pdf(p)
            all_rows += r
            if not r:
                failures.append((p.name, "0 rows"))
        except Exception as e:  # keep going; report at the end
            failures.append((p.name, f"{type(e).__name__}: {e}"))
    df = pd.DataFrame(all_rows)
    if len(df):
        df = region_from_area(df)
    return df, failures


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("src")
    ap.add_argument("--out", default="data/interim/grid_events.parquet")
    a = ap.parse_args()
    df, failures = parse_dir(Path(a.src))
    Path(a.out).parent.mkdir(parents=True, exist_ok=True)
    df.to_parquet(a.out, index=False)
    print(f"events={len(df)} failures={len(failures)}")
    if len(df):
        print("by category:", df.category.value_counts(dropna=False).to_dict())
        print("by region:", df.region.value_counts(dropna=False).to_dict())
        print("date range:", df.start.min(), "->", df.start.max())
        print("start parsed: %.1f%%" % (100 * df.start.notna().mean()))
    for f in failures:
        print("  no rows:", f)


if __name__ == "__main__":
    main()
