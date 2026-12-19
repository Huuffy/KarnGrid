"""Rebuild the 10-second all-India frequency trace from an NLDC daily frequency-profile PDF.

The chart in each PDF (from ~2022) is a vector polyline of 8,640 points (one per 10 s).
Y is calibrated with a least-squares fit on the printed Hz axis labels (49.40 ... 50.30).

Usage:
  .venv/Scripts/python -I tools/data/extract_frequency_trace.py <pdf> [<pdf> ...] --out data/interim/frequency
      [--rollup-before YYYY-MM-DD] [--delete-rolled-pdfs]

Per day it always writes:
  * the full printed NLDC statistics row  -> <out>/../frequency_daily/<date>.parquet
  * a 15-minute rollup (mean/min/max/sd, % in IEGC band) -> <out>/../frequency_15min/<date>.parquet
and, only for days on/after --rollup-before, the raw 10 s trace -> <out>/freq_<date>.parquet.
With --delete-rolled-pdfs, source PDFs of rolled-up days are deleted after a successful extract.
"""
import argparse
import re
import sys
from datetime import datetime, timedelta
from pathlib import Path

import numpy as np
import pandas as pd
import pdfplumber

HZ_LABEL = re.compile(r"^(49|50)\.\d{2}$")
DATE_RE = re.compile(r"Frequency profile for (\d{2}-[A-Za-z]{3}-\d{4})")
FILENAME_DATE_RE = re.compile(r"(\d{2}\.\d{2}\.\d{2})\.pdf$", re.I)
POINTS_PER_DAY = 8640


def axis_fit(page) -> tuple[float, float, float]:
    """Return (slope, intercept, label_x) mapping PDF y (top-down) -> Hz using left-axis labels."""
    labels = [w for w in page.extract_words() if HZ_LABEL.match(w["text"])]
    # The y-axis is the densest vertical column of Hz labels; stats-table numbers sit elsewhere.
    bins: dict[int, list] = {}
    for w in labels:
        bins.setdefault(int(w["x0"] // 12), []).append(w)
    axis = max(bins.values(), key=len) if bins else []
    if len(axis) < 4:
        raise ValueError("Hz axis labels not found")
    col = float(np.median([w["x0"] for w in axis]))
    y = np.array([(w["top"] + w["bottom"]) / 2 for w in axis])
    hz = np.array([float(w["text"]) for w in axis])
    slope, intercept = np.polyfit(y, hz, 1)
    return slope, intercept, col


BAND_HEADER = re.compile(r"(<49\.7\s+<49\.90.*?49\.90-49\.95)\s*\n([\d.\s]+)\n", re.S)


def _hms_to_hours(s: str) -> float | None:
    m = re.match(r"(\d+):(\d{2}):(\d{2})", s)
    return int(m.group(1)) + int(m.group(2)) / 60 + int(m.group(3)) / 3600 if m else None


def parse_printed(text: str) -> dict:
    """All statistics NLDC prints on the daily profile page."""
    out: dict = {}
    m = BAND_HEADER.search(text)
    if m:
        heads, vals = m.group(1).split(), m.group(2).split()
        if len(heads) == len(vals):
            for h, v in zip(heads, vals):
                key = "pct_" + h.replace("<", "lt_").replace(">", "gt_").replace("-", "_to_").replace(".", "p")
                out[key] = float(v)
    pats = {
        "avg_hz": r"Average\s+Frequency\s*:\s*(\d{2}\.\d+)",
        "fvi": r"Frequency\s+Variation\s+Index\s*:\s*(\d+\.\d+)",
        "sd_hz": r"Standard\s+Deviation\s*:\s*(\d+\.\d+)",
        "mileage": r"Mileage:\s*(\d+\.?\d*)",
        "fdi": r"FDI:\s*(\d+\.?\d*)",
        "excursions_above_50_03": r"above\s+50\.03\s+Hz\s+(\d+)",
        "excursions_below_49_97": r"below\s+49\.97\s+Hz\s+(\d+)",
        "excursions_above_50_00": r"above\s+50\.00\s+Hz\s+(\d+)",
        "excursions_below_50_00": r"below\s+50\.00\s+Hz\s+(\d+)",
    }
    for k, p in pats.items():
        mm = re.search(p, text, re.I)
        if mm:
            out[k] = float(mm.group(1))
    mx = re.findall(r"Max\s+(\d{2}\.\d+)\s+(\d{1,2}:\d{2}:\d{2})", text)
    mn = re.findall(r"Min\s+(\d{2}\.\d+)\s+(\d{1,2}:\d{2}:\d{2})", text)
    if mx:
        out["max_inst_hz"], out["max_inst_time"] = float(mx[0][0]), mx[0][1]
        if len(mx) > 1:
            out["max_15min_hz"], out["max_15min_time"] = float(mx[1][0]), mx[1][1]
    if mn:
        out["min_inst_hz"], out["min_inst_time"] = float(mn[0][0]), mn[0][1]
        if len(mn) > 1:
            out["min_15min_hz"], out["min_15min_time"] = float(mn[1][0]), mn[1][1]
    hrs = re.search(r"outside\s+49\.9-\s*(\d+:\d{2}:\d{2})", text, re.S)
    if hrs:
        out["hours_outside_49_9_50_05"] = _hms_to_hours(hrs.group(1))
    src = re.search(r"Source\s*:\s*([A-Za-z]+)\s+10\s*Sec", text)
    if src:
        out["measurement_source"] = src.group(1).upper()
    return out


def rollup_15min(df: pd.DataFrame) -> pd.DataFrame:
    g = df.set_index("ts")["hz"].resample("15min")
    r = pd.DataFrame({"mean_hz": g.mean(), "min_hz": g.min(), "max_hz": g.max(), "sd_hz": g.std()})
    inband = df.set_index("ts")["hz"].between(49.90, 50.05).resample("15min").mean() * 100
    r["pct_in_iegc_band"] = inband
    return r.round(4).reset_index()


MAX_AVG_ERR_HZ = 0.01  # reject a reconstructed trace whose mean disagrees with NLDC's printed average


def extract(pdf_path: Path) -> tuple[pd.DataFrame | None, dict]:
    """Return (10 s trace or None, info). Printed daily stats are always returned when the page parses;
    the trace is None when no complete curve exists (data gaps split it) or it fails the printed-avg check."""
    with pdfplumber.open(pdf_path) as pdf:
        page = pdf.pages[0]
        text = page.extract_text() or ""
        m = DATE_RE.search(text)
        if m:
            day = datetime.strptime(m.group(1), "%d-%b-%Y")
        else:
            # Some sheets' title text merges with neighbouring cells in pdfplumber; the Grid-India
            # file name ("Frequency DD.MM.YY.pdf") is the authoritative date then.
            fm = FILENAME_DATE_RE.search(pdf_path.name)
            if not fm:
                raise ValueError("date not found")
            day = datetime.strptime(fm.group(1), "%d.%m.%y")
        printed = parse_printed(text)
        info = {"date": day.date().isoformat(), "printed": printed, "derived": {}, "trace": None}
        candidates = [c for c in page.curves if len(c["pts"]) == POINTS_PER_DAY]
        if not candidates:
            info["trace"] = "no complete 8640-point curve (gap day or pre-2022 layout)"
            return None, info
        try:
            slope, intercept, _ = axis_fit(page)
        except ValueError as e:
            info["trace"] = str(e)
            return None, info
        target = printed.get("avg_hz")
        best = None
        for c in candidates:
            pts = np.array(c["pts"], dtype=float)
            hz = slope * pts[:, 1] + intercept  # pdfplumber pts are (x, top), top-down
            if not np.mean((hz > 49.0) & (hz < 50.6)) > 0.95:
                continue
            # Prefer the curve whose mean matches NLDC's printed daily average.
            score = abs(float(hz.mean()) - target) if target else -float(np.ptp(pts[:, 0]))
            if best is None or score < best[0]:
                best = (score, pts, hz)
        if best is None:
            info["trace"] = "no plausible curve"
            return None, info
        _, pts, hz = best
        hz = hz[np.argsort(pts[:, 0])]
    ts = [day + timedelta(seconds=10 * i) for i in range(POINTS_PER_DAY)]
    df = pd.DataFrame({"ts": pd.to_datetime(ts), "hz": np.round(hz, 4)})
    df["ts"] = df["ts"].dt.tz_localize("Asia/Kolkata")
    info["derived"] = {"avg": round(float(df.hz.mean()), 3), "max": round(float(df.hz.max()), 3),
                       "min": round(float(df.hz.min()), 3), "sd": round(float(df.hz.std()), 4),
                       "pct_in_iegc_band": round(float(((df.hz >= 49.90) & (df.hz <= 50.05)).mean() * 100), 2)}
    if target and abs(info["derived"]["avg"] - target) > MAX_AVG_ERR_HZ:
        info["trace"] = f"rejected: derived avg {info['derived']['avg']} vs printed {target}"
        return None, info
    info["trace"] = "ok"
    return df, info


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("pdfs", nargs="+")
    ap.add_argument("--out", default="data/interim/frequency")
    ap.add_argument("--rollup-before", default=None, help="YYYY-MM-DD; older days keep only daily stats + 15-min rollup")
    ap.add_argument("--delete-rolled-pdfs", action="store_true")
    a = ap.parse_args()
    out = Path(a.out)
    daily_dir, q15_dir = out.parent / "frequency_daily", out.parent / "frequency_15min"
    for d in (out, daily_dir, q15_dir):
        d.mkdir(parents=True, exist_ok=True)
    cutoff = pd.Timestamp(a.rollup_before).date() if a.rollup_before else None
    failures = rolled = no_trace = 0
    for p in map(Path, a.pdfs):
        try:
            df, info = extract(p)
        except Exception as e:
            failures += 1
            print(f"FAIL {p.name}: {e}")
            continue
        day = pd.Timestamp(info["date"]).date()
        row = {"date": info["date"], "source_pdf": p.name, "trace_status": info["trace"], **info["printed"],
               **{f"derived_{k}": v for k, v in info["derived"].items()}}
        pd.DataFrame([row]).to_parquet(daily_dir / f"{info['date']}.parquet", index=False)
        keep_raw = cutoff is None or day >= cutoff
        if df is not None:
            rollup_15min(df).to_parquet(q15_dir / f"{info['date']}.parquet", index=False)
            if keep_raw:
                df.to_parquet(out / f"freq_{info['date']}.parquet", index=False)
        else:
            no_trace += 1
        if not keep_raw:
            rolled += 1
            (out / f"freq_{info['date']}.parquet").unlink(missing_ok=True)
            if a.delete_rolled_pdfs and info["printed"].get("avg_hz") is not None:
                p.unlink()  # only once the daily stats are safely captured
        pr, dv = info["printed"], info["derived"]
        print(f"ok   {info['date']} trace={info['trace']} raw={'yes' if keep_raw and df is not None else 'no'} "
              f"avg {pr.get('avg_hz')}/{dv.get('avg')} sd {pr.get('sd_hz')}/{dv.get('sd')} src {pr.get('measurement_source')}")
    print(f"done: failures={failures} no_trace={no_trace} rolled_up={rolled}")
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main())
