"""Parse the 15-minute 'TimeSeries' sheet of NLDC daily PSP .xls files.

Usage: .venv/Scripts/python -I tools/data/parse_psp_timeseries.py data/raw/grid_india/psp_xls --out data/interim/psp_15min.parquet
Columns (MW unless noted): frequency_hz, demand_met, storage_demand, nuclear, wind, solar, hydro, gas,
thermal, storage_gen, others, net_demand_met, total_generation, net_transnational.
"""
import argparse
import re
import subprocess
import warnings
from pathlib import Path

import pandas as pd

warnings.filterwarnings("ignore")

HEADER_MAP = [
    (r"^TIME", "time"), (r"FREQUENCY", "frequency_hz"), (r"^NET\s*DEMAND", "net_demand_met"),
    (r"^STORAGE\s*DEMAND", "storage_demand"), (r"^DEMAND\s*MET", "demand_met"), (r"NUCLEAR", "nuclear"),
    (r"WIND", "wind"), (r"SOLAR", "solar"), (r"HYDRO", "hydro"), (r"^GAS", "gas"), (r"THERMAL", "thermal"),
    (r"^STORAGE", "storage_gen"), (r"OTHERS", "others"), (r"TOTAL\s*GENERATION", "total_generation"),
    (r"TRANSNATION", "net_transnational"),
]


def norm(h: str) -> str | None:
    h = re.sub(r"[^A-Z&()\s]", " ", str(h).upper())
    h = re.sub(r"\s+", " ", h).strip()
    for pat, name in HEADER_MAP:
        if re.search(pat, h):
            return name
    return None


def parse(path: Path) -> pd.DataFrame:
    raw = pd.read_excel(path, sheet_name="TimeSeries", header=None)
    hdr_row = next(i for i in range(min(10, len(raw))) if str(raw.iat[i, 0]).strip().upper().startswith("TIME"))
    # Report date: first cell in the top rows that parses as a date (e.g. '01-Oct-2026').
    report_date = None
    for v in raw.iloc[:hdr_row].to_numpy().ravel():
        d = pd.to_datetime(str(v), format="%d-%b-%Y", errors="coerce")
        if pd.notna(d):
            report_date = d
            break
    cols = {j: norm(raw.iat[hdr_row, j]) for j in range(raw.shape[1])}
    body = raw.iloc[hdr_row + 1:]
    out = pd.DataFrame({name: body[j].to_numpy() for j, name in cols.items() if name})
    out = out[out["time"].astype(str).str.match(r"^\d{1,2}:\d{2}")]
    # PSP for date D is published on D+1; its time series is for the operating day D (= report date - 1).
    day = (report_date - pd.Timedelta(days=1)) if report_date is not None else None
    out["ts"] = pd.to_datetime(day.strftime("%Y-%m-%d") + " " + out["time"].astype(str).str.slice(0, 5)) if day is not None else pd.NaT
    for c in out.columns:
        if c not in ("time", "ts"):
            out[c] = pd.to_numeric(out[c], errors="coerce")
    out["source_file"] = path.name
    return out.drop(columns=["time"])


PDF_ROW = re.compile(r"^(\d{1,2}:\d{2})\s+([\d.\s-]+)$")
# Column order of the PSP PDF time-series table. Storage is blank in these reports; "others" is
# sometimes printed on the row (12 numbers) and sometimes wrapped onto a separate line (11 numbers).
PDF_COLS_11 = ["frequency_hz", "demand_met", "nuclear", "wind", "solar", "hydro", "gas", "thermal",
               "net_demand_met", "total_generation", "net_transnational"]
PDF_COLS_12 = PDF_COLS_11[:8] + ["others"] + PDF_COLS_11[8:]


def parse_pdf(path: Path) -> pd.DataFrame:
    """Fallback for days published only as PDF (e.g. 10.11.25). Filename DD.MM.YY is the operating day."""
    exe = "C:/Program Files/Git/mingw64/bin/pdftotext.exe"
    text = subprocess.run([exe if Path(exe).exists() else "pdftotext", "-layout", str(path), "-"],
                          capture_output=True, text=True, encoding="utf-8", errors="replace").stdout
    day = pd.to_datetime(path.name[:8], format="%d.%m.%y")
    rows = []
    in_table = False
    for line in text.splitlines():
        if "ALL INDIA GRID FREQUENCY, GENERATION" in line:
            in_table = True
            continue
        m = PDF_ROW.match(line.strip()) if in_table else None
        if m:
            nums = [float(x) for x in m.group(2).split()]
            cols = {11: PDF_COLS_11, 12: PDF_COLS_12}.get(len(nums))
            if cols is None:
                raise ValueError(f"unexpected PDF row width {len(nums)} at {m.group(1)}")
            hh, mm = m.group(1).split(":")
            rows.append({"ts": pd.Timestamp(f"{day:%Y-%m-%d} {int(hh):02d}:{mm}"), **dict(zip(cols, nums))})
    if len(rows) < 90:
        raise ValueError(f"only {len(rows)} time-series rows found in PDF")
    out = pd.DataFrame(rows)
    out["source_file"] = path.name
    return out


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("src")
    ap.add_argument("--gapfill", default="data/raw/grid_india/psp_xls_gapfill",
                    help="folder with PDF-only PSP reports for days lacking an .xls")
    ap.add_argument("--out", default="data/interim/psp_15min.parquet")
    a = ap.parse_args()
    src = Path(a.src)
    files = sorted(src.glob("*.xls")) if src.is_dir() else [src]
    frames, failures = [], []
    for f in files:
        try:
            frames.append(parse(f))
        except Exception as e:
            failures.append((f.name, f"{type(e).__name__}: {e}"))
    covered = {d for fr in frames for d in fr.ts.dt.date.unique()}
    for f in sorted(Path(a.gapfill).glob("*_NLDC_PSP*.pdf")) if Path(a.gapfill).exists() else []:
        try:
            fr = parse_pdf(f)
            if fr.ts.dt.date.iloc[0] not in covered:
                frames.append(fr)
        except Exception as e:
            failures.append((f.name, f"{type(e).__name__}: {e}"))
    df = pd.concat(frames, ignore_index=True) if frames else pd.DataFrame()
    if len(df):
        # Revised re-publications of the same day are identical; keep one row per timestamp.
        before = len(df)
        df = df.sort_values(["ts", "source_file"]).drop_duplicates(subset=["ts"], keep="last").reset_index(drop=True)
        print(f"deduped revisions: {before - len(df)} rows")
        # Sensor dropouts (e.g. 0.0 Hz) are physically impossible: null them and flag the row.
        bad = ~df["frequency_hz"].between(45, 55)
        df["quality"] = "ok"
        df.loc[bad, "quality"] = "freq_dropout"
        df.loc[bad, "frequency_hz"] = pd.NA
        print(f"frequency dropouts nulled: {int(bad.sum())}")
        counts = df.groupby(df.ts.dt.date).size()
        short = counts[counts != 96]
        if len(short):
            print("days with != 96 slots:", short.to_dict())
    Path(a.out).parent.mkdir(parents=True, exist_ok=True)
    df.to_parquet(a.out, index=False)
    print(f"files={len(files)} rows={len(df)} failures={len(failures)}")
    if len(df):
        print("range:", df.ts.min(), "->", df.ts.max(), "| days:", df.ts.dt.date.nunique())
        print(df.describe().T[["mean", "min", "max"]].round(2).to_string())
    for f in failures[:10]:
        print("  FAIL", f)


if __name__ == "__main__":
    main()
