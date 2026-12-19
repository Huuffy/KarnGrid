"""Gap-fill daily frequency stats for days whose NLDC frequency-profile PDF is missing at source.

Grid-India lists these PDFs but serves HTTP 404 for them (checked 31 Oct 2026):
  * 30.12.24: frequency PDF 404 and the next-day PSP (.xls and .pdf) 404 -> recorded as missing.
  * 31.12.24: frequency PDF 404 -> stats recovered from PSP 01.01.25 sheet MOP_E section
    "B. Frequency Profile (%)" (All India row).

Usage: .venv/Scripts/python -I tools/data/gapfill_frequency.py [--out data/interim/frequency_daily]
"""
import argparse
from pathlib import Path

import pandas as pd

ROOT = Path(__file__).resolve().parents[2]
PSP_FILE = ROOT / "data/raw/grid_india/psp_xls_gapfill/01.01.25_NLDC_PSP.xls"
# PSP column header -> name used by extract_frequency_trace.parse_printed()
PSP_COLS = {"FVI": "fvi", "< 49.7": "pct_lt_49p7", "49.7 - 49.8": "pct_49p7_to_49p8",
            "49.8 - 49.9": "pct_49p8_to_49p9", "< 49.9": "pct_lt_49p90",
            "49.9 - 50.05": "pct_49p90_to_50p05", "> 50.05": "pct_gt_50p05"}


def psp_profile(path: Path) -> dict:
    sheet = pd.read_excel(path, "MOP_E", header=None, engine="xlrd")
    hdr = next(i for i, v in sheet[0].items() if str(v).strip() == "Region")
    header = [str(v).strip() for v in sheet.iloc[hdr]]
    row = next(r for _, r in sheet.iloc[hdr + 1:].iterrows() if str(r[0]).strip() == "All India")
    return {PSP_COLS[h]: float(row[j]) for j, h in enumerate(header) if h in PSP_COLS}


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--out", default=str(ROOT / "data/interim/frequency_daily"))
    out = Path(ap.parse_args().out)
    out.mkdir(parents=True, exist_ok=True)
    rows = [
        {"date": "2024-12-30", "source_pdf": None,
         "trace_status": "missing at source: frequency PDF and next-day PSP return HTTP 404"},
        {"date": "2024-12-31", "source_pdf": "01.01.25_NLDC_PSP.xls (MOP_E B. Frequency Profile)",
         "trace_status": "no trace: frequency PDF 404 at source; stats from PSP", **psp_profile(PSP_FILE)},
    ]
    for r in rows:
        pd.DataFrame([r]).to_parquet(out / f"{r['date']}.parquet", index=False)
        print(r)


if __name__ == "__main__":
    main()
