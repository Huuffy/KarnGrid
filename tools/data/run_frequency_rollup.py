"""Run extract_frequency_trace.py over all downloaded frequency PDFs in N parallel worker processes.

Days before --rollup-before keep only daily stats + 15-min rollups (their PDFs are deleted after the
daily stats are captured); later days also keep the raw 10 s trace. Re-runnable: deleted PDFs are
simply no longer present, and outputs are overwritten per day.

Usage: .venv/Scripts/python -I tools/data/run_frequency_rollup.py [--workers 4] [--rollup-before 2025-11-01]
"""
import argparse
import subprocess
import sys
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
PDF_DIR = ROOT / "data/raw/grid_india/frequency_pdf"
LOG_DIR = ROOT / "data/interim/_logs_frequency"


BATCH = 40  # keeps each command line well under the Windows 32k-character limit


def run_chunk(i: int, files: list[Path], rollup_before: str) -> tuple[int, int, str]:
    log = LOG_DIR / f"chunk_{i}.log"
    rc = 0
    with log.open("w", encoding="utf-8") as fh:
        for b in range(0, len(files), BATCH):
            cmd = [sys.executable, "-I", "-W", "ignore", str(ROOT / "tools/data/extract_frequency_trace.py"),
                   *map(str, files[b:b + BATCH]), "--out", str(ROOT / "data/interim/frequency"),
                   "--rollup-before", rollup_before, "--delete-rolled-pdfs"]
            rc |= subprocess.run(cmd, stdout=fh, stderr=subprocess.STDOUT, cwd=ROOT,
                                 env={"PYTHONIOENCODING": "utf-8", "SYSTEMROOT": "C:\\Windows"}).returncode
            fh.flush()
    lines = log.read_text(encoding="utf-8").strip().splitlines()
    fails = sum(1 for ln in lines if ln.startswith("FAIL"))
    return i, rc, f"{sum(1 for ln in lines if ln.startswith('ok'))} ok, {fails} FAIL"


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--workers", type=int, default=4)
    ap.add_argument("--rollup-before", default="2025-11-01")
    a = ap.parse_args()
    LOG_DIR.mkdir(parents=True, exist_ok=True)
    pdfs = sorted(PDF_DIR.glob("*.pdf"))
    chunks = [pdfs[i::a.workers] for i in range(a.workers)]
    print(f"{len(pdfs)} PDFs across {a.workers} workers", flush=True)
    failed = 0
    with ThreadPoolExecutor(a.workers) as pool:
        for i, rc, last in pool.map(lambda x: run_chunk(x[0], x[1], a.rollup_before), enumerate(chunks)):
            print(f"chunk {i}: exit {rc} | {last}", flush=True)
            failed += rc != 0
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
