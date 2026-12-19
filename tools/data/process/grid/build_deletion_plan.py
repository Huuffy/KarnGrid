"""Collect every raw source consumed by the grid/geo/ops/weather/meters datasets -> data/processed/_deletion_plan_grid.json
and print a summary table (rows, bytes, compression ratio, validation, physical sort order check).

Usage: .venv/Scripts/python -I tools/data/process/grid/build_deletion_plan.py
Nothing is deleted. Raw deletion needs: dataset _validation.json pass + re-fetch command + manual confirmation.
"""
from __future__ import annotations

import datetime as dt
import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import _lake as L  # noqa: E402

DOMAINS = ["grid", "geo", "ops", "weather", "meters"]
# Raw files whose processed form lives in another group's datasets or whose processing is incomplete: never mark deletable here.
KEEP_REASON = {
    "data/raw/grid_india/frequency_pdf/": "frequency backfill pipeline not finished (PIPELINE_DONE missing); PDFs for >= 2025-11 are retained by design",
    "data/raw/osm/": "OSM PBF also feeds other extracts (transformers, re-extraction); 1.6 GB, re-fetchable",
}


def main() -> None:
    con = L.connect()
    raw: dict[str, dict] = {}
    table = []
    for dom in DOMAINS:
        for man in sorted((L.PROCESSED / dom).glob("*/_manifest.json")):
            d = man.parent
            m = json.loads(man.read_text())
            v = json.loads((d / "_validation.json").read_text()) if (d / "_validation.json").exists() else {"pass": None}
            sch = json.loads((d / "_schema.json").read_text())
            key = sch.get("sort_key", [None])[0]
            unsorted = None
            if key:
                unsorted = 0
                for f in sorted(d.rglob("*.parquet")):
                    unsorted += con.execute(f"""SELECT count(*) FROM (SELECT "{key}" k, lag("{key}") OVER (ORDER BY file_row_number) p
                                               FROM read_parquet('{f.as_posix()}', file_row_number=true)) WHERE k < p""").fetchall()[0][0]
            table.append({"dataset": m["dataset"], "rows": m["rows_out"], "bytes": m["output_bytes"], "source_bytes": m["source_bytes"],
                          "ratio": m["compression_ratio_vs_source"], "validation_pass": v["pass"], "first_sort_key": key, "sort_violations": unsorted})
            for s in m["sources"]:
                if not s.get("is_raw"):
                    continue
                e = raw.setdefault(s["path"], {"path": s["path"], "bytes": s["bytes"], "sha256": s.get("sha256"), "refetchable": s["refetchable"],
                                               "refetch_command": s["refetch_command"], "licence": s.get("licence"), "used_by": [], "all_users_validated": True})
                e["used_by"].append(m["dataset"])
                e["all_users_validated"] &= bool(v["pass"])
    for e in raw.values():
        reason = next((r for k, r in KEEP_REASON.items() if e["path"].startswith(k)), None)
        e["deletable_after_user_confirmation"] = bool(e["all_users_validated"] and e["refetchable"] and e["refetch_command"] and not reason)
        e["keep_reason"] = reason
    files = sorted(raw.values(), key=lambda e: e["path"])
    plan = {"created_at": dt.datetime.now(dt.timezone.utc).isoformat(timespec="seconds"), "group": "grid/geo/ops/weather/meters",
            "rule": "Delete only after manual confirmation; every entry's datasets must pass _validation.json and have a re-fetch command.",
            "total_raw_bytes": sum(e["bytes"] for e in files), "deletable_bytes": sum(e["bytes"] for e in files if e["deletable_after_user_confirmation"]),
            "file_count": len(files), "datasets": table, "files": files}
    out = L.PROCESSED / "_deletion_plan_grid.json"
    out.write_text(json.dumps(plan, indent=1, default=str))
    print(f"{'dataset':45} {'rows':>12} {'MB':>8} {'src MB':>9} {'ratio':>7} valid sortviol")
    for t in table:
        print(f"{t['dataset'][15:]:45} {t['rows']:>12,} {t['bytes']/2**20:>8.1f} {t['source_bytes']/2**20:>9.1f} {str(t['ratio']):>7} {t['validation_pass']} {t['sort_violations']}")
    print(f"raw files={len(files)} total={plan['total_raw_bytes']/2**30:.2f} GiB deletable={plan['deletable_bytes']/2**30:.2f} GiB")


if __name__ == "__main__":
    main()
