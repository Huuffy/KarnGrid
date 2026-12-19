"""Write data/processed/_deletion_plan_ml.json (raw paths of the ICS/IoT/sector ML group) and print a summary table.

Nothing is deleted here. Raw deletion happens only after manual confirmation.
Usage: .venv\\Scripts\\python -I tools\\data\\process\\ml\\deletion_plan.py
"""
from __future__ import annotations

import datetime as dt
import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from _common import PROC, ROOT, file_bytes, label_map  # noqa: E402

# label-map key -> processed task folder(s)
TASKS = {"ics_iec104": ["ics_iec104"], "ics_dnp3": ["ics_dnp3"], "ics_msu": ["ics_msu"], "iot_edge": ["iot_edge"],
         "iot_ton": ["iot_ton"], "telecom_5g": ["telecom_5g"], "iot_xiiotid": ["iot_xiiotid"], "iot_wustl": ["iot_wustl"],
         "iot_ciciot2023": ["iot_ciciot2023"], "iot_nbaiot": ["iot_nbaiot"], "iot_iot23": ["iot_iot23"],
         "iot_mqtt": ["iot_mqtt"], "iot_diad": ["iot_diad"], "cloud_beth": ["cloud_beth"],
         "iomt_wustl_ehms": ["iomt_wustl_ehms"], "iomt_ecu_ioht": ["iomt_ecu_ioht"], "can_ciciov": ["can_ciciov"],
         "transformer_rul": ["transformer_rul"], "transformer_hi": ["transformer_hi"], "line_fault": ["line_fault"],
         "dt_failure": ["dt_failure"], "ami_theft_sgcc": ["ami_theft_sgcc"]}
INTERIM_DERIVED = {"ics_iec104": "data/interim/ics_iec104", "ics_dnp3": "data/interim/ics_dnp3", "ics_msu": "data/interim/ics_msu"}
NOT_CONVERTED = {
    "ics_dnp3": "DNP3-parser flows (6 timeouts) and 156 PCAPs are inside dnp3.7z and were not converted.",
    "iot_mqtt": "Data/CSV/*.csv (full attack packet captures) not converted.",
    "cloud_beth": "per-host labelled_2021may-*.csv logs and *-dns.csv not converted (provided train/val/test used).",
    "ami_theft_sgcc": "datasetsmall.csv (subset) not converted.",
}


def main():
    lm = label_map()["datasets"]
    entries, rows, total = [], [], 0
    for key, tasks in TASKS.items():
        meta = lm[key]
        outs = []
        for t in tasks:
            for d in sorted((PROC / t).iterdir()):
                v = json.loads((d / "_validation.json").read_text(encoding="utf-8"))
                outs.append((d, v))
        all_pass = all(v["pass"] for _, v in outs)
        for rp in meta["raw_paths"]:
            p = ROOT / rp
            size = file_bytes([p])
            total += size
            ref = meta.get("refetch", {})
            entries.append({
                "raw_path": rp, "bytes": size, "dataset_key": key,
                "refetchable": True, "refetch_type": ref.get("type"),
                "refetch_cmd": ref.get("cmd"), "refetch_verified": ref.get("verified", True),
                "refetch_alt": ref.get("alt") or ref.get("url"),
                "processed_outputs": [d.relative_to(ROOT).as_posix() for d, _ in outs],
                "validation_pass": all_pass,
                "safe_to_delete_after_user_confirms": all_pass,
                "not_converted_note": NOT_CONVERTED.get(key),
                "interim_derived": INTERIM_DERIVED.get(key),
                "interim_bytes": file_bytes([ROOT / INTERIM_DERIVED[key]]) if key in INTERIM_DERIVED else 0,
            })
        for d, v in outs:
            mt = v["metrics"]
            sd = mt.get("split_distribution", {})
            rows.append((d.relative_to(PROC).as_posix(), mt.get("staged_rows", mt.get("source_rows")),
                         mt.get("rows_after_dedupe", mt.get("rows_out")), mt.get("dedupe_ratio"),
                         len(mt.get("label_distribution", {})) or "-", sd.get("train", "-"),
                         (sd.get("test", 0) + sd.get("replay", 0)) or "-", sd.get("replay", "-"),
                         round(mt["parquet_bytes"] / 1e6, 2), mt["compression_ratio_vs_source"], v["pass"]))
    interim_total = sum(e["interim_bytes"] for e in entries)
    plan = {"created_at": dt.datetime.now(dt.timezone.utc).isoformat(timespec="seconds"),
            "group": "ICS/IoT/sector ML training sets", "status": "PLAN ONLY – nothing deleted; delete only after user confirms",
            "total_raw_bytes": total, "total_interim_derived_bytes": interim_total,
            "note": "Kaggle commands need KAGGLE_API_TOKEN passed per command (never written to disk). "
                    "interim_derived folders are unpacked copies of the raw 7z archives and can be deleted with them.",
            "entries": entries}
    out = ROOT / "data/processed/_deletion_plan_ml.json"
    out.write_text(json.dumps(plan, indent=2, ensure_ascii=False), encoding="utf-8")
    print(f"{'dataset':45} {'staged':>9} {'dedup':>9} {'dup%':>6} {'cls':>4} {'train':>8} {'test+rp':>8} {'replay':>7} {'MB':>7} {'x':>6} pass")
    for r in rows:
        print(f"{r[0]:45} {r[1]:>9} {r[2]:>9} {100 * (r[3] or 0):>6.1f} {r[4]:>4} {r[5]:>8} {r[6]:>8} {r[7]:>7} {r[8]:>7} {r[9]:>6} {r[10]}")
    print(f"raw bytes in plan: {total} ({total / 1e9:.2f} GB); interim derived: {interim_total / 1e9:.2f} GB -> {out}")


if __name__ == "__main__":
    main()
