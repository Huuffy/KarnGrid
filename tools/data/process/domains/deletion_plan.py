"""Build data/processed/_deletion_plan_domains.json for the four core-domain raw folders.
Nothing is deleted here: deletion happens only after manual confirmation."""
from __future__ import annotations

import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from _common import PROC, RAW, ROOT, dir_bytes, rel  # noqa: E402

# raw path -> (refetchable, refetch command, keep_reason or None)
PLAN = {
    "its_veremi_ext": (True, "VeReMi Extension subsets RandomSpeedOffset_1416 + DataReplaySybil_1416 (see README.md; GitHub josephkamel/VeReMi-Extension / Zenodo)", None),
    "its_car_hacking": (True, "kaggle datasets download (slug in dataset-metadata.json) -p data/raw/its_car_hacking --unzip", None),
    "its_anpr_indian_plates": (True, "kaggle datasets download -d kedarsai/indian-license-plates-with-labels -p data/raw/its_anpr_indian_plates --unzip",
                               "KEEP: images are referenced in place by data/processed/its/anpr_indian_plates (index only)"),
    "its_kaggle_traffic_violation": (True, "kaggle datasets download (slug in dataset-metadata.json) -p data/raw/its_kaggle_traffic_violation --unzip", None),
    "its_kaggle_traffic_prediction": (True, "kaggle datasets download -d fedesoriano/traffic-prediction-dataset -p data/raw/its_kaggle_traffic_prediction --unzip", None),
    "its_delhi_otd_kaggle": (True, "kaggle datasets download (slug in dataset-metadata.json) -p data/raw/its_delhi_otd_kaggle --unzip", None),
    "water_battledim": (True, "Zenodo 4017659 (BattLeDIM 2020)", None),
    "water_battledim/L-TOWN.inp": (True, "Zenodo 4017659", "KEEP (instruction): EPANET model; a copy also lives in data/processed/water/battledim_scada/"),
    "water_hai": (True, "git clone https://github.com/icsdataset/hai (hai-23.05)", None),
    "water_wadi": (False, "iTrust request-only; Kaggle mirror may disappear", None),
    "water_swat_full": (False, "iTrust request-only; Kaggle mirror may disappear", None),
    "sector_water/swat_kaggle/attack.csv": (False, "iTrust request-only; Kaggle mirror", None),
    "sector_water/BATADAL_dataset03.csv": (True, "https://www.batadal.net/data.html", None),
    "sector_water/BATADAL_dataset04.csv": (True, "https://www.batadal.net/data.html", None),
    "sector_water/BATADAL_test_dataset.zip": (True, "https://www.batadal.net/data.html", None),
    "water_quality_india": (True, "kaggle datasets download (India water quality) -p data/raw/water_quality_india", None),
    "water_smartmeter_zenodo": (True, "Zenodo (see info.json)", None),
    "ami_london_lcl": (True, "kaggle datasets download -d jeanmidev/smart-meters-in-london (blocks 0-1 + info + acorn)", None),
    "ami_dlms_pcaps": (True, "git clone https://github.com/htanwar922/wireshark-dlms ; https://github.com/bearxiong99/wireshark-dlms", None),
    "ami_dlms_secure_deploy_vut": (True, "see SOURCE.txt (Brno University of Technology dataset)", None),
    "ami_tender_msedcl_rfp": (True, "see SOURCE.txt (MSEDCL tender portal)", "KEEP (instruction): RFP PDF/text kept as-is"),
    "muni_csic2010": (True, "kaggle datasets download (slug in dataset-metadata.json) -p data/raw/muni_csic2010 --unzip", None),
    "muni_cicids2017_web": (True, "Kaggle CIC-IDS2017 parquet mirror (WebAttacks-Thursday-no-metadata.parquet)", None),
    "muni_cicddos2019": (True, "kaggle datasets download (slug in dataset-metadata.json) -p data/raw/muni_cicddos2019 --unzip", None),
    "muni_web_payloads": (True, "kaggle datasets download (slug in dataset-metadata.json) -p data/raw/muni_web_payloads --unzip", None),
    "muni_phiusiil": (True, "kaggle datasets download (slug in dataset-metadata.json) / UCI 967", None),
    "muni_malicious_urls": (True, "kaggle datasets download -d sid321axn/malicious-urls-dataset", None),
    "muni_phishtank": (False, "curl http://data.phishtank.com/data/online-valid.csv (live feed; this 2026-10-31 snapshot is not re-fetchable)", None),
    "muni_openphish": (False, "curl https://openphish.com/feed.txt (live feed; snapshot not re-fetchable)", None),
    "muni_cloudtrail_flaws": (True, "curl -O https://summitroute.com/downloads/flaws_cloudtrail_logs.tar", None),
    "muni_cloudtrail_invictus": (True, "git clone https://github.com/invictus-ir/aws_dataset", None),
}


def main():
    # map raw paths -> processed datasets via manifests
    used = {}
    for man in PROC.rglob("_manifest.json"):
        m = json.loads(man.read_text(encoding="utf-8"))
        if "domains" not in (m.get("transform") or ""):
            continue
        v = json.loads((man.parent / "_validation.json").read_text(encoding="utf-8"))
        for s in m["sources"]:
            used.setdefault(s["path"], []).append({"dataset": rel(man.parent), "validation_pass": v["pass"]})
    entries, total, deletable = [], 0, 0
    for k, (refetch_ok, cmd, keep) in PLAN.items():
        p = RAW / k
        if not p.exists():
            continue
        size = dir_bytes([p])
        key = rel(p)
        ds = [d for path, lst in used.items() if path == key or path.startswith(key + "/") for d in lst]
        # de-dup dataset list
        seen, dsl = set(), []
        for d in ds:
            if d["dataset"] not in seen:
                seen.add(d["dataset"]); dsl.append(d)
        all_pass = bool(dsl) and all(d["validation_pass"] for d in dsl)
        is_sub = "/" in k and not k.startswith("sector_water")
        entries.append({"raw_path": key, "bytes": size, "refetchable": refetch_ok, "refetch_command": cmd,
                        "processed_datasets": dsl, "all_validations_pass": all_pass, "keep": keep is not None, "keep_reason": keep,
                        "eligible_for_deletion_after_user_confirmation": all_pass and keep is None,
                        "note": "sub-path of a folder listed above" if is_sub else None})
        if not is_sub:
            total += size
            if all_pass and keep is None:
                deletable += size
    plan = {"scope": "core domains (ITS, water, AMI, municipal) – data/raw folders processed by tools/data/process/domains",
            "rule": "Delete ONLY after manual confirmation; never delete paths with keep=true.",
            "total_raw_bytes": total, "eligible_bytes": deletable, "entries": entries}
    (PROC / "_deletion_plan_domains.json").write_text(json.dumps(plan, indent=2), encoding="utf-8")
    print(f"total_raw_bytes={total} eligible={deletable} entries={len(entries)}")


if __name__ == "__main__":
    main()
