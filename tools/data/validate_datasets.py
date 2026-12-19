"""Unpack and profile the non-OSM datasets; writes data/interim/validation.json.

Usage: .venv/Scripts/python -I tools/data/validate_datasets.py [section ...]
Sections: ics, excel, vuln, csaf, grid. No args = all.
"""
import gzip
import json
import sys
from collections import Counter
from pathlib import Path

import pandas as pd
import py7zr

ROOT = Path(__file__).resolve().parents[2]
RAW = ROOT / "data" / "raw"
INTERIM = ROOT / "data" / "interim"
GRID_VENDORS = ("siemens", "hitachi", "abb", "schneider", "general electric", "ge vernova", "ge ",
                "schweitzer", "sel ", "honeywell", "emerson", "rockwell", "yokogawa", "mitsubishi")


def unpack(archive: Path, dest: Path) -> list[str]:
    if not dest.exists() or not any(dest.rglob("*")):
        dest.mkdir(parents=True, exist_ok=True)
        with py7zr.SevenZipFile(archive) as z:
            z.extractall(dest)
    return sorted(str(p.relative_to(dest)) for p in dest.rglob("*") if p.is_file())


def profile_csv(path: Path, label_hint=("label", "Label", "marker", "class", "Class")) -> dict:
    df = pd.read_csv(path, low_memory=False)
    label = next((c for c in df.columns if c.strip() in label_hint), None)
    return {
        "file": path.name, "rows": len(df), "cols": len(df.columns),
        "columns_head": [c.strip() for c in df.columns[:12]],
        "label_col": label,
        "labels": df[label].value_counts().head(20).to_dict() if label else None,
        "null_cells_pct": round(float(df.isna().mean().mean() * 100), 3),
    }


def ics() -> dict:
    out = {}
    # IEC-104 balanced train/test
    files = unpack(RAW / "ics_iec104" / "balanced.7z", INTERIM / "ics_iec104")
    csvs = [INTERIM / "ics_iec104" / f for f in files if f.lower().endswith(".csv")]
    out["iec104"] = {"files": len(files), "csv_files": len(csvs),
                     "profiles": [profile_csv(p) for p in csvs[:6]]}
    # DNP3: many CSVs; profile a sample per timeout folder
    files = unpack(RAW / "ics_dnp3" / "dnp3.7z", INTERIM / "ics_dnp3")
    csvs = [INTERIM / "ics_dnp3" / f for f in files if f.lower().endswith(".csv")]
    out["dnp3"] = {"files": len(files), "csv_files": len(csvs), "pcap_files": sum(f.lower().endswith(".pcap") for f in files),
                   "dirs": sorted({str(Path(f).parent) for f in files})[:20],
                   "profiles": [profile_csv(p) for p in csvs[:3]]}
    # MSU power system (ARFF/CSV inside)
    msu = {}
    for name in ("binaryAllNaturalPlusNormalVsAttacks", "triple", "multiclass"):
        files = unpack(RAW / "ics_msu" / f"{name}.7z", INTERIM / "ics_msu" / name)
        csvs = [INTERIM / "ics_msu" / name / f for f in files if f.lower().endswith(".csv")]
        total = 0
        labels: Counter = Counter()
        for p in csvs:
            df = pd.read_csv(p, low_memory=False)
            total += len(df)
            if "marker" in df.columns:
                labels.update(df["marker"].astype(str))
        msu[name] = {"files": len(files), "csv_files": len(csvs), "rows_total": total,
                     "cols": len(pd.read_csv(csvs[0], nrows=1).columns) if csvs else None,
                     "labels": dict(labels.most_common(10))}
    out["msu"] = msu
    return out


def excel() -> dict:
    out = {}
    d = RAW / "load_hourly_mendeley"
    months = sorted(d.glob("*.xlsx"))
    first = pd.read_excel(months[0], nrows=5)
    big = max(months, key=lambda p: p.stat().st_size)
    big_df = pd.read_excel(big, nrows=200)
    out["load_hourly"] = {
        "files": len(months), "file_names": [p.stem for p in months],
        "first_file_columns": list(map(str, first.columns)), "first_rows": first.head(3).astype(str).values.tolist(),
        "largest_file": big.name, "largest_mb": round(big.stat().st_size / 1e6, 1),
        "largest_columns": list(map(str, big_df.columns))[:15], "largest_rows_head": big_df.head(3).astype(str).values.tolist(),
    }
    d = RAW / "dt_failure_mendeley"
    dts = {}
    for p in sorted(d.glob("*.xlsx")):
        df = pd.read_excel(p)
        dts[p.name] = {"rows": len(df), "columns": list(map(str, df.columns)),
                       "head": df.head(2).astype(str).values.tolist()}
    out["dt_failure"] = dts
    return out


def vuln() -> dict:
    kev = json.loads((RAW / "vuln_kev" / "kev.json").read_text(encoding="utf-8"))
    vulns = kev["vulnerabilities"]
    vendors = Counter(v["vendorProject"] for v in vulns)
    with gzip.open(RAW / "vuln_epss" / "epss.csv.gz", "rt", encoding="utf-8") as f:
        header = f.readline().strip()
    epss = pd.read_csv(RAW / "vuln_epss" / "epss.csv.gz", comment="#")
    jg = pd.read_csv(RAW / "vuln_kev_epss_nvd" / "epss_kev_nvd.csv", low_memory=False)
    stix = json.loads((RAW / "mitre_ics" / "ics-attack.json").read_text(encoding="utf-8"))
    objs = [o for o in stix["objects"] if not o.get("revoked") and not o.get("x_mitre_deprecated")]
    types = Counter(o["type"] for o in objs)
    tech_ids = sorted(r["external_id"] for o in objs if o["type"] == "attack-pattern"
                      for r in o.get("external_references", []) if r.get("source_name") == "mitre-attack")
    wanted = ["T0855", "T0848", "T0836", "T0843", "T0857", "T0831", "T0813", "T0812", "T0859", "T0822",
              "T0886", "T0846", "T0888", "T0830", "T0856", "T0832", "T0878", "T0872", "T0814", "T0815",
              "T0847", "T0826", "T0839", "T0862", "T0816"]
    return {
        "kev": {"catalog_version": kev.get("catalogVersion"), "released": kev.get("dateReleased"),
                "count": len(vulns), "grid_vendor_entries": {k: vendors[k] for k in vendors
                                                             if any(g.strip() in k.lower() for g in GRID_VENDORS)}},
        "epss": {"header_comment": header, "rows": len(epss), "columns": list(epss.columns),
                 "gt_0_1": int((epss["epss"] > 0.1).sum())},
        "jgamblin": {"rows": len(jg), "columns": list(jg.columns)[:20]},
        "mitre_ics": {"object_types": dict(types), "techniques": len(tech_ids),
                      "missing_ids_used_in_design": [t for t in wanted if t not in tech_ids]},
    }


def csaf() -> dict:
    base = RAW / "csaf" / "repo" / "csaf_files" / "OT" / "white"
    files = list(base.rglob("*.json"))
    years = Counter(p.parent.name for p in files)
    vendor_hits: Counter = Counter()
    energy = 0
    with_remediation = 0
    for p in files:
        try:
            d = json.loads(p.read_text(encoding="utf-8"))
        except Exception:
            continue
        text = json.dumps(d.get("product_tree", {})).lower()
        for v in GRID_VENDORS:
            if v.strip() in text:
                vendor_hits[v.strip()] += 1
        notes = json.dumps(d.get("document", {}).get("notes", [])).lower()
        if "energy" in notes:
            energy += 1
        if any(v.get("remediations") for v in d.get("vulnerabilities", [])):
            with_remediation += 1
    return {"advisories": len(files), "by_year": dict(sorted(years.items())),
            "mention_energy_sector": energy, "with_remediations": with_remediation,
            "grid_vendor_hits": dict(vendor_hits.most_common())}


def grid() -> dict:
    df = pd.read_csv(RAW / "grid_india" / "POSOCO_data.csv", low_memory=False)
    date_col = df.columns[0]
    dates = pd.to_datetime(df[date_col].astype(str), format="%Y%m%d", errors="coerce")
    full = pd.date_range(dates.min(), dates.max(), freq="D")
    state_cols = [c for c in df.columns if c.endswith(": EnergyMet")]
    recent = df[dates >= "2025-01-01"]
    return {"rows": len(df), "cols": len(df.columns), "from": str(dates.min().date()), "to": str(dates.max().date()),
            "missing_days": int(len(full) - dates.nunique()),
            "state_energy_cols": len(state_cols),
            "state_null_pct_since_2025": {c.split(":")[0]: round(float(recent[c].isna().mean() * 100), 1)
                                          for c in state_cols if recent[c].isna().mean() > 0.05},
            "region_cols_sample": [c for c in df.columns if c.startswith("NR")][:12]}


SECTIONS = {"ics": ics, "excel": excel, "vuln": vuln, "csaf": csaf, "grid": grid}


def main(names: list[str]) -> None:
    INTERIM.mkdir(parents=True, exist_ok=True)
    report_path = INTERIM / "validation.json"
    report = json.loads(report_path.read_text(encoding="utf-8")) if report_path.exists() else {}
    for name in names or SECTIONS:
        try:
            report[name] = SECTIONS[name]()
        except Exception as e:  # keep going; record the failure
            report[name] = {"error": f"{type(e).__name__}: {e}"}
        print(f"== {name}\n{json.dumps(report[name], indent=1, default=str)[:6000]}")
    report_path.write_text(json.dumps(report, indent=2, default=str), encoding="utf-8")


if __name__ == "__main__":
    main(sys.argv[1:])
