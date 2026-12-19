"""Run the whole cyber / intel / catalog / ref group, then write data/processed/_deletion_plan_cyber.json.

Usage: .venv\\Scripts\\python -I -X utf8 tools/data/process/cyber/run_all.py [--plan-only]
Nothing in data/raw is deleted or modified. The plan only lists what *could* be deleted after manual confirmation.
"""
from __future__ import annotations

import datetime as dt
import json
import shutil
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from _lake import PROC, ROOT, sha256_path, write_json  # noqa: E402

sys.stdout.reconfigure(encoding="utf-8")
GROUP_DOMAINS = ["cyber", "intel", "catalog", "ref"]

# raw paths owned by this group -> (refetchable, exact snapshot reproducible, refetch command, note)
RAW_PATHS = {
    "data/raw/vuln_epss/epss.csv.gz": (True, False, "curl -L -o data/raw/vuln_epss/epss.csv.gz https://epss.empiricalsecurity.com/epss_scores-current.csv.gz", "daily scores; dated archive needed for the exact 2026-10-30 snapshot"),
    "data/raw/vuln_kev/kev.json": (True, False, "curl -L -o data/raw/vuln_kev/kev.json https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json", "catalog grows; 2026.10.30 snapshot not reproducible"),
    "data/raw/vuln_kev_epss_nvd": (False, False, None, "pre-joined extract of unknown provenance; tiny - recommend KEEP"),
    "data/raw/csaf": (True, True, "git clone https://github.com/cisagov/CSAF data/raw/csaf/repo && git -C data/raw/csaf/repo checkout 3c2594d3dfa2ae5e36146f934b5e231ffbdb3d06", "includes .git and .asc/.sha512 sidecars"),
    "data/raw/certin": (True, True, ".venv\\Scripts\\python -I tools/data/fetch_certin_advisories.py --years 2020-2026", "polite scraper, ~20 min; html/ is the scrape cache"),
    "data/raw/mitre_ics/ics-attack.json": (True, True, "curl -L -o data/raw/mitre_ics/ics-attack.json https://raw.githubusercontent.com/mitre-attack/attack-stix-data/master/ics-attack/ics-attack-20.0.json", "ATT&CK ICS v20.0"),
    "data/raw/devsecops/attack_ics": (True, True, "copy of data/raw/mitre_ics/ics-attack.json (byte-identical)", "duplicate"),
    "data/raw/devsecops/d3fend": (True, True, "curl -L -o data/raw/devsecops/d3fend/d3fend.json https://d3fend.mitre.org/ontologies/d3fend/1.6.0/d3fend.json  (verify versioned URL)", "v1.6.0"),
    "data/raw/devsecops/nist_csf2": (True, True, "NIST CPRT CSF 2.0 OSCAL catalog export (exact URL not recorded)", "URL unverified"),
    "data/raw/devsecops/nist_800_53r5": (True, True, "curl -L -o data/raw/devsecops/nist_800_53r5/NIST_SP-800-53_rev5_catalog.json https://raw.githubusercontent.com/usnistgov/oscal-content/main/nist.gov/SP800-53/rev5/json/NIST_SP-800-53_rev5_catalog.json", "v5.2.0"),
    "data/raw/devsecops/owasp_asvs5": (True, True, "OWASP ASVS v5.0.0 release asset *_en.flat.json (github.com/OWASP/ASVS/releases)", "URL unverified"),
    "data/raw/devsecops/feeds_snapshot": (True, False, "see data/processed/intel/intel_item/_manifest.json (curl per feed)", "point-in-time news/advisory snapshot"),
    "data/raw/iot_threatintel_abusech": (True, False, "curl https://urlhaus.abuse.ch/feeds/country/IN/ ; https://urlhaus.abuse.ch/feeds/asn/{24560,45609,55836}/ ; https://feodotracker.abuse.ch/downloads/ipblocklist.csv", "rolling feeds; history of offline URLs may age out"),
}


def deletion_plan():
    manifests = {}
    validations = {}
    for d in GROUP_DOMAINS:
        for m in (PROC / d).glob("*/_manifest.json"):
            manifests[m.parent.relative_to(PROC).as_posix()] = json.load(open(m, encoding="utf-8"))
            validations[m.parent.relative_to(PROC).as_posix()] = json.load(open(m.parent / "_validation.json", encoding="utf-8"))["pass"]
    entries, total = [], 0
    for p, (refetch_ok, exact, cmd, note) in RAW_PATHS.items():
        full = ROOT / p
        if not full.exists():
            continue
        if full.is_file():
            size = full.stat().st_size
        else:
            size = sum(f.stat().st_size for f in full.rglob("*") if f.is_file())
        total += size
        used_by = sorted(ds for ds, m in manifests.items()
                         if any(s["path"] == p or s["path"].startswith(p + "/") or p.startswith(s["path"] + "/") or (p.endswith("attack_ics") and s["path"] == "data/raw/mitre_ics/ics-attack.json")
                                for s in m["sources"]))
        val_ok = bool(used_by) and all(validations[u] for u in used_by)
        entries.append({"path": p, "bytes": size, "mb": round(size / 1e6, 2), "refetchable": refetch_ok,
                        "exact_snapshot_reproducible": exact, "refetch": cmd, "note": note, "used_by": used_by,
                        "validation_pass": val_ok,
                        "eligible_for_deletion": bool(val_ok and refetch_ok),
                        "sha256": sha256_path(full)[0] if full.is_file() else None})
    plan = {"generated_at": dt.datetime.now(dt.timezone.utc).isoformat(timespec="seconds"),
            "group": "vulnerabilities, threat intel, control catalogues, reference seeds",
            "policy": "Delete ONLY after manual confirmation. data/seed/* is never deleted.",
            "total_bytes": total, "total_mb": round(total / 1e6, 1),
            "eligible_bytes": sum(e["bytes"] for e in entries if e["eligible_for_deletion"]),
            "entries": entries}
    write_json(PROC / "_deletion_plan_cyber.json", plan)
    print(f"deletion plan: {len(entries)} raw paths, {plan['total_mb']} MB total, "
          f"{round(plan['eligible_bytes']/1e6,1)} MB eligible after confirmation")


def main():
    if "--plan-only" not in sys.argv:
        import attack_ics
        import catalog
        import intel
        import ref_seeds
        import vuln
        for mod in (vuln, attack_ics, catalog, intel, ref_seeds):
            print(f"== {mod.__name__}")
            mod.main()
    deletion_plan()
    shutil.rmtree(PROC / "_tmp_duckdb", ignore_errors=True)


if __name__ == "__main__":
    main()
