"""Vulnerability lake: EPSS, KEV, CERT-In CIAD, CISA CSAF OT (normalised), joined CVE table.

Usage: .venv\\Scripts\\python -I -X utf8 tools/data/process/cyber/vuln.py
Outputs data/processed/cyber/{epss,kev,certin_ciad,certin_ciad_cve,csaf_advisory,csaf_product,
csaf_vulnerability,csaf_remediation,csaf_vendor_map,cve}/
Idempotent: every run rewrites the datasets from data/raw.
"""
from __future__ import annotations

import datetime as dt
import gzip
import json
import re
import sys
from collections import Counter, defaultdict
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import pyarrow as pa  # noqa: E402

from _lake import RAW, connect, write_dataset  # noqa: E402

sys.stdout.reconfigure(encoding="utf-8")
T = "cyber/vuln.py v1"
EPSS = RAW / "vuln_epss" / "epss.csv.gz"
KEV = RAW / "vuln_kev" / "kev.json"
KEVNVD = RAW / "vuln_kev_epss_nvd" / "epss_kev_nvd.csv"
CIAD = RAW / "certin" / "advisories.jsonl"
CSAF = RAW / "csaf" / "repo" / "csaf_files" / "OT" / "white"
CSAF_COMMIT = "3c2594d3dfa2ae5e36146f934b5e231ffbdb3d06"

SRC_EPSS = {"path": "data/raw/vuln_epss/epss.csv.gz", "refetchable": True,
            "refetch": "curl -L -o data/raw/vuln_epss/epss.csv.gz https://epss.empiricalsecurity.com/epss_scores-current.csv.gz",
            "note": "current-day scores; the 2026-10-30 snapshot itself is only reproducible from the dated archive"}
SRC_KEV = {"path": "data/raw/vuln_kev/kev.json", "refetchable": True,
           "refetch": "curl -L -o data/raw/vuln_kev/kev.json https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"}
SRC_KEVNVD = {"path": "data/raw/vuln_kev_epss_nvd/epss_kev_nvd.csv", "refetchable": False,
              "refetch": None, "note": "pre-joined KEV+EPSS+NVD CVSS3 extract; only used for the nvd_cvss3 column"}
SRC_CIAD = {"path": "data/raw/certin/advisories.jsonl", "refetchable": True,
            "refetch": ".venv\\Scripts\\python -I tools/data/fetch_certin_advisories.py --years 2020-2026  (polite, ~20 min; also rebuilds data/raw/certin/html)"}
SRC_CSAF = {"path": "data/raw/csaf/repo/csaf_files/OT/white", "refetchable": True,
            "refetch": f"git clone https://github.com/cisagov/CSAF data/raw/csaf/repo && git -C data/raw/csaf/repo checkout {CSAF_COMMIT}",
            "commit": CSAF_COMMIT}

# ----------------------------------------------------------------------------- vendor normalisation
# Ordered: first match wins. Patterns are matched against the lower-cased raw vendor string.
VENDOR_RULES: list[tuple[str, str]] = [
    (r"siemens healthineers", "Siemens Healthineers"),
    (r"siemens", "Siemens"),
    (r"schneider|aveva|wonderware|invensys", "Schneider Electric / AVEVA"),
    (r"hitachi energy|hitachi abb|\babb\b", "Hitachi Energy / ABB"),
    (r"ge healthcare", "GE HealthCare"),
    (r"^ge\b|general electric|ge vernova|ge veronva|ge digital|ge grid|ge gas|\bge\)", "GE / GE Vernova"),
    (r"schweitzer|^sel$|\(sel\)", "SEL (Schweitzer Engineering Laboratories)"),
    (r"\bmoxa\b", "Moxa"),
    (r"advantech|broadwin|b\+b smartworx", "Advantech"),
    (r"hikvision", "Hikvision"),
    (r"dahua", "Dahua"),
    (r"unitronics", "Unitronics"),
    (r"econolite", "Econolite"),
    (r"\bitron\b", "Itron"),
    (r"landis", "Landis+Gyr"),
    (r"\biskra", "Iskra"),
    (r"aclara", "Aclara"),
    (r"rockwell|allen-bradley", "Rockwell Automation"),
    (r"iconics", "Mitsubishi Electric / ICONICS"),
    (r"mitsubishi electric", "Mitsubishi Electric"),
    (r"matrikon|honeywell", "Honeywell"),
    (r"emerson", "Emerson"),
    (r"yokogawa", "Yokogawa"),
    (r"johnson controls|johnson contols|sensormatic|exacq|kantech|tyco", "Johnson Controls"),
    (r"delta electronics", "Delta Electronics"),
    (r"omron", "Omron"),
    (r"phoenix contact|innominate", "Phoenix Contact"),
    (r"\bwago\b", "WAGO"),
    (r"bently nevada|baker hughes", "Baker Hughes / Bently Nevada"),
    (r"hirschmann|belden", "Belden / Hirschmann"),
    (r"red lion", "Red Lion"),
    (r"eaton", "Eaton"),
    (r"fuji electric", "Fuji Electric"),
    (r"digi international|^digi\b", "Digi International"),
    (r"kepware|\bptc\b", "PTC / Kepware"),
    (r"carrier|interlogix|lenels2", "Carrier"),
    (r"beckhoff", "Beckhoff"),
    (r"bosch", "Bosch"),
    (r"alstom", "Alstom"),
    (r"ctek", "CTEK"),
    (r"enocean", "EnOcean"),
    (r"sierra wireless", "Sierra Wireless"),
    (r"teltonika", "Teltonika"),
    (r"lantronix", "Lantronix"),
    (r"inductive automation", "Inductive Automation"),
    (r"weidm", "Weidmueller"),
    (r"trane", "Trane"),
    (r"philips", "Philips"),
    (r"baxter", "Baxter"),
    (r"medtronic", "Medtronic"),
    (r"b\. ?braun", "B. Braun"),
    (r"hughes network", "Hughes Network Systems"),
    (r"automationdirect", "AutomationDirect"),
    (r"mitsubishi", "Mitsubishi Electric"),
    (r"sungrow", "Sungrow"),
    (r"growatt", "Growatt"),
    (r"\bsma\b", "SMA Solar"),
    (r"zyxel", "Zyxel"),
]
_SUFFIX = re.compile(r"[,\s]+(inc\.?|incorporated|ltd\.?|limited|llc|l\.l\.c\.|gmbh|ag|co\.?,? ?ltd\.?|corp\.?|corporation|s\.?r\.?l\.?|b\.v\.|s\.a\.|co\.)$", re.I)


def norm_vendor(raw: str | None) -> str | None:
    if not raw:
        return None
    s = " ".join(raw.replace("’", "'").split())
    low = s.lower()
    for pat, canon in VENDOR_RULES:
        if re.search(pat, low):
            return canon
    prev = None
    while prev != s:
        prev, s = s, _SUFFIX.sub("", s).strip(" ,.-")
    return s or None


# ----------------------------------------------------------------------------- sector normalisation (CISA 16)
SECTORS = [
    ("Chemical", r"chemical"),
    ("Commercial Facilities", r"commercial facilit"),
    ("Communications", r"communication"),
    ("Critical Manufacturing", r"manufactur|manuacturing"),
    ("Dams", r"\bdams?\b"),
    ("Defense Industrial Base", r"defen[cs]e industrial"),
    ("Emergency Services", r"emergency services"),
    ("Energy", r"energy|oil (&|and) gas|electric"),
    ("Financial Services", r"financial"),
    ("Food and Agriculture", r"\bfood|agricultur"),
    ("Government Services and Facilities", r"government"),
    ("Healthcare and Public Health", r"health"),
    ("Information Technology", r"information technology"),
    ("Nuclear Reactors, Materials, and Waste", r"nuclear|\bmaterials\b|(?<!waste)\bwaste\b(?!water)"),
    ("Transportation Systems", r"transportation"),
    ("Water and Wastewater Systems", r"\bwater|wastewater"),
]


def sector_tags(text: str | None) -> tuple[list[str], bool]:
    if not text:
        return [], False
    low = text.lower()
    tags = [name for name, pat in SECTORS if re.search(pat, low)]
    return tags, bool(re.search(r"\bmultiple\b", low))


def split_list(text: str | None) -> list[str]:
    if not text:
        return []
    parts = re.split(r",|;|\band\b", text)
    return [p.strip(" .") for p in parts if p.strip(" .")]


# ----------------------------------------------------------------------------- CSAF parsing
STATUS_KEYS = ["known_affected", "first_affected", "last_affected", "fixed", "first_fixed",
               "known_not_affected", "recommended", "under_investigation"]


def parse_csaf(con):
    adv, prods, vulns, rems = [], [], [], []
    files = sorted(CSAF.rglob("*.json"))
    skipped = []
    for f in files:
        d = json.load(open(f, encoding="utf-8"))
        if "document" not in d:
            skipped.append(f.name)
            continue
        doc = d["document"]
        tr = doc.get("tracking", {})
        aid = tr["id"]
        notes = {}
        for n in doc.get("notes", []):
            notes.setdefault(n.get("title"), n.get("text"))
        sect_raw = notes.get("Critical infrastructure sectors")
        tags, multi = sector_tags(sect_raw)
        url = next((r["url"] for r in doc.get("references", []) if r.get("category") == "self" and "json" not in r.get("summary", "").lower()), None)
        summary = notes.get("Risk evaluation") or notes.get("Summary") or notes.get("Advisory Summary") or notes.get("Overview")
        # products
        vend_in_adv = set()

        def walk(branches, ctx):
            for b in branches or []:
                c = dict(ctx)
                cat = b.get("category")
                c[cat] = b.get("name")
                p = b.get("product")
                if p:
                    pih = p.get("product_identification_helper") or {}
                    v = c.get("vendor")
                    vend_in_adv.add(v)
                    prods.append({
                        "advisory_id": aid, "product_id": p["product_id"], "full_name": p.get("name"),
                        "vendor_raw": v, "vendor": norm_vendor(v), "product_family": c.get("product_family"),
                        "product": c.get("product_name"),
                        "version": c.get("product_version"), "version_range": c.get("product_version_range"),
                        "branch_category": cat, "cpe": pih.get("cpe"), "purl": pih.get("purl"),
                        "model_numbers": pih.get("model_numbers"), "skus": pih.get("skus"),
                    })
                walk(b.get("branches"), c)

        pt = d.get("product_tree", {})
        walk(pt.get("branches"), {})
        for fp in pt.get("full_product_names", []):
            pih = fp.get("product_identification_helper") or {}
            prods.append({"advisory_id": aid, "product_id": fp["product_id"], "full_name": fp.get("name"),
                          "vendor_raw": None, "vendor": None, "product_family": None, "product": fp.get("name"),
                          "version": None, "version_range": None, "branch_category": "full_product_name",
                          "cpe": pih.get("cpe"), "purl": pih.get("purl"), "model_numbers": pih.get("model_numbers"),
                          "skus": pih.get("skus")})
        for r in pt.get("relationships", []):
            fp = r.get("full_product_name") or {}
            if not fp.get("product_id"):
                continue
            prods.append({"advisory_id": aid, "product_id": fp["product_id"], "full_name": fp.get("name"),
                          "vendor_raw": None, "vendor": None, "product_family": None, "product": fp.get("name"),
                          "version": None, "version_range": None,
                          "branch_category": f"relationship:{r.get('category')}:{r.get('product_reference')}->{r.get('relates_to_product_reference')}",
                          "cpe": None, "purl": None, "model_numbers": None, "skus": None})
        vendors = sorted({norm_vendor(v) for v in vend_in_adv if v})
        n_cve = 0
        for i, v in enumerate(d.get("vulnerabilities", [])):
            cve = v.get("cve")
            n_cve += bool(cve)
            best = {"v3": None, "v4": None, "v2": None}
            for s in v.get("scores", []):
                for key, short in (("cvss_v3", "v3"), ("cvss_v4", "v4"), ("cvss_v2", "v2")):
                    m = s.get(key)
                    if m and m.get("baseScore") is not None and (best[short] is None or m["baseScore"] > best[short]["baseScore"]):
                        best[short] = m
            ps = v.get("product_status", {})
            cwe = v.get("cwe") or {}
            row = {"advisory_id": aid, "vuln_idx": i, "cve": cve, "title": v.get("title"),
                   "cwe_id": cwe.get("id"), "cwe_name": cwe.get("name"),
                   "cvss_v3_base": (best["v3"] or {}).get("baseScore"), "cvss_v3_vector": (best["v3"] or {}).get("vectorString"),
                   "cvss_v3_severity": (best["v3"] or {}).get("baseSeverity"),
                   "cvss_v4_base": (best["v4"] or {}).get("baseScore"), "cvss_v4_vector": (best["v4"] or {}).get("vectorString"),
                   "cvss_v2_base": (best["v2"] or {}).get("baseScore"), "cvss_v2_vector": (best["v2"] or {}).get("vectorString"),
                   "release_date": v.get("release_date"),
                   "exploit_status": next((t.get("details") for t in v.get("threats", []) if t.get("category") == "exploit_status"), None)}
            for k in STATUS_KEYS:
                row[k] = ps.get(k) or []
            vulns.append(row)
            for j, r in enumerate(v.get("remediations", [])):
                rems.append({"advisory_id": aid, "vuln_idx": i, "rem_idx": j, "cve": cve, "category": r.get("category"),
                             "details": r.get("details"), "url": r.get("url"), "product_ids": r.get("product_ids") or [],
                             "date": r.get("date")})
        adv.append({
            "advisory_id": aid, "title": doc.get("title"), "published": tr.get("initial_release_date"),
            "current_release": tr.get("current_release_date"), "version": tr.get("version"), "status": tr.get("status"),
            "url": url, "json_path": f.relative_to(CSAF).as_posix(), "year_dir": f.parent.name,
            "sectors_raw": sect_raw, "sector_tags": tags, "sector_multiple": multi,
            "countries_raw": notes.get("Countries/areas deployed"), "countries": split_list(notes.get("Countries/areas deployed")),
            "company_hq": notes.get("Company headquarters location"), "summary": summary,
            "vendors": vendors, "n_vulnerabilities": len(d.get("vulnerabilities", [])), "n_cves": n_cve,
            "n_products": sum(1 for p in prods if p["advisory_id"] == aid) if False else None,
        })
    return adv, prods, vulns, rems, len(files), skipped


def main() -> None:
    con = connect()
    res = []
    lic_cisa = "Public domain (US Government work, CISA)"

    # ------------------------------------------------------------------ EPSS
    first = gzip.open(EPSS, "rt", encoding="utf-8").readline().strip()
    meta = dict(kv.split(":", 1) for kv in first.lstrip("#").split(","))
    model, sdate = meta["model_version"], meta["score_date"]
    raw_lines = sum(1 for _ in gzip.open(EPSS, "rt", encoding="utf-8")) - 2
    res.append(write_dataset(
        con, "cyber", "epss",
        f"""SELECT cve, epss::DOUBLE AS epss, percentile::DOUBLE AS percentile,
                   TIMESTAMPTZ '{sdate}' AS score_date, '{model}' AS model_version
            FROM read_csv('{EPSS.as_posix()}', skip=1, header=true, columns={{'cve':'VARCHAR','epss':'DOUBLE','percentile':'DOUBLE'}})""",
        sort_by=["cve"], pk=["cve"], rows_in=raw_lines, transform=T,
        columns={"cve": "CVE identifier", "epss": ("EPSS probability of exploitation activity in next 30 days", "probability 0-1"),
                 "percentile": ("EPSS percentile among all scored CVEs", "fraction 0-1"),
                 "score_date": "EPSS score timestamp (UTC) from the file header", "model_version": "EPSS model version"},
        sources=[SRC_EPSS], licence="FIRST EPSS - free to use with attribution", citation="FIRST.org EPSS, Jacobs et al.",
        checks=[{"name": "rows>=390k", "sql": "SELECT count(*) FROM t", "op": ">=", "value": 390000},
                {"name": "rows_equal_source", "sql": "SELECT count(*) FROM t", "op": "==", "value": raw_lines},
                {"name": "epss_in_0_1", "sql": "SELECT count(*) FROM t WHERE epss<0 OR epss>1 OR percentile<0 OR percentile>1", "op": "==", "value": 0},
                {"name": "cve_format", "sql": "SELECT count(*) FROM t WHERE NOT regexp_full_match(cve,'CVE-\\d{4}-\\d{4,}')", "op": "==", "value": 0}],
        description="FIRST EPSS scores, one row per CVE."))

    # ------------------------------------------------------------------ KEV
    kev = json.load(open(KEV, encoding="utf-8"))
    kv = kev["vulnerabilities"]
    kev_rows = [{"cve": v["cveID"], "vendor_project": v["vendorProject"], "product": v["product"],
                 "vulnerability_name": v["vulnerabilityName"], "date_added": v["dateAdded"],
                 "short_description": v["shortDescription"], "required_action": v["requiredAction"],
                 "due_date": v["dueDate"], "known_ransomware_campaign_use": v["knownRansomwareCampaignUse"],
                 "forensic_triage": v.get("forensicTriage"), "notes": v["notes"], "cwes": v.get("cwes") or [],
                 "catalog_version": kev["catalogVersion"], "vendor": norm_vendor(v["vendorProject"])} for v in kv]
    con.register("kev_arrow", pa.Table.from_pylist(kev_rows))
    res.append(write_dataset(
        con, "cyber", "kev",
        "SELECT * REPLACE (date_added::DATE AS date_added, due_date::DATE AS due_date) FROM kev_arrow",
        sort_by=["cve"], pk=["cve"], rows_in=len(kv), transform=T,
        columns={"cve": "CVE identifier", "vendor_project": "KEV vendorProject", "product": "KEV product",
                 "vulnerability_name": "KEV vulnerabilityName", "date_added": "date added to KEV", "short_description": "KEV description",
                 "required_action": "required action text", "due_date": "BOD remediation due date",
                 "known_ransomware_campaign_use": "Known / Unknown", "forensic_triage": "KEV forensicTriage flag",
                 "notes": "KEV notes (URLs)", "cwes": "CWE ids", "catalog_version": "KEV catalogVersion",
                 "vendor": "normalised vendor (same rules as CSAF)"},
        sources=[SRC_KEV], licence=lic_cisa, citation=f"CISA KEV catalog {kev['catalogVersion']}",
        checks=[{"name": "rows>=1700", "sql": "SELECT count(*) FROM t", "op": ">=", "value": 1700},
                {"name": "rows_equal_header_count", "sql": "SELECT count(*) FROM t", "op": "==", "value": kev["count"]}],
        description="CISA Known Exploited Vulnerabilities, all fields."))

    # ------------------------------------------------------------------ CERT-In CIAD
    ciad = [json.loads(line) for line in open(CIAD, encoding="utf-8")]
    ciad_rows, ciad_cve = [], []
    for r in ciad:
        issued = dt.datetime.strptime(r["issued"].strip(), "%B %d, %Y").date() if r.get("issued") else None
        ciad_rows.append({"code": r["code"], "title": r["title"], "issued": issued, "severity": r["severity"],
                          "software_affected": r["software_affected"], "overview": r["overview"],
                          "target_audience": r["target_audience"], "risk_assessment": r["risk_assessment"],
                          "impact_assessment": r["impact_assessment"], "description": r["description"],
                          "solution": r["solution"], "vendor_information": r["vendor_information"],
                          "references": r["references"], "cves": sorted(set(r["cves"])), "n_cves": len(set(r["cves"])),
                          "url": f"https://www.cert-in.org.in/s2cMainServlet?pageid=PUBVLNOTES02&VLCODE={r['code']}"})
        for c in sorted(set(r["cves"])):
            ciad_cve.append({"code": r["code"], "cve": c, "issued": issued, "severity": r["severity"]})
    con.register("ciad_arrow", pa.Table.from_pylist(ciad_rows))
    con.register("ciad_cve_arrow", pa.Table.from_pylist(ciad_cve))
    lic_certin = "CERT-In public advisories (Govt of India); store for internal reference with attribution"
    ccols = {"code": "CIAD advisory code", "title": "title", "issued": "issue date (parsed)", "severity": "CERT-In severity",
             "software_affected": "affected software text", "overview": "overview", "target_audience": "target audience",
             "risk_assessment": "risk assessment", "impact_assessment": "impact assessment", "description": "description",
             "solution": "solution text", "vendor_information": "vendor info text", "references": "references text",
             "cves": "distinct CVE ids", "n_cves": "count of distinct CVEs", "url": "CERT-In advisory URL"}
    res.append(write_dataset(con, "cyber", "certin_ciad", "SELECT * FROM ciad_arrow", sort_by=["code"], pk=["code"],
                             rows_in=len(ciad), transform=T, columns=ccols, sources=[SRC_CIAD], licence=lic_certin,
                             citation="CERT-In Vulnerability Notes (CIAD)",
                             checks=[{"name": "rows==391", "sql": "SELECT count(*) FROM t", "op": "==", "value": 391},
                                     {"name": "issued_parsed", "sql": "SELECT count(*) FROM t WHERE issued IS NULL", "op": "==", "value": 0},
                                     {"name": "date_range", "sql": "SELECT min(issued)||' .. '||max(issued) FROM t", "info": True},
                                     {"name": "advisories_without_cves", "sql": "SELECT count(*) FROM t WHERE n_cves=0", "info": True}],
                             description="CERT-In vulnerability advisories (CIAD) 2020-2026."))
    res.append(write_dataset(con, "cyber", "certin_ciad_cve", "SELECT * FROM ciad_cve_arrow", sort_by=["cve", "code"],
                             pk=["code", "cve"], rows_in=sum(len(set(r["cves"])) for r in ciad), transform=T,
                             columns={"code": "CIAD code", "cve": "CVE id", "issued": "advisory issue date", "severity": "advisory severity"},
                             sources=[SRC_CIAD], licence=lic_certin, citation="CERT-In CIAD",
                             checks=[{"name": "fk_code", "sql": "SELECT count(*) FROM t WHERE code NOT IN (SELECT code FROM ciad_arrow)", "op": "==", "value": 0},
                                     {"name": "pct_in_epss", "sql": f"SELECT round(100.0*count(*) FILTER (WHERE cve IN (SELECT cve FROM read_parquet('{(RAW.parent/'processed'/'cyber'/'epss'/'part-0.parquet').as_posix()}')))/count(*),2) FROM t", "info": True}],
                             description="CIAD advisory to CVE links (exploded)."))

    # ------------------------------------------------------------------ CSAF
    adv, prods, vulns, rems, nfiles, skipped = parse_csaf(con)
    pc = Counter(p["advisory_id"] for p in prods)
    for a in adv:
        a["n_products"] = pc.get(a["advisory_id"], 0)
    print(f"  CSAF: {nfiles} files, skipped non-advisory {skipped}")
    con.register("csaf_adv", pa.Table.from_pylist(adv))
    con.register("csaf_prod", pa.Table.from_pylist(prods))
    con.register("csaf_vuln", pa.Table.from_pylist(vulns))
    con.register("csaf_rem", pa.Table.from_pylist(rems))
    cit = f"CISA CSAF repository (github.com/cisagov/CSAF) commit {CSAF_COMMIT[:12]}, OT/white"
    res.append(write_dataset(
        con, "cyber", "csaf_advisory",
        "SELECT * REPLACE (published::TIMESTAMPTZ AS published, current_release::TIMESTAMPTZ AS current_release) FROM csaf_adv",
        sort_by=["advisory_id"], pk=["advisory_id"], rows_in=nfiles - len(skipped), transform=T,
        columns={"advisory_id": "ICSA/ICSMA id", "title": "advisory title", "published": "initial_release_date",
                 "current_release": "current_release_date", "version": "tracking version", "status": "tracking status",
                 "url": "CISA web URL", "json_path": "path under csaf_files/OT/white", "year_dir": "repo year folder",
                 "sectors_raw": "'Critical infrastructure sectors' note text", "sector_tags": "normalised CISA-16 sector tags",
                 "sector_multiple": "note says 'Multiple'", "countries_raw": "'Countries/areas deployed' note",
                 "countries": "countries split", "company_hq": "'Company headquarters location' note",
                 "summary": "risk evaluation / summary note", "vendors": "normalised vendors in product tree",
                 "n_vulnerabilities": "vulnerability entries", "n_cves": "entries with a CVE", "n_products": "product rows"},
        sources=[SRC_CSAF], licence=lic_cisa, citation=cit,
        checks=[{"name": "advisories>=3900", "sql": "SELECT count(*) FROM t", "op": ">=", "value": 3900},
                {"name": "pct_with_sector_tags", "sql": "SELECT round(100.0*count(*) FILTER (WHERE len(sector_tags)>0)/count(*),2) FROM t", "info": True},
                {"name": "energy_sector_advisories", "sql": "SELECT count(*) FROM t WHERE list_contains(sector_tags,'Energy')", "info": True},
                {"name": "published_range", "sql": "SELECT min(published)::VARCHAR||' .. '||max(published)::VARCHAR FROM t", "info": True}],
        description="CISA ICS/ICSMA CSAF advisories (OT, TLP:WHITE)."))
    res.append(write_dataset(
        con, "cyber", "csaf_product", "SELECT * FROM csaf_prod",
        sort_by=["advisory_id", "product_id", "branch_category"], pk=["advisory_id", "product_id", "branch_category"],
        rows_in=len(prods), transform=T,
        columns={"advisory_id": "advisory", "product_id": "CSAF product_id (advisory-local)", "full_name": "full product name",
                 "vendor_raw": "vendor branch name as published", "vendor": "normalised vendor", "product_family": "product_family branch",
                 "product": "product_name branch", "version": "product_version branch", "version_range": "product_version_range branch (vers or text)",
                 "branch_category": "leaf branch category, or full_product_name / relationship:<cat>:<a>-><b>",
                 "cpe": "CPE 2.3 if present", "purl": "purl if present", "model_numbers": "model numbers", "skus": "SKUs"},
        sources=[SRC_CSAF], licence=lic_cisa, citation=cit,
        checks=[{"name": "fk_advisory", "sql": "SELECT count(*) FROM t WHERE advisory_id NOT IN (SELECT advisory_id FROM csaf_adv)", "op": "==", "value": 0},
                {"name": "rows_with_cpe", "sql": "SELECT count(*) FROM t WHERE cpe IS NOT NULL", "info": True},
                {"name": "pct_vendor_normalised", "sql": "SELECT round(100.0*count(vendor)/count(*),2) FROM t WHERE branch_category NOT LIKE 'relationship%'", "info": True}],
        description="CSAF product tree leaves, flattened with vendor/family/product/version context."))
    res.append(write_dataset(
        con, "cyber", "csaf_vulnerability", "SELECT * FROM csaf_vuln", sort_by=["advisory_id", "vuln_idx"],
        pk=["advisory_id", "vuln_idx"], rows_in=len(vulns), transform=T,
        columns={"advisory_id": "advisory", "vuln_idx": "index within advisory", "cve": "CVE id", "title": "vuln title",
                 "cwe_id": "CWE id", "cwe_name": "CWE name", "cvss_v3_base": ("max CVSS v3 base score in entry", "0-10"),
                 "cvss_v3_vector": "vector of that score", "cvss_v3_severity": "severity", "cvss_v4_base": ("max CVSS v4 base (none in this corpus)", "0-10"),
                 "cvss_v4_vector": "v4 vector", "cvss_v2_base": ("max CVSS v2 base", "0-10"), "cvss_v2_vector": "v2 vector",
                 "release_date": "vuln release_date", "exploit_status": "threats[exploit_status].details",
                 **{k: f"product_status.{k} product ids" for k in STATUS_KEYS}},
        sources=[SRC_CSAF], licence=lic_cisa, citation=cit,
        checks=[{"name": "fk_advisory", "sql": "SELECT count(*) FROM t WHERE advisory_id NOT IN (SELECT advisory_id FROM csaf_adv)", "op": "==", "value": 0},
                {"name": "distinct_cves", "sql": "SELECT count(DISTINCT cve) FROM t", "info": True},
                {"name": "pct_with_cvss", "sql": "SELECT round(100.0*count(*) FILTER (WHERE coalesce(cvss_v3_base,cvss_v4_base,cvss_v2_base) IS NOT NULL)/count(*),2) FROM t", "info": True},
                {"name": "orphan_status_product_ids",
                 "sql": "SELECT count(*) FROM (SELECT advisory_id, unnest(known_affected) pid FROM csaf_vuln) x ANTI JOIN csaf_prod p ON p.advisory_id = x.advisory_id AND p.product_id = x.pid", "info": True}],
        description="CSAF vulnerabilities: CVE, CWE, CVSS, product_status lists."))
    res.append(write_dataset(
        con, "cyber", "csaf_remediation", "SELECT * FROM csaf_rem", sort_by=["advisory_id", "vuln_idx", "rem_idx"],
        pk=["advisory_id", "vuln_idx", "rem_idx"], rows_in=len(rems), transform=T,
        columns={"advisory_id": "advisory", "vuln_idx": "vuln index", "rem_idx": "remediation index", "cve": "CVE id",
                 "category": "vendor_fix / mitigation / workaround / none_available / no_fix_planned",
                 "details": "remediation text", "url": "remediation URL", "product_ids": "product ids it applies to", "date": "date if given"},
        sources=[SRC_CSAF], licence=lic_cisa, citation=cit,
        checks=[{"name": "by_category", "sql": "SELECT string_agg(category||'='||n, ', ') FROM (SELECT category, count(*) n FROM t GROUP BY 1 ORDER BY 2 DESC)", "info": True}],
        description="CSAF remediations per vulnerability."))
    res.append(write_dataset(
        con, "cyber", "csaf_vendor_map",
        """SELECT vendor_raw, any_value(vendor) AS vendor, count(*) AS n_products, count(DISTINCT advisory_id) AS n_advisories,
                  (vendor IS DISTINCT FROM trim(vendor_raw)) AS rule_applied
           FROM csaf_prod WHERE vendor_raw IS NOT NULL GROUP BY vendor_raw, vendor""",
        sort_by=["vendor", "vendor_raw"], pk=["vendor_raw"], rows_in=None, transform=T,
        columns={"vendor_raw": "raw vendor branch name", "vendor": "normalised vendor", "n_products": "product rows",
                 "n_advisories": "advisories", "rule_applied": "normalised name differs from raw"},
        sources=[SRC_CSAF], licence=lic_cisa, citation=cit,
        checks=[{"name": "distinct_raw", "sql": "SELECT count(*) FROM t", "info": True},
                {"name": "distinct_normalised", "sql": "SELECT count(DISTINCT vendor) FROM t", "info": True},
                {"name": "grid_vendor_advisories",
                 "sql": "SELECT string_agg(vendor||'='||n, ', ') FROM (SELECT vendor, sum(n_advisories) n FROM t WHERE vendor IN ('Siemens','Schneider Electric / AVEVA','Hitachi Energy / ABB','GE / GE Vernova','SEL (Schweitzer Engineering Laboratories)','Moxa','Advantech','Hikvision','Dahua','Unitronics','Econolite','Itron','Landis+Gyr','Iskra','Aclara') GROUP BY 1 ORDER BY 2 DESC)", "info": True}],
        description="Vendor-name normalisation (raw CSAF vendor branch -> canonical vendor)."))

    # ------------------------------------------------------------------ joined CVE
    proc = RAW.parent / "processed" / "cyber"
    pq = lambda n: f"read_parquet('{(proc / n / 'part-0.parquet').as_posix()}')"  # noqa: E731
    con.execute(f"CREATE OR REPLACE TEMP VIEW nvd AS SELECT CVE AS cve, max(TRY_CAST(CVSS3 AS DOUBLE)) AS nvd_cvss3 FROM read_csv('{KEVNVD.as_posix()}', header=true, all_varchar=true) GROUP BY 1").fetchall()
    cve_sql = f"""
    WITH ids AS (
        SELECT cve FROM {pq('epss')} UNION SELECT cve FROM {pq('kev')}
        UNION SELECT cve FROM csaf_vuln WHERE cve IS NOT NULL UNION SELECT cve FROM ciad_cve_arrow),
    cs AS (SELECT cve, max(cvss_v3_base) v3, max(cvss_v4_base) v4, max(cvss_v2_base) v2,
                  list(DISTINCT advisory_id ORDER BY advisory_id) advs, list(DISTINCT cwe_id ORDER BY cwe_id) FILTER (WHERE cwe_id IS NOT NULL) cwes
           FROM csaf_vuln WHERE cve IS NOT NULL GROUP BY cve),
    cv AS (SELECT v.cve, list(DISTINCT p.vendor ORDER BY p.vendor) vendors
           FROM (SELECT advisory_id, cve, unnest(known_affected) pid FROM csaf_vuln WHERE cve IS NOT NULL) v
           JOIN csaf_prod p ON p.advisory_id=v.advisory_id AND p.product_id=v.pid WHERE p.vendor IS NOT NULL GROUP BY v.cve),
    cr AS (SELECT cve, bool_or(category IN ('vendor_fix','mitigation','workaround')) any_rem, bool_or(category='vendor_fix') vfix
           FROM csaf_rem WHERE cve IS NOT NULL GROUP BY cve),
    ci AS (SELECT cve, list(code ORDER BY code) codes FROM ciad_cve_arrow GROUP BY cve)
    SELECT ids.cve, TRY_CAST(split_part(ids.cve,'-',2) AS INTEGER) AS cve_year,
           greatest(cs.v3, cs.v4) AS cvss, cs.v3 AS cvss_v3, cs.v4 AS cvss_v4, cs.v2 AS cvss_v2, nvd.nvd_cvss3,
           e.epss, e.percentile AS epss_percentile,
           (k.cve IS NOT NULL) AS kev, k.date_added AS kev_date_added, k.due_date AS kev_due_date,
           k.known_ransomware_campaign_use AS kev_ransomware,
           coalesce(cs.advs, []) AS csaf_advisories, coalesce(cv.vendors, []) AS csaf_vendors, coalesce(cs.cwes, []) AS cwes,
           coalesce(ci.codes, []) AS certin_ciad, coalesce(cr.any_rem, false) AS has_csaf_remediation,
           coalesce(cr.vfix, false) AS has_csaf_vendor_fix,
           (cs.cve IS NOT NULL) AS in_csaf
    FROM ids LEFT JOIN {pq('epss')} e USING (cve) LEFT JOIN {pq('kev')} k USING (cve) LEFT JOIN cs USING (cve)
         LEFT JOIN cv USING (cve) LEFT JOIN cr USING (cve) LEFT JOIN ci USING (cve) LEFT JOIN nvd USING (cve)"""
    res.append(write_dataset(
        con, "cyber", "cve", cve_sql, sort_by=["cve"], pk=["cve"], rows_in=None, transform=T,
        columns={"cve": "CVE id", "cve_year": "year part of id", "cvss": ("max CVSS (v3/v4) over CSAF entries", "0-10"),
                 "cvss_v3": ("max CSAF CVSS v3", "0-10"), "cvss_v4": ("max CSAF CVSS v4", "0-10"), "cvss_v2": ("max CSAF CVSS v2", "0-10"),
                 "nvd_cvss3": ("NVD CVSS3 from the KEV/EPSS/NVD extract (KEV CVEs only)", "0-10"),
                 "epss": ("EPSS probability", "0-1"), "epss_percentile": ("EPSS percentile", "0-1"), "kev": "in CISA KEV",
                 "kev_date_added": "KEV dateAdded", "kev_due_date": "KEV dueDate", "kev_ransomware": "KEV ransomware use",
                 "csaf_advisories": "CSAF OT advisory ids", "csaf_vendors": "normalised vendors of known_affected products",
                 "cwes": "CWE ids from CSAF", "certin_ciad": "CERT-In CIAD codes", "has_csaf_remediation": "any vendor_fix/mitigation/workaround",
                 "has_csaf_vendor_fix": "a vendor_fix remediation exists", "in_csaf": "appears in a CSAF OT advisory"},
        sources=[SRC_EPSS, SRC_KEV, SRC_CSAF, SRC_CIAD, SRC_KEVNVD], licence="mixed: see component datasets",
        citation="FIRST EPSS; CISA KEV; CISA CSAF; CERT-In CIAD",
        checks=[{"name": "pct_csaf_cves_in_epss", "sql": "SELECT round(100.0*count(*) FILTER (WHERE epss IS NOT NULL)/count(*),2) FROM t WHERE in_csaf", "op": ">=", "value": 90},
                {"name": "pct_kev_in_epss", "sql": "SELECT round(100.0*count(*) FILTER (WHERE epss IS NOT NULL)/count(*),2) FROM t WHERE kev", "op": ">=", "value": 95},
                {"name": "pct_ciad_cves_in_epss", "sql": "SELECT round(100.0*count(*) FILTER (WHERE epss IS NOT NULL)/count(*),2) FROM t WHERE len(certin_ciad)>0", "info": True},
                {"name": "csaf_cves", "sql": "SELECT count(*) FROM t WHERE in_csaf", "info": True},
                {"name": "csaf_cves_in_kev", "sql": "SELECT count(*) FROM t WHERE in_csaf AND kev", "info": True},
                {"name": "kev_cves_in_csaf", "sql": "SELECT count(*) FROM t WHERE kev AND in_csaf", "info": True},
                {"name": "ciad_cves_in_kev", "sql": "SELECT count(*) FROM t WHERE kev AND len(certin_ciad)>0", "info": True},
                {"name": "orphans_not_in_epss", "sql": "SELECT count(*) FROM t WHERE epss IS NULL", "info": True}],
        description="One row per CVE seen in EPSS/KEV/CSAF/CIAD with joined risk attributes."))

    ok = all(r["pass"] for r in res)
    print("vuln.py done:", "ALL PASS" if ok else "SOME FAILED")


if __name__ == "__main__":
    main()
