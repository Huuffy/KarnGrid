"""Precautions catalogue: D3FEND, NIST CSF 2.0, SP 800-53 r5, OWASP ASVS 5 / IoT / LLM / API,
CERT-In 50 controls, ATT&CK ICS mitigations, IEC 62443 clause ids -> unified catalog/control + catalog/control_map.

Usage: .venv\\Scripts\\python -I -X utf8 tools/data/process/cyber/catalog.py
Requires cyber/attack_ics_* (run attack_ics.py first).
"""
from __future__ import annotations

import json
import re
import sys
from collections import Counter, defaultdict
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import pyarrow as pa  # noqa: E402
import yaml  # noqa: E402

from _lake import PROC, RAW, ROOT, SEED, connect, write_dataset, write_json  # noqa: E402

sys.stdout.reconfigure(encoding="utf-8")
T = "cyber/catalog.py v1"
DEV = RAW / "devsecops"
HAND = Path(__file__).resolve().parent / "handcoded" / "catalogs.yaml"
D3 = DEV / "d3fend" / "d3fend.json"
CSF = DEV / "nist_csf2" / "NIST_CSF_v2.0_catalog.json"
SP = DEV / "nist_800_53r5" / "NIST_SP-800-53_rev5_catalog.json"
ASVS = DEV / "owasp_asvs5" / "asvs_5.0.0_en.flat.json"
CERTIN = SEED / "compliance_controls.csv"

S_D3 = {"path": "data/raw/devsecops/d3fend", "refetchable": True,
        "refetch": "curl -L -o data/raw/devsecops/d3fend/d3fend.json https://d3fend.mitre.org/ontologies/d3fend.json  (pin: https://d3fend.mitre.org/ontologies/d3fend/1.6.0/d3fend.json; verify URL)",
        "version": "1.6.0"}
S_CSF = {"path": "data/raw/devsecops/nist_csf2/NIST_CSF_v2.0_catalog.json", "refetchable": True,
         "refetch": "Download the CSF 2.0 OSCAL catalog JSON from NIST CPRT (csrc.nist.gov/projects/cprt) - exact URL not recorded at fetch time"}
S_SP = {"path": "data/raw/devsecops/nist_800_53r5/NIST_SP-800-53_rev5_catalog.json", "refetchable": True,
        "refetch": "curl -L -o data/raw/devsecops/nist_800_53r5/NIST_SP-800-53_rev5_catalog.json https://raw.githubusercontent.com/usnistgov/oscal-content/main/nist.gov/SP800-53/rev5/json/NIST_SP-800-53_rev5_catalog.json"}
S_ASVS = {"path": "data/raw/devsecops/owasp_asvs5/asvs_5.0.0_en.flat.json", "refetchable": True,
          "refetch": "curl -L -o data/raw/devsecops/owasp_asvs5/asvs_5.0.0_en.flat.json https://github.com/OWASP/ASVS/releases/download/v5.0.0_release/OWASP_Application_Security_Verification_Standard_5.0.0_en.flat.json  (verify release asset name)"}
S_SEED = {"path": "data/seed/compliance_controls.csv", "refetchable": False, "refetch": None, "note": "curated seed - never delete"}
S_HAND = {"path": "tools/data/process/cyber/handcoded/catalogs.yaml", "refetchable": False, "refetch": None, "note": "hand-encoded in repo"}
S_ATT = {"path": "data/processed/cyber/attack_ics_mitigation", "refetchable": True, "refetch": "tools/data/process/cyber/attack_ics.py"}


def L(v):
    return v if isinstance(v, list) else ([] if v is None else [v])


def S(v):
    """Coerce a JSON-LD literal (str / list / {"@value"}) to a single string."""
    if v is None:
        return None
    if isinstance(v, list):
        return "\n".join(x for x in (S(i) for i in v) if x)
    if isinstance(v, dict):
        return str(v.get("@value", v.get("@id", "")))
    return str(v)


def ids_of(v):
    return [x["@id"] for x in L(v) if isinstance(x, dict) and "@id" in x]


# ============================================================================ D3FEND
def parse_d3fend():
    g = json.load(open(D3, encoding="utf-8"))["@graph"]
    by = {n["@id"]: n for n in g}
    parents = {n["@id"]: [p for p in ids_of(n.get("rdfs:subClassOf")) if not p.startswith("_:")] for n in g}

    def restr(n):
        out = []
        for b in ids_of(n.get("rdfs:subClassOf")):
            bn = by.get(b)
            if bn and "owl:onProperty" in bn:
                tgt = bn.get("owl:someValuesFrom") or bn.get("owl:allValuesFrom") or bn.get("owl:hasValue")
                for t in ids_of(tgt):
                    out.append((bn["owl:onProperty"]["@id"], t))
        for k, v in n.items():
            if k.startswith("d3f:"):
                for t in ids_of(v):
                    out.append((k, t))
        return out

    anc_cache: dict[str, set] = {}

    def ancestors(i):
        if i in anc_cache:
            return anc_cache[i]
        seen, stack = set(), list(parents.get(i, []))
        while stack:
            p = stack.pop()
            if p in seen:
                continue
            seen.add(p)
            stack.extend(parents.get(p, []))
        anc_cache[i] = seen
        return seen

    artifact = {i for i in by if "d3f:DigitalArtifact" in ancestors(i) or i == "d3f:DigitalArtifact"}
    desc_count = Counter()
    for a in artifact:
        for p in ancestors(a):
            if p in artifact:
                desc_count[p] += 1

    tactics = {n["@id"]: S(n.get("rdfs:label")) for n in g if "d3f:DefensiveTactic" in L(n.get("@type"))}

    def own_arts(n):
        return sorted({(p, t) for p, t in restr(n) if t in artifact and p not in ("d3f:kb-reference",)})

    def tactic_of(i):
        chain = [i] + sorted(ancestors(i))
        for c in chain:
            for p, t in restr(by.get(c, {})):
                if p == "d3f:enables" and t in tactics:
                    return tactics[t]
        return None

    # countermeasure techniques only; D3A-* "analytic technique" individuals (clustering, regression, ...) are not countermeasures
    deftech = [n for n in g if "d3f:d3fend-id" in n and "d3f:DefensiveTechnique" in ancestors(n["@id"])]
    n_analytic = sum(1 for n in g if "d3f:d3fend-id" in n) - len(deftech)
    def_ids = {n["@id"] for n in deftech}
    techs = []
    def_arts = {}
    for n in deftech:
        i = n["@id"]
        arts = own_arts(n)
        inherited = False
        if not arts:
            for p in parents.get(i, []):
                if p in def_ids:
                    arts = own_arts(by[p])
                    inherited = bool(arts)
                    if arts:
                        break
        def_arts[n["d3f:d3fend-id"]] = arts
        par = next((by[p] for p in parents.get(i, []) if p in def_ids), None)
        techs.append({"d3fend_id": n["d3f:d3fend-id"], "iri": i, "label": S(n.get("rdfs:label")),
                      "definition": S(n.get("d3f:definition")), "tactic": tactic_of(i),
                      "parent_id": par["d3f:d3fend-id"] if par else None, "parent_label": S(par.get("rdfs:label")) if par else None,
                      "synonyms": [str(s) for s in L(n.get("d3f:synonym"))],
                      "artifacts": [f"{p.split(':')[1]} {t.split(':')[1]}" for p, t in arts], "artifacts_inherited": inherited,
                      "kb_article": S(n.get("d3f:kb-article")), "deprecated": bool(n.get("owl:deprecated"))})
    tac_rows = [{"tactic_iri": k, "tactic": v, "definition": S(by[k].get("d3f:definition")),
                 "display_order": by[k].get("d3f:display-order")} for k, v in tactics.items()]

    # offensive techniques
    off = {}
    for n in g:
        aid = n.get("d3f:attack-id")
        if not aid:
            continue
        arts = own_arts(n)
        off[str(aid)] = {"iri": n["@id"], "label": S(n.get("rdfs:label")), "arts": arts}
    for aid, o in off.items():  # sub-techniques inherit parent artifacts when they have none
        if not o["arts"] and "." in aid and aid.split(".")[0] in off:
            o["arts"] = off[aid.split(".")[0]]["arts"]
            o["inherited"] = True

    # inference: defensive artifact == offensive artifact, or one is a subclass of the other
    amap = []
    for did, darts in def_arts.items():
        for dp, da in darts:
            for aid, o in off.items():
                for op, oa in o["arts"]:
                    if oa == da:
                        kind, general = "exact", da
                    elif da in ancestors(oa):
                        kind, general = "off_artifact_narrower", da
                    elif oa in ancestors(da):
                        kind, general = "def_artifact_narrower", oa
                    else:
                        continue
                    amap.append({"d3fend_id": did, "attack_id": aid, "attack_label": o["label"],
                                 "def_property": dp.split(":")[1], "def_artifact": da.split(":")[1],
                                 "off_property": op.split(":")[1], "off_artifact": oa.split(":")[1],
                                 "match": kind, "general_artifact": general.split(":")[1],
                                 "general_artifact_descendants": desc_count.get(general, 0),
                                 "off_artifacts_inherited": bool(o.get("inherited"))})
    # NIST 800-53 <-> D3FEND (skos-style links on NISTControl individuals)
    nist = []
    for n in g:
        if "d3f:NISTControl" not in L(n.get("@type")):
            continue
        for rel in ("d3f:broader", "d3f:narrower", "d3f:related", "d3f:exactly"):
            for t in ids_of(n.get(rel)):
                tn = by.get(t, {})
                if "d3f:d3fend-id" in tn:
                    nist.append({"control": S(n.get("rdfs:label")), "control_name": S(n.get("d3f:control-name")),
                                 "rel": rel.split(":")[1], "d3fend_id": tn["d3f:d3fend-id"]})
    return techs, tac_rows, amap, nist, len(off), n_analytic


# ============================================================================ OSCAL
def walk(cs, parent=None):
    for x in cs:
        yield x, parent
        yield from walk(x.get("controls", []), x)


def prose(parts, params, depth=0):
    out = []
    for p in parts or []:
        lab = next((q["value"] for q in p.get("props", []) if q["name"] == "label"), "")
        txt = p.get("prose", "")
        txt = re.sub(r"\{\{ insert: param, ([^ }]+) \}\}", lambda m: params.get(m.group(1), "[Assignment]"), txt)
        line = ("  " * depth + (lab + " " if lab else "") + txt).rstrip()
        if line.strip():
            out.append(line)
        out.extend(prose(p.get("parts"), params, depth + 1))
    return out


def parse_csf():
    c = json.load(open(CSF, encoding="utf-8"))["catalog"]
    rows, links = [], []
    for g in c["groups"]:
        rows.append({"csf_id": g["id"], "level": "function", "function": g["id"], "category": None, "title": g["title"].title(),
                     "statement": next((p.get("prose") for p in g.get("parts", []) if p["name"] == "overview"), None),
                     "examples": [], "withdrawn": False, "risk_party": []})
        for x, par in walk(g.get("controls", [])):
            props = x.get("props", [])
            st = next((p.get("prose") for p in x.get("parts", []) if p["name"] == "statement"), None)
            rows.append({"csf_id": x["id"], "level": x["class"], "function": g["id"],
                         "category": x["id"] if x["class"] == "category" else x["id"].split("-")[0],
                         "title": x.get("title") if x["class"] == "category" else st, "statement": st,
                         "examples": [p.get("prose") for p in x.get("parts", []) if p["name"] == "guidance"],
                         "withdrawn": any(p["name"] == "status" and p["value"] == "withdrawn" for p in props),
                         "risk_party": [p["value"] for p in props if p["name"] == "marking"]})
            for ln in x.get("links", []):
                links.append({"src": x["id"], "dst": ln["href"].lstrip("#"), "rel": ln.get("rel")})
    return rows, links, c["metadata"].get("version")


def sp_label(x):
    return next((p["value"] for p in x.get("props", []) if p["name"] == "label" and "class" not in p), x["id"].upper())


def parse_sp():
    c = json.load(open(SP, encoding="utf-8"))["catalog"]
    id2label = {}
    allc = []
    for g in c["groups"]:
        for x, par in walk(g.get("controls", [])):
            id2label[x["id"]] = sp_label(x)
            allc.append((g, x, par))
    rows, links = [], []
    for g, x, par in allc:
        params = {}
        for p in x.get("params", []):
            if "select" in p:
                params[p["id"]] = "[Selection: " + "; ".join(p["select"].get("choice", [])) + "]"
            else:
                params[p["id"]] = f"[Assignment: {p.get('label', p['id'])}]"
        st = "\n".join(prose([q for q in x.get("parts", []) if q["name"] == "statement"], params))
        gd = "\n".join(prose([q for q in x.get("parts", []) if q["name"] == "guidance"], params))
        props = x.get("props", [])
        status = next((p["value"] for p in props if p["name"] == "status"), "active")
        rows.append({"control_id": id2label[x["id"]], "oscal_id": x["id"], "family": g["id"].upper(), "family_title": g["title"],
                     "title": x["title"], "is_enhancement": par is not None, "parent_id": id2label[par["id"]] if par else None,
                     "status": status, "statement": st or None, "guidance": gd or None,
                     "implementation_level": [p["value"] for p in props if p["name"] == "implementation-level"],
                     "contributes_to_assurance": any(p["name"] == "contributes-to-assurance" for p in props)})
        for ln in x.get("links", []):
            h = ln["href"].lstrip("#")
            if ln.get("rel") in ("related", "incorporated-into", "moved-to") and h in id2label:
                links.append({"src": id2label[x["id"]], "dst": id2label[h], "rel": ln["rel"]})
    return rows, links, c["metadata"].get("version")


# ============================================================================ main
def main() -> None:
    con = connect()
    hand = yaml.safe_load(open(HAND, encoding="utf-8"))
    res = []

    def put(name, rows_or_sql, pk, sort, cols, sources, lic, cit, checks=None, desc="", rows_in=None):
        if isinstance(rows_or_sql, list):
            con.register(f"c_{name}", pa.Table.from_pylist(rows_or_sql))
            sql, rows_in = f"SELECT * FROM c_{name}", len(rows_or_sql)
        else:
            sql = rows_or_sql
        res.append(write_dataset(con, "catalog", name, sql, sort_by=sort, pk=pk, columns=cols, sources=sources,
                                 rows_in=rows_in, transform=T, licence=lic, citation=cit, checks=checks, description=desc))

    # ---------------- D3FEND
    techs, tacs, amap, nist, n_off, n_analytic = parse_d3fend()
    lic_d3 = "MITRE D3FEND - MIT-style licence, attribution required"
    cit_d3 = "MITRE D3FEND v1.6.0 ontology (2026-08-31)"
    put("d3fend_tactic", tacs, ["tactic"], ["display_order"], {"tactic_iri": "IRI", "tactic": "tactic", "definition": "definition", "display_order": "UI order"},
        [S_D3], lic_d3, cit_d3, desc="D3FEND defensive tactics.")
    put("d3fend_technique", techs, ["d3fend_id"], ["d3fend_id"],
        {"d3fend_id": "D3- id", "iri": "ontology IRI", "label": "label", "definition": "definition", "tactic": "D3FEND tactic (via enables, inherited)",
         "parent_id": "parent technique id", "parent_label": "parent label", "synonyms": "synonyms",
         "artifacts": "'<property> <DigitalArtifact>' pairs the technique acts on", "artifacts_inherited": "artifacts taken from the parent technique",
         "kb_article": "KB article markdown", "deprecated": "owl:deprecated"},
        [S_D3], lic_d3, cit_d3,
        checks=[{"name": "without_tactic", "sql": "SELECT count(*) FROM t WHERE tactic IS NULL", "op": "<=", "value": 5},
                {"name": "excluded_d3a_analytic_individuals", "sql": f"SELECT {n_analytic}", "info": True},
                {"name": "with_artifacts", "sql": "SELECT count(*) FROM t WHERE len(artifacts)>0", "info": True},
                {"name": "by_tactic", "sql": "SELECT string_agg(coalesce(tactic,'?')||'='||n, ', ') FROM (SELECT tactic, count(*) n FROM t GROUP BY 1 ORDER BY 2 DESC)", "info": True}],
        desc="D3FEND countermeasure techniques with tactic.")
    put("d3fend_attack_map", amap, ["d3fend_id", "attack_id", "def_property", "def_artifact", "off_property", "off_artifact"],
        ["attack_id", "d3fend_id"],
        {"d3fend_id": "D3FEND technique", "attack_id": "ATT&CK / ATLAS / other offensive id as in D3FEND", "attack_label": "offensive label",
         "def_property": "defensive relation (analyzes, hardens, ...)", "def_artifact": "artifact the defence acts on",
         "off_property": "offensive relation (modifies, produces, ...)", "off_artifact": "artifact the attack acts on",
         "match": "exact / off_artifact_narrower / def_artifact_narrower", "general_artifact": "the more general artifact of the pair",
         "general_artifact_descendants": "number of artifact subclasses under general_artifact (genericity)",
         "off_artifacts_inherited": "offensive artifacts taken from parent technique"},
        [S_D3], lic_d3, cit_d3 + " - inferred via shared digital artifacts (same method as d3fend.mitre.org inferred relationships)",
        checks=[{"name": "by_match", "sql": "SELECT string_agg(match||'='||n, ', ') FROM (SELECT match, count(*) n FROM t GROUP BY 1)", "info": True},
                {"name": "distinct_attack_ids", "sql": "SELECT count(DISTINCT attack_id) FROM t", "info": True},
                {"name": "distinct_ics_attack_ids", "sql": "SELECT count(DISTINCT attack_id) FROM t WHERE attack_id LIKE 'T08%'", "info": True},
                {"name": "offensive_techniques_in_ontology", "sql": f"SELECT {n_off}", "info": True}],
        desc="ATT&CK<->D3FEND inferred from the ontology (no API).")
    put("d3fend_nist_map", nist, ["control", "rel", "d3fend_id"], ["control", "d3fend_id"],
        {"control": "SP 800-53 r5 control label", "control_name": "control name", "rel": "broader / narrower / related / exactly (as on the control individual)",
         "d3fend_id": "D3FEND technique"}, [S_D3], lic_d3, cit_d3, desc="NIST 800-53 r5 <-> D3FEND links in the ontology.")

    # ---------------- NIST CSF 2.0
    csf_rows, csf_links, csf_ver = parse_csf()
    lic_nist = "Public domain (NIST, US Government work)"
    put("nist_csf2", csf_rows, ["csf_id"], ["csf_id"],
        {"csf_id": "function / category / subcategory id", "level": "function / category / subcategory", "function": "function id",
         "category": "category id", "title": "title (subcategory: its statement)", "statement": "outcome statement",
         "examples": "implementation examples", "withdrawn": "withdrawn (CSF 1.1 carry-over)", "risk_party": "1st/3rd party risk markings"},
        [S_CSF], lic_nist, f"NIST CSF 2.0 OSCAL catalog (metadata version {csf_ver})",
        checks=[{"name": "functions==6", "sql": "SELECT count(*) FROM t WHERE level='function'", "op": "==", "value": 6},
                {"name": "active_subcategories==106", "sql": "SELECT count(*) FROM t WHERE level='subcategory' AND NOT withdrawn", "op": "==", "value": 106},
                {"name": "has_800_53_links", "sql": "SELECT 0", "info": True}],
        desc="NIST CSF 2.0 functions, categories and subcategories.")

    # ---------------- SP 800-53 r5
    sp_rows, sp_links, sp_ver = parse_sp()
    put("nist_800_53r5", sp_rows, ["control_id"], ["family", "oscal_id"],
        {"control_id": "label e.g. AC-2(1)", "oscal_id": "OSCAL id", "family": "family id", "family_title": "family title", "title": "title",
         "is_enhancement": "control enhancement", "parent_id": "base control for enhancements", "status": "active / withdrawn",
         "statement": "statement with parameters rendered as [Assignment]/[Selection]", "guidance": "discussion",
         "implementation_level": "organization / system", "contributes_to_assurance": "assurance flag"},
        [S_SP], lic_nist, f"NIST SP 800-53 Rev. 5 OSCAL catalog v{sp_ver}",
        checks=[{"name": "rows==1196", "sql": "SELECT count(*) FROM t", "op": "==", "value": 1196},
                {"name": "active", "sql": "SELECT count(*) FROM t WHERE status<>'withdrawn'", "info": True}],
        desc="NIST SP 800-53 r5 controls and enhancements with text.")

    # ---------------- ASVS 5
    asvs = json.load(open(ASVS, encoding="utf-8"))["requirements"]
    asvs_rows = [{"req_id": r["req_id"], "chapter_id": r["chapter_id"], "chapter_name": r["chapter_name"], "section_id": r["section_id"],
                  "section_name": r["section_name"], "description": r["req_description"], "level": int(r["L"]) if str(r.get("L", "")).isdigit() else None}
                 for r in asvs]
    put("owasp_asvs5", asvs_rows, ["req_id"], ["chapter_id", "section_id", "req_id"],
        {"req_id": "requirement id", "chapter_id": "chapter", "chapter_name": "chapter name", "section_id": "section", "section_name": "section name",
         "description": "requirement text", "level": "ASVS level 1-3"},
        [S_ASVS], "CC BY-SA 4.0 (OWASP)", "OWASP ASVS 5.0.0",
        checks=[{"name": "level_null", "sql": "SELECT count(*) FROM t WHERE level IS NULL", "op": "==", "value": 0}],
        desc="OWASP ASVS 5.0 requirements.")

    # ---------------- hand-encoded OWASP top-10s
    top = []
    for key in ("owasp_iot_2018", "owasp_llm_2025", "owasp_api_2023"):
        h = hand[key]
        for i, (k, v) in enumerate(h["items"].items(), 1):
            top.append({"list": key, "framework": h["framework"], "version": h["version"], "item_id": k, "rank": i, "title": v})
    put("owasp_top10", top, ["list", "item_id"], ["list", "rank"],
        {"list": "list key", "framework": "framework", "version": "version", "item_id": "item id", "rank": "rank", "title": "official title"},
        [S_HAND], "CC BY-SA 4.0 (OWASP); titles only", "OWASP IoT Top 10 2018; OWASP LLM Top 10 2025; OWASP API Security Top 10 2023",
        checks=[{"name": "rows==30", "sql": "SELECT count(*) FROM t", "op": "==", "value": 30}], desc="Hand-encoded OWASP Top 10 lists.")

    # ---------------- CERT-In 50
    put("certin_control",
        f"SELECT * FROM read_csv('{CERTIN.as_posix()}', header=true, quote='\"', all_varchar=true) ",
        ["control_id"], ["control_id"],
        {"control_id": "Karna control id", "area": "CERT-In area", "title": "title", "source_document": "source documents",
         "clause": "clauses", "check_type": "automated / hybrid / manual_attestation", "evidence_query": "evidence logic", "weight": "weight"},
        [S_SEED], "Karna curated (from public CERT-In/CEA/MoP documents)", "data/seed/compliance_controls.csv",
        checks=[{"name": "rows==50", "sql": "SELECT count(*) FROM t", "op": "==", "value": 50},
                {"name": "areas==5", "sql": "SELECT count(DISTINCT area) FROM t", "op": "==", "value": 5}],
        desc="CERT-In / CEA 50 controls in five areas.", rows_in=50)

    # ================================================================ unified control
    att = PROC / "cyber"
    mit = con.execute(f"SELECT mitigation_id, name, description, labels, status FROM read_parquet('{(att/'attack_ics_mitigation'/'part-0.parquet').as_posix()}')").fetchall()
    tech = {r[0]: r for r in con.execute(f"SELECT technique_id, name, status FROM read_parquet('{(att/'attack_ics_technique'/'part-0.parquet').as_posix()}')").fetchall()}
    revoked = dict(con.execute(f"SELECT old_id, new_id FROM read_parquet('{(att/'attack_ics_revoked_map'/'part-0.parquet').as_posix()}') WHERE change='revoked'").fetchall())
    mrel = con.execute(f"SELECT src_id, dst_id, dst_status FROM read_parquet('{(att/'attack_ics_relationship'/'part-0.parquet').as_posix()}') WHERE relationship_type='mitigates'").fetchall()
    certin = con.execute(f"SELECT control_id, area, title, source_document, clause FROM read_parquet('{(PROC/'catalog'/'certin_control'/'part-0.parquet').as_posix()}')").fetchall()
    sp_ids = {r["control_id"] for r in sp_rows}
    csf_ids = {r["csf_id"] for r in csf_rows}
    tac2fn = hand["d3fend_tactic_to_csf_function"]

    ctrl, cmap = [], []

    def C(framework, version, nid, title, text, fn, scope, extra=None):
        ctrl.append({"uid": f"{framework}:{nid}", "framework": framework, "version": version, "native_id": nid, "title": title,
                     "text": text, "csf_function": fn, "asset_scope": scope, "status": (extra or {}).get("status", "active")})

    def M(src, dst, rel, source, strength=None, note=None):
        cmap.append({"src_uid": src, "dst_uid": dst, "rel": rel, "source": source, "strength": strength, "note": note})

    for r in csf_rows:
        C("csf2", "2.0", r["csf_id"], r["title"], r["statement"], r["function"], ["IT", "OT", "cloud", "code", "LLM"],
          {"status": "withdrawn" if r["withdrawn"] else "active"})
    for r in sp_rows:
        C("sp800-53r5", "5.2.0", r["control_id"], r["title"], r["statement"], None, ["IT", "OT", "cloud"], {"status": r["status"]})
    for t in techs:
        C("d3fend", "1.6.0", t["d3fend_id"], t["label"], t["definition"], tac2fn.get(t["tactic"]), ["IT", "OT", "cloud"],
          {"status": "deprecated" if t["deprecated"] else "active"})
    for m in mit:
        C("attack-ics-mitigation", "ICS", m[0], m[1], m[2], None, ["OT"], {"status": m[4]})
    for r in asvs_rows:
        C("asvs5", "5.0.0", r["req_id"], f"{r['section_name']} ({r['req_id']})", r["description"], "PR", ["code"])
    for key in ("owasp_iot_2018", "owasp_llm_2025", "owasp_api_2023"):
        h = hand[key]
        for k, v in h["items"].items():
            C(h["framework"] + h["version"], h["version"], k, v, None, None, h["asset_scope"])
    for cid, area, title, srcdoc, clause in certin:
        C("certin", "karna-50", cid, title, f"{srcdoc} | {clause}", tac2fn.get("x"), ["OT"] if area == "iot_security" else ["IT", "OT"])

    # IEC 62443 clause ids from ATT&CK mitigation labels (no text: paywalled)
    iec_ids = set()
    for m in mit:
        for lab in m[3]:
            mm = re.match(r"IEC 62443-(\d-\d):(\d{4}) - (.+)", lab)
            if mm:
                for clause in re.split(r";\s*", mm.group(3)):
                    nid = f"{mm.group(1)}:{clause.strip()}"
                    iec_ids.add((nid, mm.group(2)))
                    M(f"attack-ics-mitigation:{m[0]}", f"iec62443:{nid}", "related_to", "mitre_attack_ics_labels")
            mm = re.match(r"NIST SP 800-53 Rev\. (\d) - (.+)", lab)
            if mm:
                for cid in re.split(r";\s*", mm.group(2)):
                    cid = cid.strip()
                    if mm.group(1) == "5":
                        M(f"attack-ics-mitigation:{m[0]}", f"sp800-53r5:{cid}", "related_to", "mitre_attack_ics_labels",
                          note=None if cid in sp_ids else "control id not found in r5 catalog")
                    else:
                        M(f"attack-ics-mitigation:{m[0]}", f"sp800-53r4:{cid}", "related_to", "mitre_attack_ics_labels", note="Rev. 4 label; not resolved to r5")
    for nid, yr in sorted(iec_ids):
        C("iec62443", yr, nid, f"IEC 62443-{nid.split(':')[0]} {nid.split(':')[1]}", None, None, ["OT"])

    # ATT&CK mitigates (to current technique ids)
    for src, dst, st in mrel:
        cur = revoked.get(dst, dst)
        M(f"attack-ics-mitigation:{src}", f"attack-ics:{cur}", "mitigates", "mitre_attack_ics",
          note=None if cur == dst else f"revoked {dst} -> {cur}")
    # D3FEND <-> ATT&CK (inferred). Keep exact + narrower matches whose general artifact has <=50 subclasses (drops File, Software, Resource, DigitalArtifact).
    seen = set()
    for a in amap:
        if a["match"] != "exact" and a["general_artifact_descendants"] > 50:
            continue
        aid = a["attack_id"]
        if re.fullmatch(r"T0\d{3}(\.\d{3})?", aid) or re.fullmatch(r"T169\d(\.\d{3})?", aid):
            dom, aid2 = "attack-ics", revoked.get(aid, aid)
        elif re.fullmatch(r"T1\d{3}(\.\d{3})?", aid):
            dom, aid2 = "attack-ent", aid
        elif aid.startswith("AML."):
            dom, aid2 = "atlas", aid
        else:
            dom, aid2 = "attack-other", aid
        key = (a["d3fend_id"], dom, aid2)
        if key in seen:
            continue
        seen.add(key)
        M(f"d3fend:{a['d3fend_id']}", f"{dom}:{aid2}", "counters", "d3fend_inferred_artifact",
          strength="exact" if a["match"] == "exact" else "subclass", note=f"{a['def_artifact']}~{a['off_artifact']}")
    # D3FEND <-> 800-53
    for r in nist:
        M(f"sp800-53r5:{r['control']}", f"d3fend:{r['d3fend_id']}", r["rel"], "d3fend_ontology",
          note=None if r["control"] in sp_ids else "control id not found in r5 catalog")
    # OSCAL internal
    for ln in csf_links:
        M(f"csf2:{ln['src']}", f"csf2:{ln['dst']}", ln["rel"], "nist_oscal")
    for ln in sp_links:
        M(f"sp800-53r5:{ln['src']}", f"sp800-53r5:{ln['dst']}", ln["rel"], "nist_oscal")
    for r in sp_rows:
        if r["parent_id"]:
            M(f"sp800-53r5:{r['control_id']}", f"sp800-53r5:{r['parent_id']}", "enhancement_of", "nist_oscal")
    for r in csf_rows:
        if r["level"] == "subcategory":
            M(f"csf2:{r['csf_id']}", f"csf2:{r['category']}", "part_of", "nist_oscal")
        elif r["level"] == "category":
            M(f"csf2:{r['csf_id']}", f"csf2:{r['function']}", "part_of", "nist_oscal")
    # CERT-In -> CSF (Karna starter mapping)
    bad_csf = []
    for cid, subs in hand["certin_to_csf2"].items():
        for i, s in enumerate(subs):
            if s not in csf_ids:
                bad_csf.append(s)
            M(f"certin:{cid}", f"csf2:{s}", "maps_to", "karna_mapping", strength="primary" if i == 0 else "secondary")
    # fill csf_function for CERT-In from primary mapping
    prim = {cid: subs[0].split(".")[0] for cid, subs in hand["certin_to_csf2"].items()}
    for c in ctrl:
        if c["framework"] == "certin":
            c["csf_function"] = prim.get(c["native_id"])

    uids = {c["uid"] for c in ctrl}
    for m in cmap:
        m["src_in_catalog"] = m["src_uid"] in uids
        m["dst_in_catalog"] = m["dst_uid"] in uids
        m["dst_kind"] = "threat_technique" if m["dst_uid"].split(":")[0] in ("attack-ics", "attack-ent", "atlas", "attack-other") else "control"
    # dedupe
    uniq = {}
    for m in cmap:
        uniq.setdefault((m["src_uid"], m["dst_uid"], m["rel"], m["source"]), m)
    cmap = list(uniq.values())

    put("control", ctrl, ["uid"], ["framework", "native_id"],
        {"uid": "<framework>:<native_id>", "framework": "csf2 / sp800-53r5 / d3fend / attack-ics-mitigation / asvs5 / owasp-iot2018 / owasp-llm2025 / owasp-api2023 / certin / iec62443",
         "version": "framework version", "native_id": "id in its framework", "title": "title", "text": "statement / definition text (IEC 62443: none, paywalled)",
         "csf_function": "GV/ID/PR/DE/RS/RC: native for CSF; via primary karna_mapping for CERT-In; D3FEND via tactic heuristic; ASVS=PR; else null",
         "asset_scope": "IT / OT / cloud / code / LLM", "status": "active / withdrawn / deprecated"},
        [S_CSF, S_SP, S_D3, S_ASVS, S_SEED, S_HAND, S_ATT], "mixed: see per-framework datasets", "Karna unified precautions catalogue",
        checks=[{"name": "by_framework", "sql": "SELECT string_agg(framework||'='||n, ', ') FROM (SELECT framework, count(*) n FROM t GROUP BY 1 ORDER BY 1)", "info": True}],
        desc="Unified precautions catalogue (CSF 2.0 is the hub).")
    put("control_map", cmap, ["src_uid", "dst_uid", "rel", "source"], ["source", "src_uid", "dst_uid"],
        {"src_uid": "source control uid", "dst_uid": "target uid (control or ATT&CK/ATLAS technique)", "rel": "relation",
         "source": "mitre_attack_ics / mitre_attack_ics_labels / d3fend_inferred_artifact / d3fend_ontology / nist_oscal / karna_mapping",
         "strength": "primary/secondary (karna_mapping); exact/subclass (d3fend inference)", "note": "provenance note",
         "src_in_catalog": "src uid exists in catalog/control", "dst_in_catalog": "dst uid exists in catalog/control",
         "dst_kind": "control / threat_technique"},
        [S_D3, S_CSF, S_SP, S_HAND, S_ATT], "mixed", "Karna crosswalk",
        checks=[{"name": "certin_csf_ids_valid", "sql": f"SELECT {len(bad_csf)}", "op": "==", "value": 0},
                {"name": "certin_controls_mapped", "sql": "SELECT count(DISTINCT src_uid) FROM t WHERE source='karna_mapping'", "op": "==", "value": 50},
                {"name": "dangling_control_dst", "sql": "SELECT count(*) FROM t WHERE dst_kind='control' AND NOT dst_in_catalog", "info": True},
                {"name": "by_source", "sql": "SELECT string_agg(source||'='||n, ', ') FROM (SELECT source, count(*) n FROM t GROUP BY 1 ORDER BY 2 DESC)", "info": True}],
        desc="Crosswalk edges between controls and to ATT&CK techniques.")

    # ================================================================ coverage report
    ext = [m for m in cmap if m["source"] != "nist_oscal"]  # cross-framework edges only
    touched = defaultdict(set)
    for m in ext:
        for u in (m["src_uid"], m["dst_uid"]):
            if u in uids:
                touched[u.split(":")[0]].add(u)
    rep = {"generated_by": T, "frameworks": {}, "crosswalk_edges_by_source": dict(Counter(m["source"] for m in cmap)),
           "note": "mapped = appears in at least one cross-framework control_map edge (nist_oscal intra-framework edges excluded)"}
    for fw, n in sorted(Counter(c["framework"] for c in ctrl).items()):
        active = sum(1 for c in ctrl if c["framework"] == fw and c["status"] == "active")
        rep["frameworks"][fw] = {"controls": n, "active": active, "mapped": len(touched[fw]), "orphan": n - len(touched[fw]),
                                 "pct_mapped": round(100 * len(touched[fw]) / n, 1)}
    act_ics = [k for k, v in tech.items() if v[2] == "active"]
    mitigated = {m["dst_uid"].split(":", 1)[1] for m in cmap if m["source"] == "mitre_attack_ics"}
    d3_ics = {m["dst_uid"].split(":", 1)[1] for m in cmap if m["source"] == "d3fend_inferred_artifact" and m["dst_uid"].startswith("attack-ics:")}
    rep["attack_ics_active_techniques"] = {
        "total": len(act_ics), "with_mitigation": len([t for t in act_ics if t in mitigated]),
        "with_d3fend_countermeasure": len([t for t in act_ics if t in d3_ics]),
        "without_any": sorted(t for t in act_ics if t not in mitigated and t not in d3_ics)}
    csf_sub_active = {r["csf_id"] for r in csf_rows if r["level"] == "subcategory" and not r["withdrawn"]}
    hit = {m["dst_uid"].split(":", 1)[1] for m in cmap if m["source"] == "karna_mapping"}
    rep["certin_to_csf"] = {"certin_controls": 50, "mapped": len(hand["certin_to_csf2"]), "csf_subcategories_hit": len(hit),
                            "csf_active_subcategories": len(csf_sub_active), "pct_csf_hit": round(100 * len(hit & csf_sub_active) / len(csf_sub_active), 1),
                            "by_function": dict(Counter(s.split(".")[0] for s in hit))}
    rep["not_derivable"] = [
        "CSF 2.0 <-> SP 800-53 r5: the CSF OSCAL catalog has no 800-53 links (only internal incorporated_into); needs NIST OLIR / CPRT informative-reference export",
        "ATT&CK <-> D3FEND official mapping is served per technique by the D3FEND API; here it is inferred offline from shared digital artifacts in the ontology",
        "ATT&CK ICS <-> 800-53 (CTID Mappings Explorer) not downloaded; only the 800-53 labels on ICS mitigations are used",
        "IEC 62443 clause text is paywalled: clause ids only (from ATT&CK mitigation labels)",
        "CIS Controls v8.1, CISA CPG 2.0, CEA 2021/2026 not in the raw set",
        "OWASP IoT/LLM/API Top 10: no official crosswalk to CSF/800-53; left unmapped (orphans)",
        "ASVS 5.0 has no CWE/NIST mapping in the flat JSON"]
    write_json(PROC / "catalog" / "coverage_report.json", rep)
    print(json.dumps({k: v for k, v in rep.items() if k in ("frameworks", "attack_ics_active_techniques", "certin_to_csf")}, indent=1)[:3000])
    print("catalog.py done:", "ALL PASS" if all(r["pass"] for r in res) else "SOME FAILED")


if __name__ == "__main__":
    main()
