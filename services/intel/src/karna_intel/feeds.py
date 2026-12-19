"""Feed parsers: each turns one recorded or freshly fetched feed body into normalised intel items or IOCs.

Pure functions over bytes/str; no network here (fetching with conditional GETs lives in karna_intel.fetch). Tests
run every parser on the recorded snapshots in karna_intel/replay/ (recorded fixtures for external sites).

Item schema: id, source, kind, published (ISO-8601 UTC), title, url, summary, cves, vendors, products, cwes,
techniques, categories, purls, severity, cvss, aliases.
News items keep headline + link only; entities are extracted from the description but it is not stored.
"""
from __future__ import annotations

import yaml
from pathlib import Path
import email.utils
import hashlib
import html
import json
import re
from datetime import datetime, timezone
from typing import Any, Callable

from defusedxml import ElementTree as ET

CVE_RE = re.compile(r"\bCVE-\d{4}-\d{4,7}\b", re.I)
CWE_RE = re.compile(r"\bCWE-\d{1,5}\b", re.I)
TECH_RE = re.compile(r"\bT[01]\d{3}(?:\.\d{3})?\b")
TAG_RE = re.compile(r"<[^>]+>")
ATOM = "{http://www.w3.org/2005/Atom}"


def _text(s: str | None) -> str:
    if not s:
        return ""
    s = html.unescape(TAG_RE.sub(" ", html.unescape(s)))
    return re.sub(r"\s+", " ", s).strip()


def _iso(v: Any) -> str | None:
    if v is None or v == "":
        return None
    d: datetime | None = v if isinstance(v, datetime) else None
    if d is None:
        s = str(v).strip()
        try:
            d = email.utils.parsedate_to_datetime(s)
        except (TypeError, ValueError, IndexError):
            try:
                d = datetime.fromisoformat(s.replace("Z", "+00:00").replace(" ", "T", 1))
            except ValueError:
                return None
    if d.tzinfo is None:
        d = d.replace(tzinfo=timezone.utc)
    return d.astimezone(timezone.utc).isoformat()


def _uniq(xs: Any) -> list[str]:
    out: list[str] = []
    for x in xs:
        if x and x not in out:
            out.append(x)
    return out


def cves_in(text: str) -> list[str]:
    return _uniq(m.upper() for m in CVE_RE.findall(text or ""))


def cwes_in(text: str) -> list[str]:
    return _uniq(m.upper() for m in CWE_RE.findall(text or ""))


def techniques_in(text: str) -> list[str]:
    return _uniq(TECH_RE.findall(text or ""))


def item_id(source: str, key: str) -> str:
    return hashlib.sha1(f"{source}|{key}".encode()).hexdigest()[:20]


def _item(source: str, kind: str, key: str, **kw: Any) -> dict[str, Any]:
    base = {"id": item_id(source, key), "source": source, "kind": kind, "published": None, "title": "", "url": None,
            "summary": None, "cves": [], "vendors": [], "products": [], "cwes": [], "techniques": [],
            "categories": [], "purls": [], "severity": None, "cvss": None, "aliases": []}
    base.update(kw)
    return base


def _sev_from_cvss(s: float | None) -> str | None:
    if s is None:
        return None
    return "critical" if s >= 9 else "high" if s >= 7 else "medium" if s >= 4 else "low" if s > 0 else None


# ---------------------------------------------------------------- GitHub Security Advisories (REST /advisories)
def parse_ghsa(body: bytes | str) -> list[dict[str, Any]]:
    out = []
    for a in json.loads(body):
        if a.get("withdrawn_at"):
            continue
        ids = [i["value"] for i in a.get("identifiers", [])]
        cves = _uniq([a.get("cve_id")] + [i for i in ids if i.upper().startswith("CVE-")])
        pkgs = [v.get("package") or {} for v in a.get("vulnerabilities", [])]
        purls = _uniq(f"pkg:{p.get('ecosystem', '').lower()}/{p.get('name')}" for p in pkgs if p.get("name"))
        fixed = _uniq(v.get("first_patched_version") for v in a.get("vulnerabilities", []))
        score = ((a.get("cvss_severities") or {}).get("cvss_v3") or {}).get("score") or (a.get("cvss") or {}).get("score")
        out.append(_item("ghsa", "package_advisory", a["ghsa_id"], published=_iso(a.get("published_at")),
                         title=a.get("summary") or a["ghsa_id"], url=a.get("html_url"),
                         summary=_text(a.get("description"))[:600], cves=cves, aliases=_uniq(ids),
                         products=_uniq(p.get("name") for p in pkgs), purls=purls,
                         cwes=_uniq(c.get("cwe_id") for c in a.get("cwes", [])), severity=a.get("severity"),
                         cvss=score or None, fixed_versions=fixed))
    return out


# ---------------------------------------------------------------- OSV (api.osv.dev /v1/query)
def parse_osv(body: bytes | str) -> list[dict[str, Any]]:
    out = []
    for v in json.loads(body).get("vulns", []):
        aliases = _uniq([v["id"]] + v.get("aliases", []))
        pk = [a.get("package") or {} for a in v.get("affected", [])]
        fixed = []
        for a in v.get("affected", []):
            for r in a.get("ranges", []):
                fixed += [e["fixed"] for e in r.get("events", []) if "fixed" in e]
        ds = v.get("database_specific") or {}
        out.append(_item("osv", "package_advisory", v["id"], published=_iso(v.get("published")),
                         title=v.get("summary") or v["id"], url=f"https://osv.dev/vulnerability/{v['id']}",
                         summary=_text(v.get("details"))[:600], cves=[a for a in aliases if a.startswith("CVE-")],
                         aliases=aliases, products=_uniq(p.get("name") for p in pk),
                         purls=_uniq(f"pkg:{p.get('ecosystem', '').lower()}/{p.get('name')}" for p in pk if p.get("name")),
                         cwes=ds.get("cwe_ids") or [], severity=(ds.get("severity") or "").lower() or None,
                         fixed_versions=_uniq(fixed)))
    return out


# ---------------------------------------------------------------- CISA ICS advisories (RSS)
def parse_cisa_ics_rss(body: bytes | str) -> list[dict[str, Any]]:
    root = ET.fromstring(body)
    out = []
    for it in root.iter("item"):
        link = (it.findtext("link") or "").strip()
        title = _text(it.findtext("title"))
        desc = _text(it.findtext("description"))
        adv = (link.rstrip("/").rsplit("/", 1)[-1] or title).upper()
        out.append(_item("cisa_ics", "ics_advisory", adv, published=_iso(it.findtext("pubDate")), title=title, url=link,
                         summary=desc[:600], cves=cves_in(desc), cwes=cwes_in(desc), aliases=[adv],
                         vendor_hint=title.split(" ")[0] if title else None))
    return out


# ---------------------------------------------------------------- CSAF 2.0 (CISA ICS advisory JSON)
def parse_csaf(body: bytes | str) -> list[dict[str, Any]]:
    d = json.loads(body)
    doc = d["document"]
    tid = doc["tracking"]["id"]
    vendors, products = [], []

    def walk(b: dict[str, Any], vendor: str | None = None) -> None:
        cat, name = b.get("category"), b.get("name")
        if cat == "vendor":
            vendor = name
            vendors.append(name)
        if cat == "product_name":
            products.append(name)
        for c in b.get("branches", []) or []:
            walk(c, vendor)

    for b in (d.get("product_tree") or {}).get("branches", []):
        walk(b)
    cves, cwes, scores = [], [], []
    for v in d.get("vulnerabilities", []):
        if v.get("cve"):
            cves.append(v["cve"])
        if (v.get("cwe") or {}).get("id"):
            cwes.append(v["cwe"]["id"])
        for s in v.get("scores", []):
            bs = (s.get("cvss_v3") or {}).get("baseScore")
            if bs is not None:
                scores.append(float(bs))
    notes = " ".join(n.get("text", "") for n in doc.get("notes", []) if n.get("category") == "summary")
    cvss = max(scores) if scores else None
    url = next((r["url"] for r in doc.get("references", []) if r.get("category") == "self"), None)
    return [_item("cisa_csaf", "ics_advisory", tid.upper(), published=_iso(doc["tracking"].get("initial_release_date")),
                  title=doc.get("title", tid), url=url, summary=_text(notes)[:600], cves=_uniq(cves), cwes=_uniq(cwes),
                  vendors=_uniq(vendors), products=_uniq(products), aliases=[tid.upper()], cvss=cvss,
                  severity=_sev_from_cvss(cvss))]


# ---------------------------------------------------------------- NVD CVE API 2.0
def _cpe_parts(cpe: str) -> tuple[str, str]:
    p = cpe.split(":")
    return (p[3] if len(p) > 4 else "", p[4] if len(p) > 4 else "")


def parse_nvd(body: bytes | str) -> list[dict[str, Any]]:
    out = []
    for w in json.loads(body).get("vulnerabilities", []):
        c = w["cve"]
        desc = next((x["value"] for x in c.get("descriptions", []) if x.get("lang") == "en"), "")
        score = None
        for key in ("cvssMetricV40", "cvssMetricV31", "cvssMetricV30", "cvssMetricV2"):
            ms = (c.get("metrics") or {}).get(key)
            if ms:
                score = ms[0]["cvssData"]["baseScore"]
                break
        cpes = []
        for cfg in c.get("configurations", []):
            for node in cfg.get("nodes", []):
                cpes += [m["criteria"] for m in node.get("cpeMatch", []) if m.get("vulnerable")]
        cwes = [d["value"] for wk in c.get("weaknesses", []) for d in wk.get("description", []) if d["value"].startswith("CWE-")]
        out.append(_item("nvd", "cve", c["id"], published=_iso(c.get("published")), title=f"{c['id']}: {desc[:140]}",
                         url=f"https://nvd.nist.gov/vuln/detail/{c['id']}", summary=desc[:600], cves=[c["id"]],
                         vendors=_uniq(_cpe_parts(x)[0] for x in cpes), products=_uniq(_cpe_parts(x)[1] for x in cpes),
                         purls=_uniq(cpes), cwes=_uniq(cwes), cvss=score, severity=_sev_from_cvss(score)))
    return out


# ---------------------------------------------------------------- vendor PSIRT Atom (Siemens ProductCERT)
def parse_atom(body: bytes | str, source: str = "siemens_productcert", vendor: str | None = "Siemens") -> list[dict[str, Any]]:
    root = ET.fromstring(body)
    out = []
    for e in root.iter(f"{ATOM}entry"):
        title = _text(e.findtext(f"{ATOM}title"))
        link = next((l.get("href") for l in e.findall(f"{ATOM}link") if l.get("rel") in (None, "alternate")), None)
        summ = _text(e.findtext(f"{ATOM}summary") or e.findtext(f"{ATOM}content"))
        m = re.match(r"(SSA-\d+)", title)
        key = m.group(1) if m else (e.findtext(f"{ATOM}id") or title)
        out.append(_item(source, "vendor_advisory", key, published=_iso(e.findtext(f"{ATOM}updated")), title=title,
                         url=link, summary=summ[:600], cves=cves_in(title + " " + summ), cwes=cwes_in(summ),
                         vendors=[vendor] if vendor else [], aliases=[key]))
    return out


# ---------------------------------------------------------------- security news RSS (headline + link only)
def parse_rss(body: bytes | str, source: str) -> list[dict[str, Any]]:
    root = ET.fromstring(body)
    out = []
    for it in root.iter("item"):
        title = _text(it.findtext("title"))
        link = (it.findtext("link") or "").strip()
        desc = _text(it.findtext("description"))
        cats = [_text(c.text) for c in it.findall("category") if c.text]
        out.append(_item(source, "news", link or title, published=_iso(it.findtext("pubDate")), title=title, url=link,
                         summary=None, cves=cves_in(title + " " + desc), cwes=cwes_in(desc),
                         techniques=techniques_in(desc), feed_categories=cats, _entity_text=title + " " + desc))
    return out


# ---------------------------------------------------------------- CERT-In CIAD advisory page (HTML)
def parse_certin_ciad(body: bytes | str) -> list[dict[str, Any]]:
    t = body.decode("utf-8", "replace") if isinstance(body, bytes) else body
    t = re.sub(r"<script.*?</script>|<style.*?</style>", "", t, flags=re.S | re.I)
    lines = [html.unescape(x).replace("\xa0", " ").strip() for x in re.sub(r"<[^>]+>", "\n", t).split("\n")]
    lines = [re.sub(r"\s+", " ", x) for x in lines if x.strip()]
    code_i = next(i for i, x in enumerate(lines) if re.fullmatch(r"CIAD-\d{4}-\d{4}", x))
    code, title = lines[code_i], lines[code_i + 1]

    def section(name: str, stops: tuple[str, ...]) -> str:
        try:
            i = next(j for j, x in enumerate(lines) if x.lower().startswith(name.lower()))
        except StopIteration:
            return ""
        out = []
        for x in lines[i + 1:]:
            if any(x.lower().startswith(s.lower()) for s in stops):
                break
            out.append(x)
        return " ".join(out)

    issued = next((x.split(":", 1)[1].strip() for x in lines if x.startswith("Original Issue Date")), None)
    sev = next((x.split(":", 1)[1].strip() for x in lines if x.startswith("Severity Rating")), None)
    stops = ("Overview", "Target Audience", "Risk Assessment", "Impact Assessment", "Description", "Solution",
             "Vendor Information", "References", "CVE Name", "Disclaimer")
    sw = section("Software Affected", stops)
    vend = section("Vendor Information", stops)
    pub = None
    if issued:
        try:
            pub = datetime.strptime(re.sub(r"\s+", " ", issued), "%B %d, %Y").replace(tzinfo=timezone.utc).isoformat()
        except ValueError:
            pub = None
    cves = cves_in(section("CVE Name", ("Disclaimer",)))
    return [_item("certin", "certin_advisory", code, published=pub, title=f"{code}: {title}",
                  url=f"https://www.cert-in.org.in/s2cMainServlet?pageid=PUBVLNOTES02&VLCODE={code}",
                  summary=section("Overview", stops)[:600], cves=cves, aliases=[code],
                  severity=(sev or "").lower() or None, software_affected=sw, solution=section("Solution", stops)[:600],
                  vendors=[re.sub(r"\s*\(.*?\)\s*", " ", vend.split(" http")[0]).strip()] if vend else [],
                  _entity_text=f"{title} {sw}")]


# ---------------------------------------------------------------- MITRE ATT&CK release diff (STIX 2.1 bundles)
def _techniques(bundle: dict[str, Any]) -> dict[str, dict[str, Any]]:
    out = {}
    for o in bundle.get("objects", []):
        if o.get("type") != "attack-pattern":
            continue
        ext = next((r["external_id"] for r in o.get("external_references", []) if r.get("source_name") == "mitre-attack"), None)
        if ext:
            out[ext] = o
    return out


def _version(bundle: dict[str, Any]) -> str | None:
    return next((o.get("x_mitre_version") for o in bundle.get("objects", []) if o.get("type") == "x-mitre-collection"), None)


def parse_attack_release(prev: bytes | str, cur: bytes | str, domain: str = "ics") -> list[dict[str, Any]]:
    """New, changed, revoked and deprecated techniques between two ATT&CK releases."""
    p, c = json.loads(prev), json.loads(cur)
    tp, tc = _techniques(p), _techniques(c)
    ver = _version(c) or "?"
    out = []
    for tid, o in sorted(tc.items()):
        old = tp.get(tid)
        if old is None:
            change = "new"
        elif o.get("revoked") and not old.get("revoked"):
            change = "revoked"
        elif o.get("x_mitre_deprecated") and not old.get("x_mitre_deprecated"):
            change = "deprecated"
        elif o.get("modified") != old.get("modified"):
            change = "changed"
        else:
            continue
        url = next((r.get("url") for r in o.get("external_references", []) if r.get("source_name") == "mitre-attack"), None)
        out.append(_item(f"attack_{domain}", "attack_technique_change", f"{ver}:{tid}:{change}",
                         published=_iso(o.get("modified")), title=f"ATT&CK {domain.upper()} v{ver}: {change} technique {tid} {o.get('name', '')}",
                         url=url, summary=_text(o.get("description"))[:600], techniques=[tid], aliases=[tid],
                         change=change, attack_version=ver, previous_version=_version(p),
                         tactics=[k.get("phase_name") for k in o.get("kill_chain_phases", [])]))
    return out


# ---------------------------------------------------------------- abuse.ch IOCs
def parse_feodo(body: bytes | str) -> list[dict[str, Any]]:
    out = []
    for r in json.loads(body):
        out.append({"type": "ip:port", "value": f"{r['ip_address']}:{r['port']}", "ip": r["ip_address"], "port": r["port"],
                    "status": r.get("status"), "malware": r.get("malware"), "country": r.get("country"),
                    "asn": r.get("as_number"), "first_seen": _iso(r.get("first_seen")), "last_online": r.get("last_online"),
                    "source": "feodo_tracker"})
    return out


def parse_urlhaus_csv(body: bytes | str) -> list[dict[str, Any]]:
    import csv
    import io
    t = body.decode("utf-8", "replace") if isinstance(body, bytes) else body
    rows = csv.reader(io.StringIO("\n".join(x for x in t.splitlines() if x and not x.startswith("#"))))
    out = []
    for r in rows:
        if len(r) < 8:
            continue
        out.append({"type": "url", "value": r[1], "status": r[2], "threat": r[3], "host": r[4], "ip": r[5],
                    "asn": int(r[6]) if r[6].isdigit() else None, "country": r[7], "first_seen": _iso(r[0]),
                    "source": "urlhaus"})
    return out


# ---------------------------------------------------------------- registry
ITEM_PARSERS: dict[str, Callable[..., list[dict[str, Any]]]] = {
    "ghsa": parse_ghsa,
    "osv": parse_osv,
    "cisa_ics": parse_cisa_ics_rss,
    "cisa_csaf": parse_csaf,
    "nvd": parse_nvd,
    "siemens_productcert": parse_atom,
    "thehackernews": lambda b: parse_rss(b, "thehackernews"),
    "bleepingcomputer": lambda b: parse_rss(b, "bleepingcomputer"),
    "securityweek_ics": lambda b: parse_rss(b, "securityweek_ics"),
    "certin": parse_certin_ciad,
}
IOC_PARSERS: dict[str, Callable[..., list[dict[str, Any]]]] = {"feodo": parse_feodo, "urlhaus": parse_urlhaus_csv}

# Recorded snapshots shipped for offline replay (scenario D9) and tests: feed -> file in karna_intel/replay/.
REPLAY = {
    "ghsa": ["ghsa_npm_node-red.json", "ghsa_pip_reviewed.json"],
    "osv": ["osv_query_node-red.json"],
    "cisa_ics": ["cisa_ics_advisories.xml"],
    "cisa_csaf": ["csaf_icsa-26-302-03.json"],
    "nvd": ["nvd_cves_scada.json"],
    "siemens_productcert": ["siemens_productcert.atom"],
    "thehackernews": ["thehackernews.rss.xml"],
    "securityweek_ics": ["securityweek_ics.rss.xml"],
    "certin": ["certin_CIAD-2026-0057.html"],
    "attack_ics": ["attack_ics_release_previous.json", "attack_ics_release_current.json"],
    "feodo": ["feodo_ipblocklist.json"],
    "urlhaus": ["urlhaus_country_IN.csv"],
}

# Live endpoints (used by karna_intel.fetch with conditional GETs; never called by tests).
LIVE_URLS = yaml.safe_load((Path(__file__).resolve().parents[4] / "config" / "connectors" / "intel_feeds.yaml").read_text(encoding="utf-8"))["live_urls"]
