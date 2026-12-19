"""Threat intel: URLhaus India (country + ASN feeds), Feodo Tracker, and the news/advisory feed snapshot
-> data/processed/intel/{urlhaus_in, feodo_c2, intel_item}/.

Usage: .venv\\Scripts\\python -I -X utf8 tools/data/process/cyber/intel.py
Run after vuln.py (uses cyber/csaf_product for vendor/product vocabularies).
News items (THN, BleepingComputer, SecurityWeek) keep headline + link only (09 section 5); entities are
extracted from the description but the description text is not stored.
"""
from __future__ import annotations

import datetime as dt
import email.utils
import hashlib
import html
import json
import re
import sys
import xml.etree.ElementTree as ET
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import pyarrow as pa  # noqa: E402

from _lake import PROC, RAW, connect, write_dataset  # noqa: E402
from vuln import VENDOR_RULES, norm_vendor  # noqa: E402

sys.stdout.reconfigure(encoding="utf-8")
T = "cyber/intel.py v1"
AB = RAW / "iot_threatintel_abusech"
FEEDS = RAW / "devsecops" / "feeds_snapshot"
LIC_ABUSE = "abuse.ch - CC0 (URLhaus / Feodo Tracker)"


def leading_comment_lines(p: Path) -> int:
    n = 0
    with open(p, encoding="utf-8", errors="replace") as f:
        for line in f:
            if not line.startswith("#"):
                break
            n += 1
    return n


def urlhaus(con, res):
    country = AB / "urlhaus_feed_country_IN.csv"
    asn_files = sorted(AB.glob("urlhaus_feed_asn_*.csv"))
    cols_c = "{'date_added':'VARCHAR','url':'VARCHAR','url_status':'VARCHAR','threat':'VARCHAR','host':'VARCHAR','ip':'VARCHAR','asn':'VARCHAR','country':'VARCHAR'}"
    cols_a = "{'date_added':'VARCHAR','url':'VARCHAR','url_status':'VARCHAR','threat':'VARCHAR','tags':'VARCHAR','host':'VARCHAR','ip':'VARCHAR','asn':'VARCHAR','country':'VARCHAR'}"
    opts = "header=false, delim=',', quote='\"', escape='\"', auto_detect=false, null_padding=true, strict_mode=false"
    con.execute(f"""CREATE OR REPLACE TEMP TABLE uc AS SELECT * FROM read_csv('{country.as_posix()}', skip={leading_comment_lines(country)},
                    columns={cols_c}, {opts}) WHERE date_added NOT LIKE '#%'""").fetchall()
    rows_in = con.execute("SELECT count(*) FROM uc").fetchall()[0][0]
    parts = []
    for f in asn_files:
        parts.append(f"SELECT *, '{f.stem.split('_')[-1]}' AS feed_asn FROM read_csv('{f.as_posix()}', skip={leading_comment_lines(f)}, columns={cols_a}, {opts}) WHERE date_added NOT LIKE '#%'")
    con.execute("CREATE OR REPLACE TEMP TABLE ua AS " + " UNION ALL ".join(parts)).fetchall()
    rows_asn = con.execute("SELECT count(*) FROM ua").fetchall()[0][0]
    fam = """CASE
        WHEN tags_l LIKE '%mozi%' OR url_l LIKE '%mozi%' THEN 'Mozi'
        WHEN tags_l LIKE '%mirai%' THEN 'Mirai'
        WHEN tags_l LIKE '%gafgyt%' OR tags_l LIKE '%bashlite%' THEN 'Gafgyt'
        WHEN tags_l LIKE '%hajime%' THEN 'Hajime'
        WHEN tags_l LIKE '%emotet%' OR tags_l LIKE '%heodo%' THEN 'Emotet'
        WHEN tags_l LIKE '%qakbot%' OR tags_l LIKE '%qbot%' THEN 'QakBot'
        WHEN tags_l LIKE '%asyncrat%' THEN 'AsyncRAT'
        WHEN tags_l LIKE '%agenttesla%' THEN 'AgentTesla'
        WHEN regexp_matches(url_l, '/(mips|mpsl|arm7?|arm5|arm6|x86(_64)?|sh4|m68k|ppc|spc|i686)(\\.|$|/)') OR regexp_matches(url_l, '/bins?\\.sh$') THEN 'Mirai/Gafgyt-style ELF'
        WHEN regexp_matches(url_l, ':\\d+/[a-z]$') OR regexp_matches(url_l, ':\\d+/bin\\.sh$') THEN 'Mozi-style (/i, /bin.sh on high port)'
        WHEN regexp_matches(url_l, '\\.(exe|dll|scr)$') THEN 'Windows PE'
        WHEN regexp_matches(url_l, '\\.(doc|docm|xls|xlsm|zip|rar|js|vbs|hta|ps1)$') THEN 'document/script dropper'
        ELSE 'other' END"""
    sql = f"""
    WITH a AS (SELECT date_added, url, any_value(tags) tags, list(DISTINCT feed_asn ORDER BY feed_asn) feed_asns,
                      any_value(url_status) st, any_value(threat) th, any_value(host) host, any_value(ip) ip, any_value(asn) asn, any_value(country) country
               FROM ua GROUP BY date_added, url),
    c AS (SELECT date_added, url, any_value(url_status) url_status, any_value(threat) threat, any_value(host) host, any_value(ip) ip,
                 any_value(asn) asn, any_value(country) country, count(*) dup_rows FROM uc GROUP BY date_added, url),
    j AS (SELECT coalesce(c.date_added, a.date_added) date_added, coalesce(c.url, a.url) url,
                 coalesce(c.url_status, a.st) url_status, coalesce(c.threat, a.th) threat, a.tags,
                 coalesce(c.host, a.host) host, coalesce(c.ip, a.ip) ip, coalesce(c.asn, a.asn) asn, coalesce(c.country, a.country) country,
                 (c.url IS NOT NULL) in_country_feed, coalesce(a.feed_asns, []) asn_feeds, coalesce(c.dup_rows, 0) source_dup_rows
          FROM c FULL JOIN a ON c.date_added=a.date_added AND c.url=a.url),
    k AS (SELECT *, lower(coalesce(tags,'')) tags_l, lower(url) url_l FROM j)
    SELECT md5(date_added || '|' || url) AS url_id,
           strptime(date_added, '%Y-%m-%d %H:%M:%S')::TIMESTAMP AT TIME ZONE 'UTC' AS ts,
           url, url_status, threat,
           CASE WHEN tags IS NULL OR tags='' OR tags=host THEN [] ELSE string_split(tags, ',') END AS tags,
           host, ip, TRY_CAST(asn AS INTEGER) AS asn, country,
           regexp_extract(url, ':(\\d+)/', 1) AS port,
           ({fam}) AS family,
           CASE WHEN tags_l <> '' AND tags_l <> lower(coalesce(host,'')) AND ({fam}) NOT IN ('other') AND ({fam}) NOT LIKE '%-style%' AND ({fam}) NOT IN ('Windows PE','document/script dropper') THEN 'tags' ELSE 'url_heuristic' END AS family_source,
           regexp_matches(host, '^\\d+\\.\\d+\\.\\d+\\.\\d+$') AS host_is_ip,
           in_country_feed, asn_feeds, source_dup_rows
    FROM k"""
    srcs = [{"path": "data/raw/iot_threatintel_abusech/urlhaus_feed_country_IN.csv", "refetchable": True,
             "refetch": "curl -L -o data/raw/iot_threatintel_abusech/urlhaus_feed_country_IN.csv https://urlhaus.abuse.ch/feeds/country/IN/",
             "note": "rolling feed; re-fetch gives a newer snapshot, not this one"}]
    for f in asn_files:
        a = f.stem.split("_")[-1]
        srcs.append({"path": f"data/raw/iot_threatintel_abusech/{f.name}", "refetchable": True,
                     "refetch": f"curl -L -o data/raw/iot_threatintel_abusech/{f.name} https://urlhaus.abuse.ch/feeds/asn/{a}/",
                     "note": "rolling feed snapshot"})
    res.append(write_dataset(
        con, "intel", "urlhaus_in", sql, sort_by=["ts", "url_id"], pk=["url_id"], rows_in=rows_in + rows_asn, transform=T,
        columns={"url_id": "md5(date_added|url)", "ts": "URLhaus dateadded (UTC)", "url": "malware URL (defanged only at display time)",
                 "url_status": "online / offline at snapshot", "threat": "URLhaus threat type", "tags": "URLhaus tags (ASN feeds only; country feed has none)",
                 "host": "host", "ip": "resolved IP", "asn": "AS number", "country": "country code", "port": "URL port if explicit",
                 "family": "malware family from tags, else URL-pattern heuristic", "family_source": "tags / url_heuristic",
                 "host_is_ip": "host is a bare IPv4 (typical of IoT botnet loaders)", "in_country_feed": "present in the country=IN feed",
                 "asn_feeds": "ASN feeds it appears in (24560 Airtel, 45609 Airtel mobile, 55836 Jio)", "source_dup_rows": "duplicate rows in the country feed"},
        sources=srcs, licence=LIC_ABUSE, citation="abuse.ch URLhaus country/ASN CSV feeds, generated 2026-10-31",
        checks=[{"name": "country_rows_vs_footer", "sql": f"SELECT {rows_in}", "op": ">=", "value": 676000},
                {"name": "ts_parsed", "sql": "SELECT count(*) FROM t WHERE ts IS NULL", "op": "==", "value": 0},
                {"name": "ts_range", "sql": "SELECT min(ts)::VARCHAR||' .. '||max(ts)::VARCHAR FROM t", "info": True},
                {"name": "online_now", "sql": "SELECT count(*) FROM t WHERE url_status='online'", "info": True},
                {"name": "family_top", "sql": "SELECT string_agg(family||'='||n, ', ') FROM (SELECT family, count(*) n FROM t GROUP BY 1 ORDER BY 2 DESC LIMIT 8)", "info": True},
                {"name": "asn_rows_not_in_country_feed", "sql": "SELECT count(*) FROM t WHERE NOT in_country_feed", "info": True},
                {"name": "country_IN_only", "sql": "SELECT count(*) FROM t WHERE country<>'IN'", "info": True}],
        description="URLhaus malware URLs hosted in India (country feed) enriched with ASN-feed tags."))


def feodo(con, res):
    f = AB / "feodotracker.abuse.ch_downloads_ipblocklist.csv"
    import csv  # tiny file; DuckDB's reader returns no rows for its CRLF + comment layout
    lines = [ln for ln in open(f, encoding="utf-8", newline="") if not ln.startswith("#") and ln.strip()]
    recs = list(csv.DictReader(lines))
    con.register("feodo_raw", pa.Table.from_pylist(recs))
    sql = """SELECT strptime(first_seen_utc, '%Y-%m-%d %H:%M:%S')::TIMESTAMP AT TIME ZONE 'UTC' AS first_seen, dst_ip, TRY_CAST(dst_port AS INTEGER) dst_port,
                     c2_status, TRY_CAST(last_online AS DATE) last_online, malware FROM feodo_raw"""
    n = len(recs)
    res.append(write_dataset(
        con, "intel", "feodo_c2", sql, sort_by=["first_seen", "dst_ip"], pk=["dst_ip", "dst_port"], rows_in=n, transform=T,
        columns={"first_seen": "first seen (UTC)", "dst_ip": "C2 IP", "dst_port": "C2 port", "c2_status": "online/offline",
                 "last_online": "last online date", "malware": "family"},
        sources=[{"path": "data/raw/iot_threatintel_abusech/feodotracker.abuse.ch_downloads_ipblocklist.csv", "refetchable": True,
                  "refetch": "curl -L -o data/raw/iot_threatintel_abusech/feodotracker.abuse.ch_downloads_ipblocklist.csv https://feodotracker.abuse.ch/downloads/ipblocklist.csv",
                  "note": "rolling; snapshot dated 2026-03-04"}],
        licence=LIC_ABUSE, citation="abuse.ch Feodo Tracker botnet C2 IP blocklist (2026-03-04)",
        checks=[{"name": "sslbl_present", "sql": "SELECT false", "info": True}],
        description="Feodo Tracker botnet C2 IPs (global list; SSLBL not in raw set)."))


# --------------------------------------------------------------------------- feed snapshot -> intel_item
CVE_RE = re.compile(r"CVE-\d{4}-\d{4,}", re.I)
CWE_RE = re.compile(r"CWE-\d+")
TECH_RE = re.compile(r"\bT0\d{3}\b|\bT1\d{3}(?:\.\d{3})?\b")
TAG_RE = re.compile(r"<[^>]+>")


def text_of(s):
    return html.unescape(TAG_RE.sub(" ", s or "")).strip()


def build_vocab(con):
    """Vendor regexes (canonical names) and per-vendor product names from CSAF."""
    canon = sorted({c for _, c in VENDOR_RULES})
    pats = []
    for pat, c in VENDOR_RULES:
        p = pat.replace("^", r"\b").replace("$", r"\b")
        if c.startswith("GE "):
            pats.append((re.compile(r"\bGE\b|General Electric|GE Vernova"), c))  # case-sensitive GE
        elif c.startswith("SEL "):
            pats.append((re.compile(r"\bSEL\b|Schweitzer"), c))
        else:
            pats.append((re.compile(p, re.I), c))
    extra = ["Fortinet", "Ivanti", "Cisco", "Palo Alto Networks", "Microsoft", "Citrix", "VMware", "Juniper", "SonicWall", "Zyxel",
             "D-Link", "TP-Link", "Netgear", "MikroTik", "Huawei", "Oracle", "Apple", "Google", "Mozilla", "Adobe", "SAP", "Atlassian",
             "Tenda", "Ubiquiti", "Synology", "QNAP", "Check Point", "F5", "Progress", "OpenAI", "Cloudflare", "Linux", "Apache"]
    for e in extra:
        pats.append((re.compile(r"\b" + re.escape(e) + r"\b", re.I if len(e) > 3 else 0), e))
    prod = {}
    rows = con.execute(f"""SELECT vendor, list(DISTINCT p) FROM (
            SELECT vendor, unnest([product_family, product]) p FROM read_parquet('{(PROC/'cyber'/'csaf_product'/'part-0.parquet').as_posix()}')
            WHERE vendor IS NOT NULL) WHERE p IS NOT NULL AND length(p) >= 5 GROUP BY vendor""").fetchall()
    for v, ps in rows:
        prod[v] = sorted({p.strip() for p in ps if p and len(p.strip()) >= 5}, key=len, reverse=True)
    return pats, prod


def entities(text, pats, prod):
    vendors = []
    for rx, c in pats:
        if c not in vendors and rx.search(text):
            vendors.append(c)
    products = []
    low = text.lower()
    for v in vendors:
        for p in prod.get(v, []):
            if p.lower() in low and not any(p.lower() in q.lower() for q in products):
                products.append(p)
            if len(products) >= 10:
                break
    return sorted({c.upper() for c in CVE_RE.findall(text)}), vendors, products, sorted(set(CWE_RE.findall(text))), sorted(set(TECH_RE.findall(text)))


def parse_date(s):
    if not s:
        return None
    s = s.strip()
    try:
        return email.utils.parsedate_to_datetime(s).astimezone(dt.timezone.utc)
    except Exception:
        pass
    try:
        return dt.datetime.fromisoformat(s.replace("Z", "+00:00")).astimezone(dt.timezone.utc)
    except Exception:
        return None


def iid(source, key):
    return hashlib.sha1(f"{source}|{key}".encode()).hexdigest()[:20]


def feeds(con, res):
    pats, prod = build_vocab(con)
    items = []
    news = {"thehackernews.rss.xml": "thehackernews", "bleepingcomputer.rss.xml": "bleepingcomputer", "securityweek_ics.rss.xml": "securityweek_ics"}
    for fn, src in news.items():
        root = ET.parse(FEEDS / fn).getroot()
        for it in root.iter("item"):
            title = text_of(it.findtext("title"))
            link = (it.findtext("link") or "").strip()
            desc = text_of(it.findtext("description"))
            cats = [text_of(c.text) for c in it.findall("category")]
            cves, vendors, products, cwes, techs = entities(" ".join([title, desc, " ".join(cats)]), pats, prod)
            items.append({"id": iid(src, it.findtext("guid") or link), "source": src, "kind": "news",
                          "published": parse_date(it.findtext("pubDate")), "title": title, "url": link, "summary": None,
                          "cves": cves, "vendors": vendors, "products": products, "cwes": cwes, "techniques": techs, "categories": cats, "purls": []})
    A = "{http://www.w3.org/2005/Atom}"
    root = ET.parse(FEEDS / "siemens_productcert.atom").getroot()
    for e in root.iter(A + "entry"):
        title = text_of(e.findtext(A + "title"))
        link = next((l.get("href") for l in e.findall(A + "link")), None)
        summ = text_of(e.findtext(A + "summary"))
        cves, vendors, products, cwes, techs = entities(title + " " + summ, pats, prod)
        if "Siemens" not in vendors:
            vendors = ["Siemens"] + vendors
        items.append({"id": iid("siemens_productcert", (e.findtext(A + "id") or "") + "|" + title), "source": "siemens_productcert", "kind": "vendor_advisory",
                      "published": parse_date(e.findtext(A + "updated")), "title": title, "url": link, "summary": summ[:2000],
                      "cves": cves, "vendors": vendors, "products": products, "cwes": cwes, "techniques": techs, "categories": [], "purls": []})
    nvd = json.load(open(FEEDS / "nvd_scada_sample.json", encoding="utf-8"))
    for v in nvd["vulnerabilities"]:
        c = v["cve"]
        desc = next((d["value"] for d in c.get("descriptions", []) if d["lang"] == "en"), "")
        cpes = set()
        for cfg in c.get("configurations", []):
            for node in cfg.get("nodes", []):
                for m in node.get("cpeMatch", []):
                    if m.get("vulnerable"):
                        cpes.add(m["criteria"])
        cvend = sorted({norm_vendor(x.split(":")[3].replace("_", " ")) for x in cpes})
        cprod = sorted({x.split(":")[4] for x in cpes})
        _, tv, tp, _, techs = entities(desc, pats, prod)
        items.append({"id": iid("nvd", c["id"]), "source": "nvd_scada_sample", "kind": "cve",
                      "published": parse_date(c.get("published") + "+00:00" if c.get("published") and "+" not in c["published"] else c.get("published")),
                      "title": f"{c['id']}: {desc[:160]}", "url": f"https://nvd.nist.gov/vuln/detail/{c['id']}", "summary": desc[:2000],
                      "cves": [c["id"]], "vendors": sorted(set(cvend) | set(tv)), "products": sorted(set(cprod) | set(tp)),
                      "cwes": sorted({d["value"] for w in c.get("weaknesses", []) for d in w.get("description", []) if d["value"].startswith("CWE-")}),
                      "techniques": techs, "categories": [], "purls": sorted(cpes)[:20]})
    osv = json.load(open(FEEDS / "osv_query_node-red.json", encoding="utf-8"))
    for v in osv.get("vulns", []):
        purls = sorted({a.get("package", {}).get("purl") for a in v.get("affected", []) if a.get("package", {}).get("purl")})
        pk = sorted({a.get("package", {}).get("name") for a in v.get("affected", []) if a.get("package")})
        items.append({"id": iid("osv", v["id"]), "source": "osv_node-red", "kind": "package_advisory",
                      "published": parse_date(v.get("published")), "title": f"{v['id']}: {v.get('summary', '')}",
                      "url": f"https://osv.dev/vulnerability/{v['id']}", "summary": (v.get("details") or "")[:2000],
                      "cves": sorted(a for a in v.get("aliases", []) if a.startswith("CVE-")), "vendors": ["OpenJS Foundation (Node-RED)"],
                      "products": pk, "cwes": (v.get("database_specific") or {}).get("cwe_ids", []), "techniques": [], "categories": [], "purls": purls})
    n_raw = len(items)
    items = list({it["id"]: it for it in reversed(items)}.values())  # exact re-listed entries: keep first occurrence
    n_dup = n_raw - len(items)
    con.register("ii", pa.Table.from_pylist(items))
    srcs = [{"path": "data/raw/devsecops/feeds_snapshot", "refetchable": True,
             "refetch": "curl -L -o thehackernews.rss.xml https://feeds.feedburner.com/TheHackersNews ; curl -L -o bleepingcomputer.rss.xml https://www.bleepingcomputer.com/feed/ ; "
                        "curl -L -o securityweek_ics.rss.xml https://www.securityweek.com/category/ics-ot/feed/ ; "
                        "curl -L -o siemens_productcert.atom https://cert-portal.siemens.com/productcert/rss/advisories.atom ; "
                        "curl -L -o nvd_scada_sample.json 'https://services.nvd.nist.gov/rest/json/cves/2.0?keywordSearch=scada&resultsPerPage=20' ; "
                        "curl -L -X POST -d '{\"package\":{\"name\":\"node-red\",\"ecosystem\":\"npm\"}}' -o osv_query_node-red.json https://api.osv.dev/v1/query   (run in data/raw/devsecops/feeds_snapshot)",
             "note": "point-in-time snapshot 2026-10-31; re-fetch yields newer items"}]
    res.append(write_dataset(
        con, "intel", "intel_item", "SELECT * FROM ii", sort_by=["published", "id"], pk=["id"], rows_in=n_raw, transform=T,
        columns={"id": "sha1(source|guid[|title for versioned Siemens entries])[:20]", "source": "feed", "kind": "news / vendor_advisory / cve / package_advisory",
                 "published": "published/updated (UTC)", "title": "headline", "url": "link",
                 "summary": "summary text (advisories only; news keeps headline + link only)", "cves": "CVE ids extracted",
                 "vendors": "vendors (canonical names) extracted", "products": "products extracted (CSAF vocabulary / CPE)",
                 "cwes": "CWE ids", "techniques": "ATT&CK ids mentioned", "categories": "feed categories", "purls": "package URLs / CPEs"},
        sources=srcs, licence="news: headline+link only (publisher copyright); NVD/OSV public; Siemens ProductCERT terms",
        citation="feeds snapshot 2026-10-31 (THN, BleepingComputer, SecurityWeek ICS, Siemens ProductCERT, NVD, OSV)",
        checks=[{"name": "by_source", "sql": "SELECT string_agg(source||'='||n, ', ') FROM (SELECT source, count(*) n FROM t GROUP BY 1 ORDER BY 1)", "info": True},
                {"name": "duplicate_entries_dropped", "sql": f"SELECT {n_dup}", "info": True},
                {"name": "published_parsed", "sql": "SELECT count(*) FROM t WHERE published IS NULL", "op": "==", "value": 0},
                {"name": "items_with_cve", "sql": "SELECT count(*) FROM t WHERE len(cves)>0", "info": True},
                {"name": "items_with_vendor", "sql": "SELECT count(*) FROM t WHERE len(vendors)>0", "info": True},
                {"name": "item_cves_in_cve_table", "sql": f"SELECT round(100.0*count(*) FILTER (WHERE c IN (SELECT cve FROM read_parquet('{(PROC/'cyber'/'cve'/'part-0.parquet').as_posix()}')))/count(*),1) FROM (SELECT unnest(cves) c FROM t)", "info": True}],
        description="Normalised threat-news / advisory items (schema of plan 09 section 5)."))


def main():
    con = connect()
    res = []
    urlhaus(con, res)
    feodo(con, res)
    feeds(con, res)
    print("intel.py done:", "ALL PASS" if all(r["pass"] for r in res) else "SOME FAILED")


if __name__ == "__main__":
    main()
