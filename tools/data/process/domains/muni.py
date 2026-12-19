"""Municipal-cloud domain processing: CSIC 2010, CIC-IDS2017 web, CIC-DDoS2019, web payloads, unified URL table
(PhiUSIIL + malicious URLs + PhishTank + OpenPhish), flaws.cloud and Invictus CloudTrail.

Usage: .venv\\Scripts\\python -I tools\\data\\process\\domains\\muni.py [csic cicids ddos payloads urls flaws invictus]
"""
from __future__ import annotations

import gzip
import io
import json
import re
import sys
import tarfile
import zipfile
from pathlib import Path

import pyarrow as pa
import pyarrow.parquet as pq

sys.path.insert(0, str(Path(__file__).resolve().parent))
from _common import (PROC, RAW, TMP, check, connect, count_check, finalize, log, ml_checks, profile, q,  # noqa: E402
                     reset_dir, row_hash_expr, run_selected, write_parquet)

snake = lambda c: re.sub(r"[^a-z0-9]+", "_", c.strip().lower()).strip("_")
KAG = "kaggle datasets download (slug in data/raw/{d}/dataset-metadata.json) -p data/raw/{d} --unzip"


def _ordered_con():
    con = connect()
    con.execute("SET preserve_insertion_order=true; SET threads=1;")  # row_number() OVER () == file order
    return con


# --------------------------------------------------------------------------- CSIC 2010
def csic():
    f = RAW / "muni_csic2010" / "csic_database.csv"
    con = connect()
    cols = [r[0] for r in con.execute(f"DESCRIBE SELECT * FROM read_csv({q(f)}, all_varchar=true)").fetchall()]
    labc = cols[0]
    feat_cols = [c for c in cols[1:] if c != "classification"]
    names = {c: snake(c) for c in feat_cols}
    names["lenght"] = "content_length"
    sel = ", ".join(f'"{c}" AS {names[c]}' for c in feat_cols)
    con.execute(f"""CREATE TEMP TABLE c0 AS SELECT {sel}, trim("{labc}") AS label_raw, TRY_CAST(classification AS INT) AS classification
        FROM read_csv({q(f)}, all_varchar=true)""")
    n_in = con.execute("SELECT count(*) FROM c0").fetchone()[0]
    con.execute("CREATE TEMP TABLE c1 AS SELECT DISTINCT * FROM c0")
    n_d = con.execute("SELECT count(*) FROM c1").fetchone()[0]
    feat = [names[c] for c in feat_cols]
    out = reset_dir(PROC / "ml" / "m25_http" / "csic2010")
    # grouped split by resource path (URL without query) so near-duplicate requests to one page stay together
    write_parquet(con, f"""SELECT *, CASE WHEN label_raw='Normal' THEN 'normal' ELSE 'anomalous_web' END AS label,
        CASE WHEN b < 70 THEN 'train' WHEN b < 90 THEN 'test' ELSE 'replay' END AS split,
        {row_hash_expr(feat + ['label_raw'])} AS row_hash
        FROM (SELECT *, regexp_replace(split_part(url, '?', 1), ' HTTP/1\\.1$', '') AS resource_path,
                     hash(regexp_replace(split_part(url, '?', 1), ' HTTP/1\\.1$', '')) % 100 AS b FROM c1)""", out, "split, resource_path")
    con.execute(f"CREATE TEMP TABLE fin AS SELECT * EXCLUDE (b) FROM read_parquet({q(out/'part-0.parquet')})")
    reset_dir(out)
    write_parquet(con, "SELECT * FROM fin", out, "split, resource_path")
    met = profile(con, out, label_col="label", split_col="split")
    chk = ml_checks(con, out) + [count_check("rows_in_vs_research_61065", n_in, 61065),
                                 check("dedupe_accounting", True, rows_in=n_in, rows_out=n_d, exact_duplicates_removed=n_in - n_d)]
    return finalize(out, dataset="m25_csic2010", domain="ml/m25_http", sources=[f],
        schema={names[c]: f"HTTP field {c}" for c in feat_cols} | {"label_raw": "Normal|Anomalous", "classification": "0 normal / 1 anomalous",
                "resource_path": "URL without query (split group)", "label": "normal|anomalous_web",
                "split": "grouped by resource_path hash 70/20/10 (no timestamps in source)", "row_hash": "md5"},
        sort_keys=["split", "resource_path"], primary_key=["row_hash"], rows_in=n_in, metrics=met, checks=chk,
        licence="research use (Kaggle: copyright-authors)", citation="Giménez, Pérez Villegas, Álvarez Marañón. HTTP DATASET CSIC 2010",
        refetch=KAG.format(d="muni_csic2010"), notes="Exact duplicate requests removed before splitting.")


# --------------------------------------------------------------------------- CIC-IDS2017 web
def cicids():
    f = RAW / "muni_cicids2017_web" / "WebAttacks-Thursday-no-metadata.parquet"
    con = _ordered_con()
    cols = [r[0] for r in con.execute(f"DESCRIBE SELECT * FROM read_parquet({q(f)})").fetchall()]
    feat_cols = [c for c in cols if c != "Label"]
    feat = [snake(c) for c in feat_cols]
    con.execute(f"""CREATE TEMP TABLE w0 AS SELECT row_number() OVER () AS src_row, {', '.join(f'"{c}" AS {snake(c)}' for c in feat_cols)},
        regexp_replace("Label", '[^\\x00-\\x7F]+', '-', 'g') AS label_raw FROM read_parquet({q(f)})""")
    n_in = con.execute("SELECT count(*) FROM w0").fetchone()[0]
    con.execute(f"CREATE TEMP TABLE w1 AS SELECT * FROM w0 QUALIFY row_number() OVER (PARTITION BY {', '.join(feat)}, label_raw ORDER BY src_row) = 1")
    n_d = con.execute("SELECT count(*) FROM w1").fetchone()[0]
    lab = """CASE WHEN label_raw='Benign' THEN 'normal' WHEN label_raw LIKE '%Brute Force' THEN 'brute_force'
             WHEN label_raw LIKE '%XSS' THEN 'xss' WHEN label_raw LIKE '%Sql Injection' THEN 'sqli' ELSE 'other' END"""
    out = reset_dir(PROC / "ml" / "m25_http" / "cicids2017_web")
    write_parquet(con, f"""SELECT * EXCLUDE (r, n), {lab} AS label,
        CASE WHEN r <= 0.7*n THEN 'train' WHEN r <= 0.9*n THEN 'test' ELSE 'replay' END AS split,
        {row_hash_expr(feat + ['label_raw'])} AS row_hash
        FROM (SELECT *, row_number() OVER (PARTITION BY label_raw ORDER BY src_row) AS r, count(*) OVER (PARTITION BY label_raw) AS n FROM w1)""",
                  out, "split, src_row")
    met = profile(con, out, label_col="label", split_col="split")
    chk = ml_checks(con, out) + [count_check("rows_in_vs_research_155820", n_in, 155820),
                                 check("dedupe_accounting", True, rows_in=n_in, rows_out=n_d)]
    return finalize(out, dataset="m25_cicids2017_web", domain="ml/m25_http", sources=[f],
        schema={snake(c): f"CICFlowMeter {c}" for c in feat_cols} | {"src_row": "row position in source (≈ capture time order)",
                "label_raw": "Label (mojibake dash normalised)", "label": "normal|brute_force|xss|sqli",
                "split": "per class in source order: first 70% train, next 20% test, last 10% replay", "row_hash": "md5"},
        sort_keys=["split", "src_row"], primary_key=["row_hash"], rows_in=n_in, metrics=met, checks=chk,
        licence="CC-BY-NC-SA (CIC)", citation="Sharafaldin et al., CIC-IDS2017 (UNB CIC)",
        refetch="CIC-IDS2017 Thursday WebAttacks parquet (Kaggle 'cicids2017 parquet' mirror) -> data/raw/muni_cicids2017_web",
        notes="Exact duplicate flows (same features+label) removed. Source has no timestamps; file order used as time proxy.")


# --------------------------------------------------------------------------- CIC-DDoS2019
DDOS_MAP = {"Benign": "normal", "Syn": "syn_flood", "UDP": "udp_flood", "DrDoS_UDP": "udp_flood", "UDP-lag": "udp_lag", "UDPLag": "udp_lag",
            "WebDDoS": "web_ddos", "TFTP": "reflection_tftp", "Portmap": "reflection_portmap", "NetBIOS": "reflection_netbios",
            "DrDoS_NetBIOS": "reflection_netbios", "LDAP": "reflection_ldap", "DrDoS_LDAP": "reflection_ldap", "MSSQL": "reflection_mssql",
            "DrDoS_MSSQL": "reflection_mssql", "DrDoS_DNS": "reflection_dns", "DrDoS_NTP": "reflection_ntp", "DrDoS_SNMP": "reflection_snmp"}


def ddos():
    d = RAW / "muni_cicddos2019"
    con = _ordered_con()
    files = sorted(d.glob("*.parquet"))
    cols = [r[0] for r in con.execute(f"DESCRIBE SELECT * FROM read_parquet({q(files[0])})").fetchall()]
    feat_cols = [c for c in cols if c != "Label"]
    feat = [snake(c) for c in feat_cols]
    parts = [f"""SELECT '{f.stem}' AS capture, row_number() OVER () AS src_row, {', '.join(f'CAST("{c}" AS DOUBLE) AS {snake(c)}' for c in feat_cols)},
        "Label" AS label_raw FROM read_parquet({q(f)})""" for f in files]
    con.execute(f"CREATE TEMP TABLE d0 AS {' UNION ALL '.join(parts)}")
    n_in = con.execute("SELECT count(*) FROM d0").fetchone()[0]
    lab = "CASE label_raw " + " ".join(f"WHEN '{k}' THEN '{v}'" for k, v in DDOS_MAP.items()) + " ELSE 'other' END"
    con.execute(f"""CREATE TEMP TABLE d1 AS SELECT *, {row_hash_expr(feat + ['label_raw'])} AS row_hash,
        CASE WHEN capture LIKE '%-training' THEN 'train' ELSE 'test' END AS base_split FROM d0""")
    # dedupe inside each side, then drop test rows identical to any train row (provided split kept, leakage removed)
    con.execute("""CREATE TEMP TABLE d2 AS SELECT * FROM d1 QUALIFY row_number() OVER (PARTITION BY row_hash ORDER BY base_split DESC, capture, src_row) = 1""")
    n_d = con.execute("SELECT count(*) FROM d2").fetchone()[0]
    out = reset_dir(PROC / "ml" / "m26_ddos" / "cicddos2019")
    write_parquet(con, f"""SELECT * EXCLUDE (base_split, r, n, row_hash), {lab} AS label,
        CASE WHEN base_split='train' THEN 'train' WHEN r <= 0.8*n THEN 'test' ELSE 'replay' END AS split, row_hash
        FROM (SELECT *, row_number() OVER (PARTITION BY capture ORDER BY src_row) AS r, count(*) OVER (PARTITION BY capture) AS n FROM d2)""",
                  out, "split, capture, src_row")
    met = profile(con, out, label_col="label", split_col="split")
    chk = ml_checks(con, out) + [count_check("rows_in_vs_research_431371", n_in, 431371),
                                 check("dedupe_accounting", True, rows_in=n_in, rows_out=n_d, removed=n_in - n_d),
                                 check("no_unmapped_labels", "other" not in met["label_distribution"])]
    return finalize(out, dataset="m26_cicddos2019", domain="ml/m26_ddos", sources=files,
        schema={"capture": "source file (<attack>-training|testing)", "src_row": "row in file"} | {snake(c): f"CICFlowMeter {c}" for c in feat_cols}
               | {"label_raw": "Label", "label": "canonical m26", "split": "provided training/testing files; last 20% of each testing file = replay",
                  "row_hash": "md5(features+label)"},
        sort_keys=["split", "capture", "src_row"], primary_key=["row_hash"], rows_in=n_in, metrics=met, checks=chk,
        licence="CC-BY-NC-SA (CIC)", citation="Sharafaldin et al., CIC-DDoS2019 (UNB CIC)", refetch=KAG.format(d="muni_cicddos2019"),
        notes="Exact duplicates removed; a test row identical to a training row is dropped (train wins).")


# --------------------------------------------------------------------------- web payloads (malformed JSON)
def payloads():
    f = RAW / "muni_web_payloads" / "WEB_APPLICATION_PAYLOADS.jsonl"
    txt = f.read_text(encoding="utf-8", errors="replace")
    rows, bad = [], []
    # lenient: split into {...} blocks at top-level braces; json.loads each, regex fallback per field
    starts = [m.start() for m in re.finditer(r'\{\s*"id"\s*:', txt)]
    for i, st in enumerate(starts):
        blk = txt[st:starts[i + 1] if i + 1 < len(starts) else len(txt)].rstrip()
        blk = re.sub(r"[,\]\s]+$", "", blk)
        try:
            rows.append(json.loads(blk))
        except Exception:
            rec = {}
            for k in ("id", "description", "payload", "context", "type", "severity", "example_query"):
                mm = re.search(rf'"{k}"\s*:\s*"((?:[^"\\]|\\.)*)"', blk, flags=re.S)
                if mm:
                    try:
                        rec[k] = json.loads(f'"{mm.group(1)}"')
                    except Exception:
                        rec[k] = mm.group(1)
            if rec.get("id"):
                rec["_recovered"] = True
                rows.append(rec)
            bad.append(blk[:80])
    cols = ["id", "description", "payload", "context", "type", "severity", "example_query"]
    tbl = pa.Table.from_pylist([{c: (str(r.get(c)) if r.get(c) is not None else None) for c in cols} | {"recovered_leniently": bool(r.get("_recovered"))} for r in rows])
    TMP.mkdir(parents=True, exist_ok=True)
    pq.write_table(tbl, TMP / "payloads.parquet")
    con = connect()
    out = reset_dir(PROC / "ml" / "m25_http" / "web_payloads")
    cls = "split_part(id, '-', 1)"
    lab = "CASE " + cls + " WHEN 'sqli' THEN 'sqli' WHEN 'xss' THEN 'xss' WHEN 'csrf' THEN 'csrf' WHEN 'ssrf' THEN 'ssrf' WHEN 'cmdi' THEN 'command_injection' WHEN 'cmdinj' THEN 'command_injection' ELSE " + cls + " END"
    write_parquet(con, f"""SELECT id, {cls} AS attack_class, type AS technique, severity, payload, context, description, example_query, recovered_leniently,
        {cls} AS label_raw, {lab} AS label,
        CASE WHEN n <= 70 THEN 'train' WHEN n <= 90 THEN 'test' ELSE 'replay' END AS split,
        {row_hash_expr(['id', 'payload', 'context'])} AS row_hash
        FROM (SELECT *, TRY_CAST(regexp_extract(id, '(\\d+)$', 1) AS INT) AS n FROM read_parquet({q(TMP/'payloads.parquet')})
              QUALIFY row_number() OVER (PARTITION BY id ORDER BY recovered_leniently) = 1)""", out, "split, id")
    met = profile(con, out, label_col="label", split_col="split")
    chk = ml_checks(con, out) + [count_check("rows_vs_research_500", met["rows"], 500, tol=0.02),
                                 check("five_classes", len(met["label_distribution"]) == 5, classes=met["label_distribution"])]
    return finalize(out, dataset="m25_web_payloads", domain="ml/m25_http", sources=[f],
        schema={"id": "payload id e.g. sqli-001", "attack_class": "sqli|xss|csrf|ssrf|cmdi", "technique": "source 'type'", "severity": "",
                "payload": "attack string", "context": "", "description": "", "example_query": "", "recovered_leniently": "block failed json.loads; fields regex-recovered",
                "label_raw": "attack_class", "label": "canonical m25", "split": "by id number: 1-70 train, 71-90 test, 91-100 replay", "row_hash": "md5"},
        sort_keys=["split", "id"], primary_key=["id"], rows_in=len(rows), metrics=met | {"lenient_blocks": len(bad)}, checks=chk,
        licence="MIT", citation="Web application payloads (Kaggle)", refetch=KAG.format(d="muni_web_payloads"),
        notes=f"Malformed JSON array (near line 181) parsed block-by-block; {len(bad)} block(s) recovered with regex. Attack-only set (no benign rows).")


# --------------------------------------------------------------------------- unified URL table
INDIA_KW = ["gov.in", "nic.in", "parivahan", "challan", "echallan", "incometax", "indiapost", "india-post", "uidai", "aadhaar", "aadhar",
            "epfo", "gst", "irctc", "digilocker", "npci", "bhim", "sbi", "onlinesbi", "pmkisan", "vahan", "sarathi", "fastag", "nhai",
            "bescom", "msedcl", "mahadiscom", "tneb", "bses", "tatapower", "jio", "airtel", "paytm", "phonepe", "hdfc", "icici", "axisbank", "kotak", "pnb"]


def urls():
    con = connect()
    pf = RAW / "muni_phiusiil" / "PhiUSIIL_Phishing_URL_Dataset.csv"
    mf = RAW / "muni_malicious_urls" / "malicious_phish.csv"
    tf = RAW / "muni_phishtank" / "verified_online_2026-10-31.csv"
    of = RAW / "muni_openphish" / "feed_2026-10-31.txt"
    con.execute(f"""CREATE TEMP TABLE u0 AS
        SELECT trim(URL) AS url, 'phiusiil' AS source, label::VARCHAR AS label_raw, CASE WHEN label::INT = 1 THEN 'benign' ELSE 'phishing' END AS label,
               NULL::TIMESTAMPTZ AS first_seen, NULL AS target FROM read_csv({q(pf)}, all_varchar=true)
        UNION ALL
        SELECT trim(url), 'malicious_urls', trim(type), trim(type), NULL, NULL FROM read_csv({q(mf)}, all_varchar=true)
        UNION ALL
        SELECT trim(url), 'phishtank', 'verified', 'phishing', submission_time::TIMESTAMPTZ, target FROM read_csv({q(tf)}, all_varchar=true)
        UNION ALL
        SELECT trim(column0), 'openphish', 'feed', 'phishing', TIMESTAMPTZ '2026-10-31', NULL FROM read_csv({q(of)}, header=false, columns={{'column0':'VARCHAR'}}, delim='\\t', quote='')
            WHERE trim(column0) <> ''""")
    n_src = dict(con.execute("SELECT source, count(*) FROM u0 GROUP BY 1").fetchall())
    host = "lower(regexp_extract(regexp_replace(url, '^[a-zA-Z][a-zA-Z0-9+.-]*://', ''), '^(?:[^@/]*@)?([^/:?#]+)', 1))"
    kw = "|".join(re.escape(k) for k in INDIA_KW)
    con.execute(f"""CREATE TEMP TABLE u1 AS SELECT url, {host} AS host, source, label_raw, label, first_seen, target FROM u0 WHERE url IS NOT NULL""")
    con.execute(f"""CREATE TEMP TABLE u2 AS SELECT url, host, regexp_replace(host, '^www\\.', '') AS domain,
        CASE WHEN regexp_matches(host, '^[0-9.]+$') THEN NULL ELSE regexp_extract(host, '\\.([a-z0-9-]+)$', 1) END AS tld,
        regexp_matches(host, '^[0-9.]+$') AS is_ip_host, source, label_raw, label, first_seen, target,
        (regexp_extract(host, '\\.([a-z0-9-]+)$', 1) = 'in' OR regexp_matches(lower(url), '{kw}')
         OR coalesce(lower(target), '') SIMILAR TO '.*(india|sbi|irctc|aadhaar|income tax).*') AS india_relevant,
        regexp_matches(host, '(\\.|^)(gov\\.in|nic\\.in)$') AS is_gov_in_domain
        FROM u1""")
    out = reset_dir(PROC / "muni" / "urls_unified")
    write_parquet(con, "SELECT * FROM (SELECT DISTINCT ON (url, source) * FROM u2 ORDER BY url, source, first_seen)", out, "domain, url, source")
    met = profile(con, out, label_col="label", extra_group="source")
    met["india_relevant"] = con.execute(f"SELECT label, count(*) FROM read_parquet({q(out/'part-0.parquet')}) WHERE india_relevant GROUP BY 1").fetchall()
    met["gov_in_domains"] = con.execute(f"SELECT label, count(*) FROM read_parquet({q(out/'part-0.parquet')}) WHERE is_gov_in_domain GROUP BY 1").fetchall()
    exp = {"phiusiil": 235795, "malicious_urls": 651191, "phishtank": 52711, "openphish": 300}
    chk = [count_check(f"source_rows_{k}", n_src.get(k, 0), v, tol=0.01) for k, v in exp.items()]
    chk.append(check("defacement_rows_about_96457", abs(met["label_distribution"].get("defacement", 0) - 96457) < 2000,
                     defacement=met["label_distribution"].get("defacement")))
    r1 = finalize(out, dataset="urls_unified", domain="muni", sources=[pf, mf, tf, of],
        schema={"url": "URL as published", "host": "lower-case host", "domain": "host without www.", "tld": "last label (NULL for IP hosts)",
                "is_ip_host": "", "source": "phiusiil|malicious_urls|phishtank|openphish", "label_raw": "source label",
                "label": "benign|phishing|defacement|malware", "first_seen": "PhishTank submission_time / OpenPhish feed date; NULL for static corpora",
                "target": "PhishTank target brand", "india_relevant": f"tld .in or URL contains one of {INDIA_KW}",
                "is_gov_in_domain": "host ends with gov.in / nic.in"},
        sort_keys=["domain", "url", "source"], primary_key=["url", "source"], rows_in=sum(n_src.values()), metrics=met, checks=chk,
        licence="mixed: PhiUSIIL CC-BY-NC-SA; malicious_urls CC0; PhishTank terms; OpenPhish community", citation="PhiUSIIL (Prasad & Chandra 2024); Malicious URLs (Kaggle, Siddhartha); PhishTank; OpenPhish",
        refetch="kaggle (phiusiil, malicious_urls); curl http://data.phishtank.com/data/online-valid.csv; curl https://openphish.com/feed.txt",
        notes="One row per (url, source). PhiUSIIL label 1 = legitimate, 0 = phishing.")
    # ML: one row per URL, malicious label wins over benign; split by domain hash
    out2 = reset_dir(PROC / "ml" / "m27_url" / "urls_unified")
    write_parquet(con, f"""SELECT url, domain, tld, is_ip_host, india_relevant, is_gov_in_domain, sources, label_raw, label,
        CASE WHEN b < 70 THEN 'train' WHEN b < 90 THEN 'test' ELSE 'replay' END AS split, md5(url) AS row_hash FROM (
          SELECT url, any_value(domain) AS domain, any_value(tld) AS tld, bool_or(is_ip_host) AS is_ip_host, bool_or(india_relevant) AS india_relevant,
                 bool_or(is_gov_in_domain) AS is_gov_in_domain, string_agg(DISTINCT source, ',') AS sources,
                 string_agg(DISTINCT source || ':' || label_raw, ',') AS label_raw,
                 arg_max(label, CASE label WHEN 'malware' THEN 4 WHEN 'defacement' THEN 3 WHEN 'phishing' THEN 2 ELSE 1 END) AS label,
                 hash(coalesce(any_value(domain), url)) % 100 AS b
          FROM read_parquet({q(out/'part-0.parquet')}) GROUP BY url)""", out2, "split, domain, url")
    met2 = profile(con, out2, label_col="label", split_col="split")
    dleak = con.execute(f"SELECT count(*) FROM (SELECT domain FROM read_parquet({q(out2/'part-0.parquet')}) GROUP BY 1 HAVING count(DISTINCT split)>1)").fetchone()[0]
    r2 = finalize(out2, dataset="m27_urls_unified", domain="ml/m27_url", sources=[pf, mf, tf, of],
        schema={"url": "", "domain": "", "tld": "", "is_ip_host": "", "india_relevant": "", "is_gov_in_domain": "", "sources": "contributing sources",
                "label_raw": "source:label list", "label": "benign|phishing|defacement|malware (malicious wins over benign)",
                "split": "grouped by domain hash 70/20/10 (no domain in two splits)", "row_hash": "md5(url)"},
        sort_keys=["split", "domain", "url"], primary_key=["url"], rows_in=met["rows"], metrics=met2,
        checks=ml_checks(con, out2) + [check("domains_disjoint_across_splits", dleak == 0, overlapping=dleak)],
        licence="as urls_unified", citation="as urls_unified", refetch="as urls_unified", hash_sources=False)
    return [r1, r2]


# --------------------------------------------------------------------------- CloudTrail (streaming)
CT_SCHEMA = pa.schema([("event_time", pa.string()), ("event_source", pa.string()), ("event_name", pa.string()), ("aws_region", pa.string()),
                       ("source_ip", pa.string()), ("user_agent", pa.string()), ("user_type", pa.string()), ("user_arn", pa.string()),
                       ("user_name", pa.string()), ("account_id", pa.string()), ("access_key_id", pa.string()), ("error_code", pa.string()),
                       ("error_message", pa.string()), ("request_parameters", pa.string()), ("response_elements", pa.string()),
                       ("event_id", pa.string()), ("event_type", pa.string()), ("read_only", pa.string()),
                       ("recipient_account_id", pa.string()), ("source_file", pa.string())])


def _ct_row(e: dict, src: str) -> dict:
    ui = e.get("userIdentity") or {}
    js = lambda v: None if v is None else json.dumps(v, separators=(",", ":"), sort_keys=True)
    rp = js(e.get("requestParameters"))
    re_ = js(e.get("responseElements"))
    return {"event_time": e.get("eventTime"), "event_source": e.get("eventSource"), "event_name": e.get("eventName"),
            "aws_region": e.get("awsRegion"), "source_ip": e.get("sourceIPAddress"), "user_agent": e.get("userAgent"),
            "user_type": ui.get("type"), "user_arn": ui.get("arn"), "user_name": ui.get("userName"), "account_id": ui.get("accountId"),
            "access_key_id": ui.get("accessKeyId"), "error_code": e.get("errorCode"), "error_message": e.get("errorMessage"),
            "request_parameters": rp, "response_elements": re_[:4000] if re_ else None, "event_id": e.get("eventID"),
            "event_type": e.get("eventType"), "read_only": None if e.get("readOnly") is None else str(e.get("readOnly")),
            "recipient_account_id": e.get("recipientAccountId"), "source_file": src}


def _stream_records(fh, src: str, writer, stats):
    """Stream {"Records":[ {...}, ... ]} without loading the whole document."""
    dec = json.JSONDecoder()
    buf = ""
    started = False
    batch = []
    eof = False
    while True:
        if not eof:
            chunk = fh.read(1 << 22)
            if not chunk:
                eof = True
            else:
                buf += chunk.decode("utf-8", errors="replace")
        if not started:
            k = buf.find("[")
            if k < 0:
                if eof:
                    return
                continue
            buf = buf[k + 1:]
            started = True
        pos = 0
        while True:
            while pos < len(buf) and buf[pos] in " \r\n\t,":
                pos += 1
            if pos >= len(buf) or buf[pos] == "]":
                break
            try:
                obj, end = dec.raw_decode(buf, pos)
            except json.JSONDecodeError:
                if eof:
                    stats["bad"] += 1
                    pos = len(buf)
                break
            batch.append(_ct_row(obj, src))
            pos = end
        buf = buf[pos:]
        if len(batch) >= 100_000:
            writer.write_table(pa.Table.from_pylist(batch, schema=CT_SCHEMA)); stats["events"] += len(batch); batch = []
        if eof and (not buf.strip() or buf.strip().startswith("]")):
            break
        if eof and pos == 0 and buf.strip():
            stats["bad"] += 1
            break
    if batch:
        writer.write_table(pa.Table.from_pylist(batch, schema=CT_SCHEMA)); stats["events"] += len(batch)


def _ct_finalize(tmpf: Path, name: str, sources, stats, licence, citation, refetch, notes, expected=None):
    con = connect()
    out = reset_dir(PROC / "muni" / name)
    cols = [f.name for f in CT_SCHEMA if f.name != "event_time"]
    write_parquet(con, f"""SELECT event_time::TIMESTAMPTZ AS ts, {', '.join(cols[:-4])}, read_only::BOOLEAN AS read_only, recipient_account_id, source_file
        FROM (SELECT DISTINCT ON (event_id) * FROM read_parquet({q(tmpf)}) ORDER BY event_id, source_file) d""", out, "ts, event_id")
    met = profile(con, out, ts_col="ts", label_col="event_source")
    met["top_error_codes"] = con.execute(f"SELECT error_code, count(*) FROM read_parquet({q(out/'part-0.parquet')}) WHERE error_code IS NOT NULL GROUP BY 1 ORDER BY 2 DESC LIMIT 10").fetchall()
    met["parse_stats"] = stats
    dup = con.execute(f"SELECT count(*) - count(DISTINCT event_id) FROM read_parquet({q(out/'part-0.parquet')})").fetchone()[0]
    stats["duplicate_events_removed"] = stats["events"] - met["rows"]
    chk = [check("dedupe_accounting", met["rows"] <= stats["events"], streamed=stats["events"], unique_event_ids=met["rows"]), check("no_unparseable_tail", stats["bad"] == 0, bad=stats["bad"]),
           check("event_id_unique", dup == 0, duplicates=dup)]
    if expected:
        chk.append(count_check("streamed_events_vs_research_1_9M", stats["events"], expected, tol=0.05))
    return finalize(out, dataset=name, domain="muni", sources=sources,
        schema={"ts": "eventTime (UTC)", "event_source": "eventSource", "event_name": "eventName", "aws_region": "awsRegion", "source_ip": "sourceIPAddress",
                "user_agent": "userAgent", "user_type": "userIdentity.type", "user_arn": "userIdentity.arn", "user_name": "userIdentity.userName",
                "account_id": "userIdentity.accountId", "access_key_id": "userIdentity.accessKeyId", "error_code": "errorCode", "error_message": "errorMessage",
                "request_parameters": "requestParameters as compact JSON string", "response_elements": "responseElements JSON (truncated 4000 chars)",
                "event_id": "eventID", "event_type": "eventType", "read_only": "readOnly", "recipient_account_id": "", "source_file": "archive member"},
        sort_keys=["ts", "event_id"], primary_key=["event_id"], rows_in=stats["events"], metrics=met, checks=chk, licence=licence,
        citation=citation, refetch=refetch, notes=notes)


def flaws():
    tar = RAW / "muni_cloudtrail_flaws" / "flaws_cloudtrail_logs.tar"
    TMP.mkdir(parents=True, exist_ok=True)
    tmpf = TMP / "flaws_ct.parquet"
    stats = {"events": 0, "bad": 0, "members": 0}
    w = pq.ParquetWriter(tmpf, CT_SCHEMA, compression="zstd")
    with tarfile.open(tar) as tf:
        for m in tf:
            if not m.isfile() or not m.name.endswith(".json.gz"):
                continue
            stats["members"] += 1
            with gzip.GzipFile(fileobj=tf.extractfile(m)) as gz:
                _stream_records(gz, m.name.rsplit("/", 1)[-1], w, stats)
            log(m.name, stats["events"])
    w.close()
    return _ct_finalize(tmpf, "cloudtrail_flaws", [tar], stats, "published by Summit Route (formal licence unverified)",
                        "Scott Piper, flaws.cloud CloudTrail logs (Summit Route, 2020)",
                        "curl -O https://summitroute.com/downloads/flaws_cloudtrail_logs.tar",
                        "Streamed from tar->gz->JSON (incremental raw_decode). The 20 gz members overlap: 1,939,207 records but only ~1.23M unique eventIDs; deduped by eventID (exact duplicates). Unlabelled real attacker+user activity (M28 anomaly).", expected=1_900_000)


def invictus():
    z = RAW / "muni_cloudtrail_invictus" / "aws_dataset.zip"
    TMP.mkdir(parents=True, exist_ok=True)
    tmpf = TMP / "invictus_ct.parquet"
    stats = {"events": 0, "bad": 0, "members": 0}
    w = pq.ParquetWriter(tmpf, CT_SCHEMA, compression="zstd")
    with zipfile.ZipFile(z) as zf:
        for n in zf.namelist():
            if "/CloudTrail/" in n and n.endswith(".json"):
                stats["members"] += 1
                _stream_records(io.BytesIO(zf.read(n)), n.rsplit("/", 1)[-1], w, stats)
    w.close()
    return _ct_finalize(tmpf, "cloudtrail_invictus", [z], stats, "MIT", "Invictus Incident Response, aws_dataset (2023)",
                        "git clone https://github.com/invictus-ir/aws_dataset", "Attack-simulation CloudTrail (all events belong to the simulated incident).")


REGISTRY = {"csic": csic, "cicids": cicids, "ddos": ddos, "payloads": payloads, "urls": urls, "flaws": flaws, "invictus": invictus}

if __name__ == "__main__":
    run_selected(REGISTRY, sys.argv[1:], "muni")
