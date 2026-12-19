"""AMI domain processing: London LCL, DLMS pcaps (session features), VUT load profile, MSEDCL RFP SLA table,
synthetic theft/FDI patterns (M18).

Usage: .venv\\Scripts\\python -I tools\\data\\process\\domains\\ami.py [lcl dlms vut rfp theft]
"""
from __future__ import annotations

import collections
import json
import re
import socket
import sys
from pathlib import Path

import numpy as np
import pyarrow as pa
import pyarrow.parquet as pq

sys.path.insert(0, str(Path(__file__).resolve().parent))
from _common import (PROC, RAW, TMP, check, connect, count_check, finalize, log, ml_checks, profile, q,  # noqa: E402
                     reset_dir, rel, row_hash_expr, run_selected, write_parquet)

snake = lambda c: re.sub(r"[^a-z0-9]+", "_", c.strip().lower()).strip("_")
LCL_DIR = RAW / "ami_london_lcl"
LCL_REFETCH = "kaggle datasets download -d jeanmidev/smart-meters-in-london -f <file> (blocks 0-1, informations_households.csv, acorn_details.csv)"


# --------------------------------------------------------------------------- London LCL
def lcl():
    con = connect()
    blocks = sorted((LCL_DIR / "halfhourly_dataset" / "halfhourly_dataset").glob("block_*.csv"))
    src = ", ".join(q(b) for b in blocks)
    con.execute(f"""CREATE TEMP TABLE l0 AS SELECT trim(LCLid) AS household, parse_filename(filename, true) AS block,
        strptime(left(trim(tstp), 19), '%Y-%m-%d %H:%M:%S')::TIMESTAMPTZ AS ts,
        TRY_CAST(nullif(trim("energy(kWh/hh)"), 'Null') AS DOUBLE) AS energy_kwh
        FROM read_csv([{src}], all_varchar=true, filename=true)""")
    n_in = con.execute("SELECT count(*) FROM l0").fetchone()[0]
    n_null = con.execute("SELECT count(*) FROM l0 WHERE energy_kwh IS NULL").fetchone()[0]
    con.execute("CREATE TEMP TABLE l1 AS SELECT DISTINCT ON (household, ts) * FROM l0 ORDER BY household, ts, energy_kwh NULLS LAST")
    n_out = con.execute("SELECT count(*) FROM l1").fetchone()[0]
    out = reset_dir(PROC / "ami" / "london_lcl_halfhourly")
    write_parquet(con, "SELECT household, ts, energy_kwh, block FROM l1", out, "household, ts")
    met = profile(con, out, ts_col="ts", extra_group="block")
    nh = con.execute("SELECT count(DISTINCT household) FROM l1").fetchone()[0]
    met["households"] = nh
    off = con.execute("SELECT count(*) FROM l1 WHERE minute(ts) NOT IN (0,30) OR second(ts) <> 0").fetchone()[0]
    neg = con.execute("SELECT count(*) FROM l1 WHERE energy_kwh < 0").fetchone()[0]
    r1 = finalize(out, dataset="london_lcl_halfhourly", domain="ami", sources=blocks,
        schema={"household": "LCLid", "ts": "half-hour end, as published (GMT, stored UTC)", "energy_kwh": "kWh per half hour ('Null' -> NULL)",
                "block": "source block file"}, sort_keys=["household", "ts"], primary_key=["household", "ts"], rows_in=n_in, metrics=met,
        checks=[check("dedupe_accounting", n_out <= n_in, rows_in=n_in, rows_out=n_out, duplicates_removed=n_in - n_out, null_energy=n_null),
                check("half_hour_grid_ge_99_99pct", off <= 1e-4 * n_out, off_grid=off,
                      note="LCL source contains a few off-grid stamps (e.g. 2012-12-18 15:13:37); kept as published"), check("no_negative_energy", neg == 0, negative=neg),
                check("households_in_blocks_0_1_about_100", 80 <= nh <= 120, households=nh)],
        licence="ODbL-1.0", citation="UK Power Networks, SmartMeter Energy Consumption Data in London Households (Low Carbon London), via Kaggle jeanmidev",
        refetch=LCL_REFETCH, notes="Only blocks 0-1 of 112 fetched (~5,566 households overall; this subset only).")
    # household info + acorn
    out2 = reset_dir(PROC / "ami" / "london_lcl_households")
    write_parquet(con, f"""SELECT trim(LCLid) AS household, trim(stdorToU) AS tariff, trim(Acorn) AS acorn, trim(Acorn_grouped) AS acorn_grouped,
        trim(file) AS block, trim(file) IN (SELECT DISTINCT block FROM l1) AS in_fetched_blocks
        FROM read_csv({q(LCL_DIR/'informations_households.csv')}, all_varchar=true)""", out2, "household")
    met2 = profile(con, out2, label_col="tariff", extra_group="in_fetched_blocks")
    n2 = con.execute(f"SELECT count(*) FROM read_csv({q(LCL_DIR/'informations_households.csv')})").fetchone()[0]
    r2 = finalize(out2, dataset="london_lcl_households", domain="ami", sources=[LCL_DIR / "informations_households.csv"],
        schema={"household": "LCLid", "tariff": "Std | ToU (dynamic time-of-use trial)", "acorn": "ACORN category", "acorn_grouped": "Affluent/Comfortable/Adversity/...",
                "block": "block file", "in_fetched_blocks": "half-hourly data present in lake"},
        sort_keys=["household"], primary_key=["household"], rows_in=n2, metrics=met2,
        checks=[count_check("rows_equal_source", met2["rows"], n2), count_check("households_vs_research_5567", met2["rows"], 5567, tol=0.001)],
        licence="ODbL-1.0", citation="as london_lcl_halfhourly", refetch=LCL_REFETCH)
    out3 = reset_dir(PROC / "ami" / "london_lcl_acorn")
    f3 = TMP / "acorn_details_utf8.csv"   # source has a few non-UTF-8 bytes (cp1252 '£' etc.)
    TMP.mkdir(parents=True, exist_ok=True)
    f3.write_text((LCL_DIR / "acorn_details.csv").read_bytes().decode("cp1252", errors="replace"), encoding="utf-8")
    import pandas as pd
    acorn = pd.read_csv(f3, dtype=str)
    cols = list(acorn.columns)
    con = connect()
    con.register("acorn_src", acorn)
    write_parquet(con, f"""SELECT "MAIN CATEGORIES" AS main_category, "CATEGORIES" AS category, "REFERENCE" AS reference,
        replace(acorn_col, 'ACORN-', '') AS acorn, TRY_CAST(index_value AS DOUBLE) AS index_value FROM (
        UNPIVOT acorn_src ON COLUMNS('ACORN-.*') INTO NAME acorn_col VALUE index_value)""",
                  out3, "main_category, category, reference, acorn")
    met3 = profile(con, out3)
    r3 = finalize(out3, dataset="london_lcl_acorn", domain="ami", sources=[LCL_DIR / "acorn_details.csv"],
        schema={"main_category": "", "category": "", "reference": "", "acorn": "A..Q", "index_value": "CACI index (100 = UK average)"},
        sort_keys=["main_category", "category", "reference", "acorn"], primary_key=None, rows_in=None, metrics=met3,
        checks=[check("acorn_cols_unpivoted", len([c for c in cols if c.startswith("ACORN-")]) == 17)],
        licence="ODbL-1.0 (Kaggle)", citation="CACI ACORN via Kaggle smart-meters-in-london", refetch=LCL_REFETCH,
        notes="Unpivoted to long (acorn, index_value).")
    return [r1, r2, r3]


# --------------------------------------------------------------------------- DLMS pcaps
APDU = {0x01: "initiate_request", 0x08: "initiate_response", 0x0E: "confirmed_service_error", 0x0F: "data_notification",
        0x21: "glo_initiate_request", 0x28: "glo_initiate_response",
        0x60: "aarq", 0x61: "aare", 0x62: "rlrq", 0x63: "rlre",
        0xC0: "get_request", 0xC1: "set_request", 0xC2: "event_notification", 0xC3: "action_request",
        0xC4: "get_response", 0xC5: "set_response", 0xC7: "action_response",
        0xC8: "glo_get_request", 0xC9: "glo_set_request", 0xCA: "glo_event_notification", 0xCB: "glo_action_request",
        0xCC: "glo_get_response", 0xCD: "glo_set_response", 0xCF: "glo_action_response",
        0xD0: "ded_get_request", 0xD1: "ded_set_request", 0xD2: "ded_event_notification", 0xD3: "ded_action_request",
        0xD4: "ded_get_response", 0xD5: "ded_set_response", 0xD7: "ded_action_response",
        0xD8: "exception_response", 0xD9: "access_request", 0xDA: "access_response", 0xDB: "general_glo_ciphering",
        0xDC: "general_ded_ciphering", 0xDD: "general_ciphering", 0xDF: "general_signing", 0xE0: "general_block_transfer"}
MECH = {0: "none", 1: "lls", 2: "hls", 3: "hls_md5", 4: "hls_sha1", 5: "hls_gmac", 6: "hls_sha256", 7: "hls_ecdsa"}
APPCTX = {1: "ln_no_cipher", 2: "sn_no_cipher", 3: "ln_cipher", 4: "sn_cipher"}
COUNT_TYPES = ["aarq", "aare", "rlrq", "rlre", "get_request", "get_response", "set_request", "set_response", "action_request",
               "action_response", "event_notification", "data_notification", "glo_get_request", "glo_get_response",
               "glo_set_request", "glo_set_response", "glo_action_request", "glo_action_response", "general_glo_ciphering",
               "general_ded_ciphering", "general_ciphering", "exception_response", "confirmed_service_error", "other", "non_dlms"]


def _ber_len(b: bytes, i: int):
    if i >= len(b):
        return None, i
    x = b[i]
    if x < 0x80:
        return x, i + 1
    n = x & 0x7F
    if n == 0 or i + 1 + n > len(b):
        return None, i + 1
    return int.from_bytes(b[i + 1:i + 1 + n], "big"), i + 1 + n


def _tlvs(b: bytes):
    i, out = 0, []
    while i + 1 < len(b):
        t = b[i]
        ln, j = _ber_len(b, i + 1)
        if ln is None:
            break
        out.append((t, b[j:j + ln]))
        i = j + ln
    return out


def _apdu_info(apdu: bytes) -> dict:
    d = {"apdu_tag": apdu[0] if apdu else None}
    if not apdu:
        return d
    tag = apdu[0]
    d["apdu_type"] = APDU.get(tag, "other")
    if tag in (0x60, 0x61):
        ln, j = _ber_len(apdu, 1)
        for t, v in _tlvs(apdu[j:j + (ln or 0)]):
            if t == 0xA1 and len(v) >= 9:      # application-context-name
                d["app_context_id"] = v[-1]
            elif t in (0x8B, 0x89) and len(v) >= 7:  # mechanism-name (AARQ 8B / AARE 89)
                d["mechanism_id"] = v[-1]
            elif t in (0xA6, 0xA4):            # calling / responding AP title
                d["ap_title"] = v[2:].hex() if len(v) > 2 else v.hex()
            elif t in (0xAC, 0xAA):            # authentication value
                d["auth_value_len"] = max(len(v) - 2, 0)
            elif t == 0xA2 and tag == 0x61 and len(v) >= 3:  # association result
                d["aare_result"] = v[-1]
            elif t == 0xA3 and tag == 0x61 and len(v) >= 5:  # result-source-diagnostic
                d["aare_diag"] = v[-1]
            elif t == 0xBE and len(v) >= 3:     # user-information: OCTET STRING containing xDLMS initiate
                inner = v[2:]
                if inner:
                    d["user_info_apdu"] = APDU.get(inner[0], f"0x{inner[0]:02x}")
                    if inner[0] in (0x21, 0x28) and len(inner) > 3:
                        ln2, k = _ber_len(inner, 1)
                        d["security_control"] = inner[k] if k < len(inner) else None
    elif tag in (0xC8, 0xC9, 0xCA, 0xCB, 0xCC, 0xCD, 0xCF, 0xD0, 0xD1, 0xD2, 0xD3, 0xD4, 0xD5, 0xD7):
        ln, j = _ber_len(apdu, 1)
        if j + 5 <= len(apdu):
            d["security_control"] = apdu[j]
            d["invocation_counter"] = int.from_bytes(apdu[j + 1:j + 5], "big")
    elif tag in (0xDB, 0xDC):
        ln, j = _ber_len(apdu, 1)      # system title
        st = apdu[j:j + (ln or 0)]
        d["ap_title"] = st.hex()
        ln2, k = _ber_len(apdu, j + (ln or 0))
        if k + 5 <= len(apdu):
            d["security_control"] = apdu[k]
            d["invocation_counter"] = int.from_bytes(apdu[k + 1:k + 5], "big")
    return d


def _wrapper_frames(stream: bytes):
    i, out = 0, []
    while i + 8 <= len(stream):
        ver = int.from_bytes(stream[i:i + 2], "big")
        if ver != 1:
            return out, False
        src, dst, ln = (int.from_bytes(stream[i + k:i + k + 2], "big") for k in (2, 4, 6))
        out.append((src, dst, stream[i + 8:i + 8 + ln]))
        i += 8 + ln
    return out, True


def _hdlc_frames(payload: bytes):
    """Split 7E-delimited HDLC frames; return list of (control, llc, apdu)."""
    out = []
    for raw in payload.split(b"\x7e"):
        if len(raw) < 7:
            continue
        fmt = raw[0]
        if fmt & 0xF0 != 0xA0:
            continue
        i = 2
        for _ in range(2):  # dest + src address (LSB=1 terminates)
            while i < len(raw) and not raw[i] & 1:
                i += 1
            i += 1
        if i >= len(raw):
            continue
        ctrl = raw[i]
        i += 1
        apdu = b""
        llc = None
        if not ctrl & 1:  # I-frame -> HCS + info
            info = raw[i + 2:-2]
            if info[:2] in (b"\xe6\xe6", b"\xe6\xe7"):
                llc = "request" if info[1] == 0xE6 else "response"
                apdu = info[3:]
        out.append((ctrl, llc, apdu))
    return out


def dlms():
    import dpkt
    pcaps = sorted((RAW / "ami_dlms_pcaps").glob("*/*.pcap"))
    apdus, sessions = [], {}
    skipped_non_dlms = {}  # e.g. DNS on :53 captured alongside the DLMS session
    for pc in pcaps:
        with open(pc, "rb") as fh:
            r = dpkt.pcap.Reader(fh)
            lt = r.datalink()
            streams = collections.defaultdict(list)
            for frame_no, (ts, buf) in enumerate(r, 1):
                try:
                    if lt == 1:
                        ip = dpkt.ethernet.Ethernet(buf).data
                    elif lt == 0:
                        ip = dpkt.loopback.Loopback(buf).data
                    elif lt == 113:
                        ip = dpkt.sll.SLL(buf).data
                    else:
                        ip = dpkt.ip.IP(buf)
                    tcp = ip.data
                    if not isinstance(tcp, (dpkt.tcp.TCP, dpkt.udp.UDP)):
                        continue
                    src = socket.inet_ntop(socket.AF_INET6 if isinstance(ip, dpkt.ip6.IP6) else socket.AF_INET, ip.src)
                    dst = socket.inet_ntop(socket.AF_INET6 if isinstance(ip, dpkt.ip6.IP6) else socket.AF_INET, ip.dst)
                except Exception:
                    continue
                if not tcp.data:
                    continue
                streams[(src, tcp.sport, dst, tcp.dport, "tcp" if isinstance(tcp, dpkt.tcp.TCP) else "udp")].append((ts, frame_no, bytes(tcp.data)))
        # pair directions into sessions; server = side with DLMS port 4059-4069
        for (s, sp, d, dp, l4), segs in streams.items():
            if not (4059 <= dp <= 4069 or 4059 <= sp <= 4069):
                skipped_non_dlms[pc.name] = skipped_non_dlms.get(pc.name, 0) + len(segs)
                continue
            if 4059 <= dp <= 4069:
                key, direction = (pc.name, s, sp, d, dp), "c2s"
            elif 4059 <= sp <= 4069:
                key, direction = (pc.name, d, dp, s, sp), "s2c"
            else:
                key, direction = (pc.name, s, sp, d, dp), "c2s"
            sid = f"{pc.parent.name}/{pc.stem}:{key[1]}:{key[2]}-{key[3]}:{key[4]}"
            sess = sessions.setdefault(sid, {"pcap": rel(pc), "session_id": sid, "client_ip": key[1], "client_port": key[2],
                                              "server_ip": key[3], "server_port": key[4], "n_packets": 0, "n_bytes": 0,
                                              "ts": [], "transport": None, "l4": l4})
            stream = b"".join(x[2] for x in segs)
            sess["n_packets"] += len(segs)
            sess["n_bytes"] += len(stream)
            sess["ts"] += [x[0] for x in segs]
            frames, ok = _wrapper_frames(stream)
            if ok and frames:
                sess["transport"] = "wrapper"
                # map frames back to segment timestamps approximately (one frame per segment typical)
                for idx, (wsrc, wdst, apdu) in enumerate(frames):
                    ts, fno = segs[min(idx, len(segs) - 1)][:2]
                    info = _apdu_info(apdu)
                    apdus.append({"session_id": sid, "pcap": rel(pc), "frame_no": fno, "ts_epoch": ts, "direction": direction,
                                  "transport": "wrapper", "src_wport": wsrc, "dst_wport": wdst, "hdlc_control": None,
                                  "apdu_len": len(apdu), **info})
                    if direction == "c2s":
                        sess.setdefault("client_sap", wsrc); sess.setdefault("server_sap", wdst)
                continue
            if stream[:1] == b"\x7e":
                sess["transport"] = "hdlc"
                for ts, fno, seg in segs:
                    for ctrl, llc, apdu in _hdlc_frames(seg):
                        info = _apdu_info(apdu) if apdu else {"apdu_tag": None, "apdu_type": None}
                        apdus.append({"session_id": sid, "pcap": rel(pc), "frame_no": fno, "ts_epoch": ts,
                                      "direction": {"request": "c2s", "response": "s2c"}.get(llc, direction), "transport": "hdlc",
                                      "src_wport": None, "dst_wport": None, "hdlc_control": ctrl, "apdu_len": len(apdu), **info})
                continue
            sess["transport"] = sess["transport"] or "non_dlms"
            for ts, fno, seg in segs:
                apdus.append({"session_id": sid, "pcap": rel(pc), "frame_no": fno, "ts_epoch": ts, "direction": direction,
                              "transport": "non_dlms", "apdu_len": len(seg), "apdu_tag": None, "apdu_type": "non_dlms"})
    # session features
    by_s = collections.defaultdict(list)
    for a in apdus:
        by_s[a["session_id"]].append(a)
    rows = []
    for sid, s in sessions.items():
        al = by_s.get(sid, [])
        aarq = next((a for a in al if a.get("apdu_type") == "aarq"), {})
        aare = next((a for a in al if a.get("apdu_type") == "aare"), {})
        cnt = collections.Counter(a.get("apdu_type") or "hdlc_control" for a in al)
        sc = sorted({a["security_control"] for a in al if a.get("security_control") is not None})
        ciph = sorted({a["apdu_type"].split("_")[0] for a in al if (a.get("apdu_type") or "").startswith(("glo_", "ded_"))} |
                      {a["apdu_type"] for a in al if a.get("apdu_type") in ("general_glo_ciphering", "general_ded_ciphering", "general_ciphering")})
        mech = aarq.get("mechanism_id", aare.get("mechanism_id"))
        has_aarq = bool(aarq)
        if not has_aarq:
            mlabel = "no_aarq"
        elif mech is None:
            mlabel = "none"   # AARQ without mechanism-name = lowest-level security
        else:
            mlabel = MECH.get(mech, f"mech_{mech}")
        row = {"pcap": s["pcap"], "session_id": sid, "transport": s["transport"], "client_ip": s["client_ip"],
               "client_port": s["client_port"], "server_ip": s["server_ip"], "server_port": s["server_port"],
               "client_sap": s.get("client_sap"), "server_sap": s.get("server_sap"),
               "start_epoch": min(s["ts"]) if s["ts"] else None, "end_epoch": max(s["ts"]) if s["ts"] else None,
               "n_packets": s["n_packets"], "n_bytes": s["n_bytes"], "n_apdus": sum(1 for a in al if a.get("apdu_type")),
               "aarq_seen": has_aarq, "aare_seen": bool(aare),
               "app_context": APPCTX.get(aarq.get("app_context_id"), None if not has_aarq else f"ctx_{aarq.get('app_context_id')}"),
               "mechanism_id": mech, "auth_mechanism": mlabel,
               "calling_ap_title": aarq.get("ap_title"), "auth_value_len": aarq.get("auth_value_len"),
               "aarq_user_info": aarq.get("user_info_apdu"), "aare_result": aare.get("aare_result"), "aare_diag": aare.get("aare_diag"),
               "association_accepted": (aare.get("aare_result") == 0) if aare else None,
               "cipher": "+".join(ciph) if ciph else ("none" if has_aarq or al else None),
               "security_controls": ",".join(f"0x{x:02x}" for x in sc) or None,
               "security_suite": (sc[0] & 0x0F) if sc else None,
               "authenticated_apdus": any(x & 0x10 for x in sc), "encrypted_apdus": any(x & 0x20 for x in sc),
               "release_seen": cnt.get("rlrq", 0) > 0}
        for t in COUNT_TYPES:
            row[f"n_{t}"] = cnt.get(t, 0)
        row["l4"] = s.get("l4")
        rows.append(row)
    con = connect()
    TMP.mkdir(parents=True, exist_ok=True)
    apdu_cols = ["session_id", "pcap", "frame_no", "ts_epoch", "direction", "transport", "src_wport", "dst_wport", "hdlc_control",
                 "apdu_len", "apdu_tag", "apdu_type", "app_context_id", "mechanism_id", "ap_title", "auth_value_len", "aare_result",
                 "aare_diag", "user_info_apdu", "security_control", "invocation_counter"]
    pq.write_table(pa.Table.from_pylist([{c: a.get(c) for c in apdu_cols} for a in apdus]), TMP / "dlms_apdus.parquet")
    pq.write_table(pa.Table.from_pylist(rows), TMP / "dlms_sessions.parquet")
    results = []
    out = reset_dir(PROC / "ami" / "dlms_apdus")
    write_parquet(con, f"SELECT make_timestamptz((ts_epoch*1e6)::BIGINT) AS ts, * FROM read_parquet({q(TMP/'dlms_apdus.parquet')})", out,
                  "pcap, session_id, frame_no")
    met = profile(con, out, ts_col="ts", label_col="apdu_type")
    results.append(finalize(out, dataset="dlms_apdus", domain="ami", sources=pcaps,
        schema={c: "" for c in ["ts"] + apdu_cols} | {"apdu_type": "DLMS/COSEM APDU (IEC 62056-5-3 tags)", "mechanism_id": "AARQ/AARE mechanism-name id",
                "security_control": "SC byte of ciphered APDU (0x10 auth, 0x20 enc, low nibble suite)", "src_wport": "wrapper source wPort (client SAP for c2s)"},
        sort_keys=["pcap", "session_id", "frame_no"], primary_key=None, rows_in=None, metrics=met,
        checks=[check("aarq_found", met["label_distribution"].get("aarq", 0) > 0)],
        licence="GPL-2.0 (pcaps from wireshark-dlms repos)", citation="htanwar922/wireshark-dlms, bearxiong99/wireshark-dlms (Gurux client/server)",
        refetch="git clone https://github.com/htanwar922/wireshark-dlms ; git clone https://github.com/bearxiong99/wireshark-dlms (pcaps only)",
        notes=f"Parsed with dpkt + an in-house BER/A-XDR walker (no decryption). Benign lab traffic only. "
              f"Flows not touching DLMS ports 4059-4069 skipped (packets per pcap): {skipped_non_dlms}"))
    out = reset_dir(PROC / "ami" / "dlms_sessions")
    write_parquet(con, f"""SELECT make_timestamptz((start_epoch*1e6)::BIGINT) AS start_ts, * FROM read_parquet({q(TMP/'dlms_sessions.parquet')})""",
                  out, "pcap, start_epoch")
    met = profile(con, out, label_col="auth_mechanism", extra_group="transport")
    mechs = set(met["label_distribution"])
    results.append(finalize(out, dataset="dlms_sessions", domain="ami", sources=pcaps,
        schema={c: "" for c in rows[0]} | {"auth_mechanism": "none|lls|hls|hls_gmac|... from AARQ mechanism-name; no_aarq if no association seen",
                "client_sap": "wrapper client SAP (0x10 public, 0x20 reader/LLS, 0x30 utility settings/HLS in IS 15959 practice)",
                "cipher": "glo/ded/general_* ciphered APDU families seen", "security_controls": "distinct SC bytes"},
        sort_keys=["pcap", "start_ts"], primary_key=["session_id"], rows_in=len(rows), metrics=met,
        checks=[check("lls_and_hls_present", ("lls" in mechs) and any(m.startswith("hls") for m in mechs), mechanisms=sorted(mechs)),
                check("ciphered_session_present", any(r["encrypted_apdus"] for r in rows))],
        licence="GPL-2.0", citation="as dlms_apdus", refetch="as dlms_apdus"))
    # ML M24
    out = reset_dir(PROC / "ml" / "m24_dlms_session" / "dlms_pcaps")
    feat = [c for c in rows[0] if c not in ("pcap",)]
    test_pcaps = ("Output-Ciphered-HLS-AuthEnc", "Output-EPRI")
    replay_pcaps = ("Output-Ciphered-Director",)
    split = ("CASE " + " ".join(f"WHEN pcap LIKE '%{p}.pcap' THEN 'test'" for p in test_pcaps) + " " +
             " ".join(f"WHEN pcap LIKE '%{p}.pcap' THEN 'replay'" for p in replay_pcaps) + " ELSE 'train' END")
    write_parquet(con, f"""SELECT *, coalesce(mechanism_id::VARCHAR, '') AS label_raw, auth_mechanism AS label, {split} AS split,
        {row_hash_expr(['pcap'] + feat)} AS row_hash FROM read_parquet({q(TMP/'dlms_sessions.parquet')})""", out, "split, pcap, start_epoch")
    met = profile(con, out, label_col="label", split_col="split")
    results.append(finalize(out, dataset="m24_dlms_pcaps", domain="ml/m24_dlms_session", sources=pcaps,
        schema={c: "see ami/dlms_sessions" for c in rows[0]} | {"label_raw": "mechanism id", "label": "auth mechanism (domains.yaml m24)",
                "split": f"by pcap: test={test_pcaps}, replay={replay_pcaps}, rest train", "row_hash": "md5"},
        sort_keys=["split", "pcap"], primary_key=["session_id"], rows_in=len(rows), metrics=met, checks=ml_checks(con, out),
        licence="GPL-2.0", citation="as dlms_apdus", refetch="as dlms_apdus",
        notes="Tiny benign set (session templates). Attack sessions (HLS->LLS downgrade etc.) are to be generated with Gurux; M24 is mostly rule-based."))
    return results


# --------------------------------------------------------------------------- VUT extended load profile
def vut():
    f = RAW / "ami_dlms_secure_deploy_vut" / "VZ6_030_021_VUT_D_0000_v1.csv"
    con = connect()
    cols = [r[0] for r in con.execute(f"DESCRIBE SELECT * FROM read_csv({q(f)}, delim=';', all_varchar=true)").fetchall()]
    sel, schema = [], {"ts": "15-min interval end (source local time, no TZ; stored as UTC)"}
    for c in cols[1:]:
        m = re.match(r"(.+)\(([^,]+),([^)]+)\)", c)
        name, unit, scale = m.group(1), m.group(2), float(m.group(3))
        nm = snake(re.sub(r"(?<!^)(?=[A-Z])", "_", name)) + "_" + unit.lower()
        sel.append(f'"{c}"::DOUBLE * {scale} AS {nm}')
        schema[nm] = f"{name} in {unit} (raw x scaler {scale})"
    out = reset_dir(PROC / "ami" / "vut_extended_load_profile")
    write_parquet(con, f"""SELECT "Time"::TIMESTAMPTZ AS ts, {', '.join(sel)} FROM read_csv({q(f)}, delim=';', all_varchar=true)""", out, "ts")
    met = profile(con, out, ts_col="ts")
    n_in = con.execute(f"SELECT count(*) FROM read_csv({q(f)}, delim=';', all_varchar=true)").fetchone()[0]
    v = con.execute(f"SELECT min(avg_voltage_v), max(avg_voltage_v) FROM read_parquet({q(out/'part-0.parquet')})").fetchone()
    return finalize(out, dataset="vut_extended_load_profile", domain="ami", sources=[f, f.parent / "ReadMeFile.txt"], schema=schema,
        sort_keys=["ts"], primary_key=["ts"], rows_in=n_in, metrics=met,
        checks=[count_check("rows_equal_source", met["rows"], n_in), count_check("31_days_x_96", met["rows"], 2976),
                check("voltage_scaled_plausible_200_260V", 200 <= v[0] and v[1] <= 260, min_v=v[0], max_v=v[1])],
        licence="CC BY-NC-SA 4.0 (ReadMe)", citation="Mlýnek, Kohout (Brno Univ. of Technology), Dataset for Secure deployment of Smart Meters (2024)",
        refetch="see data/raw/ami_dlms_secure_deploy_vut/SOURCE.txt",
        notes="Synthetic emulator output (March 2026, 15 min). Scalers from column headers applied.")


# --------------------------------------------------------------------------- MSEDCL RFP SLA table
SLA_ROWS = [
    # (sla_no, category, sla_name, threshold_pct, within_hours, metric_basis, penalty_pct_per_step, step_pct, penalty_cap_pct, cap_trigger_below_pct, key_phrase)
    (1, "scheduled_task", "Periodic collection of interval load profile data for the day (30-min interval)", 95.0, 8, "meters", 0.4, 1.0, 2.0, 91.0, "From 95% of meters"),
    (2, "scheduled_task", "Periodic collection of interval load profile data for the day (30-min interval)", 98.0, 12, "meters", 0.4, 1.0, 2.0, 94.0, "From 98% of meters"),
    (3, "scheduled_task", "Scheduled daily meter readings: previous days' interval energy and total accumulated energy", 99.5, 24, "meters (hours after midnight)", 0.5, 1.0, 5.0, 90.5, "From 99.5% of"),
    (4, "scheduled_task", "Monthly energy audit and reliability indices report (DT-wise)", 100.0, 384, "DT installed meters", 0.1875, 1.0, 1.5, 93.0, "From 100% of DT"),
    (5, "scheduled_task", "Monthly energy audit and reliability indices report (Feeder-wise)", 100.0, 384, "Feeder meters", 0.25, 0.5, 1.5, 97.5, "installed Feeder"),
    (6, "system_availability", "Availability of AMI System per month", 99.5, None, "system (monthly)", 0.8, 0.5, 8.0, 95.0, "Availability of AMI"),
]
PERF_ROWS = [  # (item, requirement_text, threshold_pct, within_minutes, key_phrase)
    ("Load profile data read: one-month block load profile for installed meters", "From 98% of the meters in 12 hours after the midnight", 98.0, 720, "One-month block load profile"),
    ("On-demand remote read of an individual meter (7 days interval energy + total energy)", "Within 2 minutes", 100.0, 2, "Within 2 minutes"),
    ("Ping response for selected installed meters", "Action performed at 98% of meters within [5] minute", 98.0, 5, "meters within [5] minute"),
    ("Ping response for an individual meter", "Action performed within 3 seconds", 100.0, 0.05, "Action performed within 3"),
    ("Meter loss and restoration of supply alert for all affected meters", "Alert to be received within 3 minutes for 60% of meters", 60.0, 3, "minutes for 60% of meters"),
    ("Meter tamper alert for an individual meter", "Alert to be received within 3 minutes", 100.0, 3, "5. Meter Tamper Alerts"),
    ("Power quality alert for an individual meter", "Alert to be received within 5 minutes", 100.0, 5, "6. Power Quality Alerts"),
    ("Firmware upgrade (batch >= 20% of installed base)", "Action performed at 99% of meters within [18] hours", 99.0, 1080, "meters within [18] hours"),
    ("Firmware upgrade (batch >= 20% of installed base)", "Action performed at 99.9% of meters within [24] hours", 99.9, 1440, "7. Firmware upgrade"),
    ("Remotely altering settings in meter (batch >= 20%)", "Action performed at 99% of meters within [8] hours", 99.0, 480, "8. Remotely altering settings"),
    ("Remotely altering settings in meter (batch >= 20%)", "Action performed at 99.9% of meters within [24] hours", 99.9, 1440, "9. Remotely read events logs"),
    ("Remotely read full event log", "Action performed at 90% of meters within [30] minutes", 90.0, 30, "meters within [30] minutes"),
    ("Remotely read full event log", "Action performed at 99% of meters within 1 hour", 99.0, 60, "meters within 1 hour"),
    ("Remotely read full event log", "Action performed at 99.9% of meters within [6] hours", 99.9, 360, "of meters within [6] hours"),
    ("VEE processing for all installed meters", "Action performed in [15] mins", 100.0, 15, "10. VEE processing"),
    ("Disaster recovery RTO", "[4 hours] as agreed", None, 240, "Recovery Time Objective (RTO)"),
    ("Disaster recovery RPO", "[2 hours] as agreed", None, 120, "Recovery Point Objective (RPO)"),
    ("On-demand remote reads of a group of 10% of installed meters", "95% complete within 2 hrs", 95.0, 120, "95% complete within 2 hrs"),
    ("On-demand remote reads of a group of 10% of installed meters", "100% complete within 4 hrs", 100.0, 240, "100% complete within 4 hrs"),
]


def rfp():
    d = RAW / "ami_tender_msedcl_rfp"
    txt = (d / "MSEDCL_AMISP_RFP_MMD-T-NSC-05-0922.txt").read_text(encoding="utf-8", errors="replace")
    flat = re.sub(r"\s+", " ", txt)
    con = connect()
    TMP.mkdir(parents=True, exist_ok=True)
    cols = ["sla_no", "category", "sla_name", "threshold_pct", "within_hours", "metric_basis", "penalty_pct_of_service_charge_per_step",
            "step_pct", "penalty_cap_pct", "cap_applies_below_pct", "key_phrase"]
    t1 = pa.Table.from_pylist([dict(zip(cols, r)) | {"source_section": "Section 6, cl. 7.5 SLA (RFP pp. 197-198)",
                                                      "overall_cap_pct_of_service_charge": 20.0,
                                                      "phrase_found_in_text": re.sub(r"\s+", " ", r[-1]) in flat} for r in SLA_ROWS])
    pq.write_table(t1, TMP / "sla.parquet")
    pcols = ["item", "requirement", "threshold_pct", "within_minutes", "key_phrase"]
    t2 = pa.Table.from_pylist([dict(zip(pcols, r)) | {"source_section": "Section 6, cl. 9.4 SAT minimum performance tests (RFP pp. 218-219)",
                                                       "phrase_found_in_text": re.sub(r"\s+", " ", r[-1]) in flat} for r in PERF_ROWS])
    pq.write_table(t2, TMP / "perf.parquet")
    results = []
    for name, tmpf, sk, n, desc in (("msedcl_rfp_sla", "sla.parquet", "sla_no", len(SLA_ROWS), "SLA penalty table"),
                                    ("msedcl_rfp_performance", "perf.parquet", "item", len(PERF_ROWS), "SAT performance requirements")):
        out = reset_dir(PROC / "ami" / name)
        write_parquet(con, f"SELECT * FROM read_parquet({q(TMP/tmpf)})", out, sk)
        met = profile(con, out)
        nf = con.execute(f"SELECT count(*) FROM read_parquet({q(out/'part-0.parquet')}) WHERE NOT phrase_found_in_text").fetchone()[0]
        results.append(finalize(out, dataset=name, domain="ami", sources=[d / "MSEDCL_AMISP_RFP_MMD-T-NSC-05-0922.txt", d / "MSEDCL_AMISP_RFP_MMD-T-NSC-05-0922.pdf"],
            schema={c: "" for c in t1.column_names if name.endswith("sla")} | ({c: "" for c in t2.column_names} if name.endswith("performance") else {})
                   | {"penalty_pct_of_service_charge_per_step": "deduction % of AMISP service charge per step shortfall", "step_pct": "shortfall step size (pct points)",
                      "cap_applies_below_pct": "max penalty applies when performance below this", "phrase_found_in_text": "provenance check against RFP text"},
            sort_keys=[sk], primary_key=None, rows_in=n, metrics=met,
            checks=[count_check("rows", met["rows"], n), check("every_row_traceable_to_rfp_text", nf == 0, not_found=nf)],
            licence="Public tender document", citation="MSEDCL RFP MMD/T-NSC-05/0922 for AMISP (REC SBD template)",
            refetch="see data/raw/ami_tender_msedcl_rfp/SOURCE.txt",
            notes=f"{desc} transcribed from the RFP text (pdftotext); each row carries a key phrase verified against the text. "
                  "The PDF/TXT stay in data/raw as-is (KEEP)."))
    return results


# --------------------------------------------------------------------------- synthetic theft / FDI (M18)
PATTERNS = ["min_reduction", "weekly_pct", "progressive", "cut_off", "peak_reduction", "peak_shift", "swap"]


def _apply(pattern: str, day: np.ndarray, rng: np.random.Generator, k: int, n_attack_days: int, params: dict) -> np.ndarray:
    """day: (48,) kWh. k = index of the day inside the attack window."""
    x = day.copy()
    if pattern == "min_reduction":        # clip to a low threshold (consumption never shows above gamma)
        return np.minimum(x, params["gamma"])
    if pattern == "weekly_pct":           # report a weekly random fraction of true consumption
        a = params["weekly_alpha"][k // 7]
        return x * a
    if pattern == "progressive":          # fraction ramps from 1 down to alpha_min over the window
        a = 1.0 - (1.0 - params["alpha_min"]) * min(1.0, (k + 1) / max(1, n_attack_days * 0.5))
        return x * a
    if pattern == "cut_off":              # bypass: zero for a random contiguous window each day
        s = rng.integers(0, 48)
        L = rng.integers(8, 25)           # 4-12 h
        idx = (np.arange(L) + s) % 48
        x[idx] = 0.0
        return x
    if pattern == "peak_reduction":       # 17:00-22:00 reduced to alpha
        x[34:44] *= params["peak_alpha"]
        return x
    if pattern == "peak_shift":           # move peak energy into 00:00-06:00, daily total preserved
        moved = x[34:44].sum() * params["shift_frac"]
        x[34:44] *= (1 - params["shift_frac"])
        x[0:12] += moved / 12
        return x
    if pattern == "swap":                 # reverse the day profile (cheap/expensive hours swapped)
        return x[::-1].copy()
    raise ValueError(pattern)


def theft():
    con = connect()
    lcl_pq = PROC / "ami" / "london_lcl_halfhourly" / "part-0.parquet"
    if not lcl_pq.exists():
        lcl()
    ceew_dir = PROC / "meters"
    ceew_files = list(ceew_dir.rglob("*.parquet")) if ceew_dir.exists() else []
    # LCL subset: households with >= 365 complete days, deterministic order
    con.execute(f"""CREATE TEMP TABLE days AS SELECT household, (ts - INTERVAL 30 MINUTE)::DATE AS day,
        list(energy_kwh ORDER BY ts) AS hh, count(energy_kwh) AS n FROM read_parquet({q(lcl_pq)}) GROUP BY 1,2""")
    hh_ok = [r[0] for r in con.execute("""SELECT household FROM days WHERE n = 48 GROUP BY 1 HAVING count(*) >= 365
        ORDER BY md5(household) LIMIT 60""").fetchall()]
    data = con.execute(f"""SELECT household, day, hh FROM days WHERE n = 48 AND household IN ({', '.join("'" + h + "'" for h in hh_ok)})
        ORDER BY household, day""").fetchall()
    by_h = collections.defaultdict(list)
    src_of = {}
    for h, dday, arr in data:
        by_h[h].append((dday, np.asarray(arr, dtype=float))); src_of[h] = "lcl"
    # CEEW (real Indian UP households, 15-min kWh) -> half-hourly by summing 15-min pairs (IST days)
    ceew_15 = PROC / "meters" / "smart_meter_15min" / "part-0.parquet"
    if ceew_15.exists():
        con.execute(f"""CREATE TEMP TABLE cdays AS SELECT meter, (ts AT TIME ZONE 'Asia/Kolkata')::DATE AS day,
            list(kwh ORDER BY ts) AS q, count(kwh) AS n FROM read_parquet({q(ceew_15)}) GROUP BY 1,2""")
        c_ok = [r[0] for r in con.execute("""SELECT meter FROM cdays WHERE n = 96 GROUP BY 1 HAVING count(*) >= 365
            ORDER BY md5(meter) LIMIT 60""").fetchall()]
        if c_ok:
            for m, dday, arr in con.execute(f"""SELECT meter, day, q FROM cdays WHERE n = 96 AND meter IN ({', '.join("'" + m + "'" for m in c_ok)})
                    ORDER BY meter, day""").fetchall():
                a = np.asarray(arr, dtype=float).reshape(48, 2).sum(axis=1)
                hid = f"ceew_{m}"
                by_h[hid].append((dday, a)); src_of[hid] = "ceew"
        hh_ok = hh_ok + [f"ceew_{m}" for m in c_ok]
    rng = np.random.default_rng(20261031)
    rows = {"household": [], "source_household": [], "source": [], "day": [], "pattern": [], "attack_active": [], "synthetic": []}
    for i in range(48):
        rows[f"hh_{i:02d}"] = []
    rows["daily_kwh"] = []
    rows["daily_kwh_true"] = []
    params_log = []
    for h in hh_ok:
        days = by_h[h]
        nd = len(days)
        for pattern in ["none"] + PATTERNS:
            start = int(rng.integers(int(nd * 0.3), int(nd * 0.6))) if pattern != "none" else nd
            n_att = nd - start
            allv = np.concatenate([d[1] for d in days])
            params = {"gamma": float(np.quantile(allv, rng.uniform(0.3, 0.6))), "alpha_min": float(rng.uniform(0.2, 0.5)),
                      "peak_alpha": float(rng.uniform(0.2, 0.6)), "shift_frac": float(rng.uniform(0.5, 0.9)),
                      "weekly_alpha": rng.uniform(0.2, 0.8, size=n_att // 7 + 2).tolist()}
            if pattern != "none":
                params_log.append({"household": h, "pattern": pattern, "attack_start_day": str(days[start][0]) if start < nd else None,
                                   **{k: v for k, v in params.items() if k != "weekly_alpha"}})
            vid = h if pattern == "none" else f"{h}__{pattern}"
            for j, (dday, arr) in enumerate(days):
                active = pattern != "none" and j >= start
                y = _apply(pattern, arr, rng, j - start, n_att, params) if active else arr
                rows["household"].append(vid); rows["source_household"].append(h); rows["source"].append(src_of[h])
                rows["day"].append(dday); rows["pattern"].append(pattern); rows["attack_active"].append(active)
                rows["synthetic"].append(pattern != "none")
                for i in range(48):
                    rows[f"hh_{i:02d}"].append(float(y[i]))
                rows["daily_kwh"].append(float(y.sum())); rows["daily_kwh_true"].append(float(arr.sum()))
    TMP.mkdir(parents=True, exist_ok=True)
    pq.write_table(pa.table(rows), TMP / "theft.parquet")
    out = reset_dir(PROC / "ml" / "m18_theft" / "lcl_synthetic")
    feat = ["household", "day"] + [f"hh_{i:02d}" for i in range(48)]
    # split by SOURCE household (all variants of one real household stay together)
    write_parquet(con, f"""SELECT *, CASE WHEN attack_active THEN pattern ELSE 'none' END AS label_raw,
        CASE WHEN attack_active THEN 'theft' ELSE 'normal' END AS label,
        CASE WHEN b < 70 THEN 'train' WHEN b < 90 THEN 'test' ELSE 'replay' END AS split,
        {row_hash_expr(feat)} AS row_hash
        FROM (SELECT *, hash(source_household) % 100 AS b FROM read_parquet({q(TMP/'theft.parquet')}))""", out, "split, household, day")
    con.execute(f"COPY (SELECT * EXCLUDE (b) FROM read_parquet({q(out/'part-0.parquet')})) TO {q(TMP/'theft2.parquet')} (FORMAT parquet)")
    reset_dir(out)
    write_parquet(con, f"SELECT * FROM read_parquet({q(TMP/'theft2.parquet')})", out, "split, household, day")
    (out / "_generation_params.json").write_text(json.dumps(params_log, indent=2, default=str))
    met = profile(con, out, ts_col="day", label_col="label_raw", split_col="split")
    chk = ml_checks(con, out)
    leak = con.execute(f"""SELECT count(*) FROM (SELECT source_household FROM read_parquet({q(out/'part-0.parquet')}) GROUP BY 1 HAVING count(DISTINCT split) > 1)""").fetchone()[0]
    syn_ok = con.execute(f"""SELECT count(*) FROM read_parquet({q(out/'part-0.parquet')}) WHERE (pattern <> 'none') <> synthetic""").fetchone()[0]
    chk += [check("source_households_disjoint_across_splits", leak == 0, overlapping=leak),
            check("synthetic_flag_consistent", syn_ok == 0, bad=syn_ok),
            check("all_7_patterns_present", set(PATTERNS) <= set(met["label_distribution"]), patterns=sorted(met["label_distribution"]))]
    n_ceew = sum(1 for h in hh_ok if src_of[h] == "ceew")
    note_ceew = (f"Includes {n_ceew} real Indian CEEW UP households (15-min kWh summed to half-hours, IST days, >= 365 complete days)."
                 if n_ceew else "CEEW (data/processed/meters/) not available -> LCL only.")
    chk.append(check("both_sources_present", n_ceew > 0 and len(hh_ok) > n_ceew, ceew=n_ceew, lcl=len(hh_ok) - n_ceew))
    schema = {"household": "variant id: <LCLid> (clean) or <LCLid>__<pattern> (synthetic)", "source_household": "real LCL household or ceew_<meter> (CEEW UP)",
              "source": "lcl | ceew", "day": "date (half-hours ending 00:30..24:00)", "pattern": "none or one of 7 theft/FDI patterns",
              "attack_active": "pattern applied on this day (days >= attack start)", "synthetic": "TRUE for every row of a manipulated variant",
              **{f"hh_{i:02d}": f"reported kWh in half-hour {i} (00:00+30*i .. +30 min)" for i in range(48)},
              "daily_kwh": "reported daily kWh", "daily_kwh_true": "true daily kWh (before manipulation)",
              "label_raw": "pattern if active else none", "label": "theft|normal", "split": "by source household hash 70/20/10", "row_hash": "md5"}
    return finalize(out, dataset="m18_lcl_synthetic", domain="ml/m18_theft", sources=[lcl_pq] + ([ceew_15] if ceew_15.exists() else []), schema=schema,
        sort_keys=["split", "household", "day"], primary_key=["household", "day"], rows_in=len(rows["day"]), metrics=met, checks=chk,
        licence="ODbL-1.0 (derived from LCL); synthetic manipulations by Karna", citation="LCL + patterns after Jokar et al. 2016 / IEEE DataPort Synthetic Smart Meter Attack",
        refetch="regenerate: .venv\\Scripts\\python -I tools\\data\\process\\domains\\ami.py theft (seed 20261031)",
        notes=f"SYNTHETIC: {len(hh_ok)} households (LCL + CEEW) x (clean + 7 patterns); attack starts at a random day in 30-60% of each household's span "
              f"and persists. Parameters per variant in _generation_params.json. {note_ceew}", hash_sources=False)


REGISTRY = {"lcl": lcl, "dlms": dlms, "vut": vut, "rfp": rfp, "theft": theft}

if __name__ == "__main__":
    run_selected(REGISTRY, sys.argv[1:], "ami")
