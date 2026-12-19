"""Supervised tabular experts: M1 M2 M3 M3b M4 M5 M6 M7 M13 M14 M19 M25 M26 M27.

Every cyber expert outputs probabilities over its own fine classes and over the canonical taxonomy
(`ml/label_maps/ics_iot.yaml`, `domains.yaml`). Identifier columns that would let a model memorise a capture
(ports chosen by the OS, flow/packet ids, sequence numbers, checksums, timestamps, row numbers) are excluded.
"""
from __future__ import annotations

import math
import re
import zlib
from collections import Counter

import numpy as np
import pandas as pd

from .. import core as C
from .. import lake
from ..tabular import Source, TabularPredictor, train_model

G = C.Gate
M = "karna_ml.models.experts"


def _src_gates(prefix: str, keys: list[str], f1: float, bin_f1: float | None = None) -> list[C.Gate]:
    out = []
    for k in keys:
        out.append(G(f"sources.{k}.canonical.macro_f1", ">=", f1, f"{k}: canonical macro-F1"))
        if bin_f1:
            out.append(G(f"sources.{k}.canonical.binary_attack_f1", ">=", bin_f1, f"{k}: attack-vs-normal F1"))
    return out


# ------------------------------------------------------------------------------------------------ derive functions
def derive_ecu(df: pd.DataFrame) -> pd.DataFrame:
    df = df.copy()
    info = df["info"].fillna("").astype(str)
    df["info_len"] = info.str.len()
    df["info_tok"] = info.str.extract(r"^([A-Za-z]+)", expand=False).fillna("<na>")
    df["info_has_question"] = info.str.contains(r"\?").astype(float)
    df["info_syn"] = info.str.contains(r"\[SYN\]").astype(float)
    df["info_rst"] = info.str.contains(r"RST").astype(float)
    df["info_icmp_echo"] = info.str.contains("Echo").astype(float)
    df.attrs["derived"] = ["info_len", "info_has_question", "info_syn", "info_rst", "info_icmp_echo"]
    return df


_URL_WORDS = ["login", "signin", "secure", "account", "update", "verify", "bank", "paypal", "webscr", "confirm", "password",
              "wp-", "admin", "index.php", "option=com", "itemid", ".exe", ".zip", ".apk", "free", "lucky", "bonus", "gov", "challan",
              "kyc", "refund", "otp", "upi", "sbi", "aadhaar"]
HASH_BUCKETS = 128


def _entropy(s: str) -> float:
    if not s:
        return 0.0
    c = Counter(s)
    n = len(s)
    return -sum(v / n * math.log2(v / n) for v in c.values())


def _hash_ngrams(texts: pd.Series, n: int = 3, buckets: int = HASH_BUCKETS, prefix: str = "h") -> pd.DataFrame:
    M_ = np.zeros((len(texts), buckets), dtype="float32")
    for i, t in enumerate(texts):
        t = t[:400]
        if len(t) < n:
            continue
        for j in range(len(t) - n + 1):
            M_[i, zlib.crc32(t[j:j + n].encode()) % buckets] += 1
        M_[i] /= max(1, len(t) - n + 1)
    return pd.DataFrame(M_, columns=[f"{prefix}{k}" for k in range(buckets)], index=texts.index)


def derive_url(df: pd.DataFrame) -> pd.DataFrame:
    df = df.copy()
    u = df["url"].fillna("").astype(str).str.lower()
    host = u.str.replace(r"^[a-z]+://", "", regex=True).str.split("/").str[0]
    path = u.str.replace(r"^[a-z]+://[^/]*", "", regex=True)
    f = pd.DataFrame(index=df.index)
    f["u_len"] = u.str.len()
    f["host_len"] = host.str.len()
    f["path_len"] = path.str.len()
    for ch, nm in ((".", "dot"), ("-", "dash"), ("@", "at"), ("?", "q"), ("=", "eq"), ("/", "slash"), ("_", "us"), ("%", "pct"),
                   ("&", "amp"), ("~", "tilde"), ("+", "plus")):
        f[f"n_{nm}"] = u.str.count(re.escape(ch))
    f["host_dots"] = host.str.count(r"\.")
    f["host_digits"] = host.str.count(r"\d")
    f["digit_ratio"] = u.str.count(r"\d") / f["u_len"].clip(lower=1)
    f["has_scheme"] = u.str.match(r"^[a-z]+://").astype(float)
    f["https"] = u.str.startswith("https").astype(float)
    f["www"] = host.str.startswith("www.").astype(float)
    f["host_entropy"] = host.map(_entropy)
    f["url_entropy"] = u.map(_entropy)
    f["n_words_susp"] = sum(u.str.contains(re.escape(w)).astype(int) for w in _URL_WORDS)
    f["port_in_host"] = host.str.contains(r":\d+").astype(float)
    f["path_depth"] = path.str.count("/")
    f["query_len"] = u.str.split("?").str[1].fillna("").str.len()
    f["file_ext"] = path.str.extract(r"\.([a-z0-9]{1,5})(?:$|\?)", expand=False).fillna("<none>")
    H = _hash_ngrams(host + "|" + path.str.slice(0, 60), prefix="uh")
    out = pd.concat([df, f, H], axis=1)
    out.attrs["derived"] = [c for c in f.columns if c != "file_ext"] + list(H.columns)
    return out


def derive_http(df: pd.DataFrame) -> pd.DataFrame:
    df = df.copy()
    url = df.get("url", pd.Series("", index=df.index)).fillna("").astype(str)
    content = df.get("content", pd.Series("", index=df.index)).fillna("").astype(str)
    t = (url.str.replace(r"^https?://[^/]+", "", regex=True) + " " + content).str.lower()
    f = pd.DataFrame(index=df.index)
    f["len"] = t.str.len()
    f["url_len"] = url.str.len()
    f["content_len"] = content.str.len()
    for pat, nm in ((r"'", "squote"), (r'"', "dquote"), (r"<", "lt"), (r">", "gt"), (r"%", "pct"), (r";", "semi"), (r"--", "dashdash"),
                    (r"/\*", "ccomment"), (r"\.\./", "dotdot"), (r"\(", "paren"), (r"=", "eq"), (r"&", "amp"), (r"\|", "pipe"),
                    (r"\$", "dollar"), (r"`", "btick"), (r"\\x[0-9a-f]{2}", "hexesc"), (r"%[0-9a-f]{2}", "urlenc"),
                    (r"\bselect\b|\bunion\b|\binsert\b|\bdrop\b|\bor\s+1\s*=\s*1|\bsleep\(", "sqlkw"),
                    (r"script|onerror|onload|alert\(|javascript:|<img|<svg|<iframe", "xsskw"),
                    (r"/etc/passwd|cmd\.exe|/bin/sh|wget |curl |nc ", "cmdkw"),
                    (r"localhost|127\.0\.0\.1|169\.254|file://|gopher://", "ssrfkw")):
        f[f"c_{nm}"] = t.str.count(pat)
    f["upper_ratio"] = (url + content).str.count(r"[A-Z]") / f["len"].clip(lower=1)
    f["entropy"] = t.map(_entropy)
    f["n_params"] = t.str.count("=")
    H = _hash_ngrams(t, prefix="hh")
    out = pd.concat([df, f, H], axis=1)
    out.attrs["derived"] = list(f.columns) + list(H.columns)
    return out


def http_text(df: pd.DataFrame) -> pd.Series:
    """Request text for the TF-IDF layer: method + path/query (host stripped) + body."""
    url = df.get("url", pd.Series("", index=df.index)).fillna("").astype(str).str.replace(r"^https?://[^/]+", "", regex=True)
    body = df.get("content", pd.Series("", index=df.index)).fillna("").astype(str)
    meth = df.get("method", pd.Series("", index=df.index)).fillna("").astype(str)
    return (meth + " " + url + " " + body).str.slice(0, 2000)


def augment_iec104_alt() -> pd.DataFrame:
    """M1: flows of the same TRAIN captures re-cut at 30-180 s timeouts (alt-timeout train split) as extra training rows."""
    cols = [c for c, _ in lake.columns("ml__ics_iec104__iec104_cic_15s")]
    alt = {c for c, _ in lake.columns("ml__ics_iec104__iec104_cic_alt_timeouts")}
    sel = ", ".join(f'"{c}"' for c in cols if c in alt)
    return lake.q(f"SELECT {sel} FROM ml__ics_iec104__iec104_cic_alt_timeouts WHERE split='train'")


EDGE_TEXT = ["http_request_full_uri", "http_request_uri_query", "http_file_data", "tcp_payload", "mqtt_msg", "dns_qry_name"]


def derive_edge(df: pd.DataFrame) -> pd.DataFrame:
    """Edge-IIoTset: application content carried in string columns (HTTP URI/query/body, TCP payload, MQTT message)
    -> request-content features (same as M25) + payload size/entropy. Injection, XSS, upload and password attacks
    live in this content, not in packet headers."""
    df = df.copy()
    g = lambda c: df[c].fillna("").astype(str).replace({"0": "", "0.0": ""}) if c in df else pd.Series("", index=df.index)  # noqa: E731
    url = g("http_request_full_uri") + "?" + g("http_request_uri_query")
    body = g("http_file_data") + " " + g("mqtt_msg")
    tmp = derive_http(pd.DataFrame({"url": url, "content": body}, index=df.index))
    pay = g("tcp_payload")
    extra = pd.DataFrame({"payload_len": pay.str.len(), "payload_entropy": pay.str.slice(0, 400).map(_entropy),
                          "dns_name_len": g("dns_qry_name").str.len()}, index=df.index)
    out = pd.concat([df, tmp[tmp.attrs["derived"]], extra], axis=1)
    out.attrs["derived"] = list(tmp.attrs["derived"]) + list(extra.columns)
    return out


def augment_http_payloads() -> pd.DataFrame:
    """M25: real attack payloads (train split only) appended to CSIC training as anomalous requests."""
    p = lake.q("SELECT payload, example_query, row_hash FROM ml__m25_http__web_payloads WHERE split='train'")
    return pd.DataFrame({"url": "/" + p["example_query"].fillna(p["payload"]).astype(str), "content": p["payload"].astype(str),
                         "method": "GET", "label": "anomalous_web", "row_hash": "payload:" + p["row_hash"]})


VEREMI_SQL = """SELECT *,
    sqrt(pos_x*pos_x + pos_y*pos_y) AS pos_r, sqrt(spd_x*spd_x + spd_y*spd_y) AS spd, sqrt(acl_x*acl_x + acl_y*acl_y) AS acl,
    (spd_x*hed_x + spd_y*hed_y) / greatest(sqrt(spd_x*spd_x + spd_y*spd_y) * sqrt(hed_x*hed_x + hed_y*hed_y), 1e-6) AS hed_spd_cos,
    rcv_time - send_time AS latency,
    send_time - lag(send_time) OVER w AS dt,
    sqrt(power(pos_x - lag(pos_x) OVER w, 2) + power(pos_y - lag(pos_y) OVER w, 2)) AS dpos,
    sqrt(power(pos_x - lag(pos_x) OVER w, 2) + power(pos_y - lag(pos_y) OVER w, 2)) / greatest(send_time - lag(send_time) OVER w, 1e-3) AS v_implied,
    abs(sqrt(spd_x*spd_x + spd_y*spd_y) - sqrt(lag(spd_x) OVER w * lag(spd_x) OVER w + lag(spd_y) OVER w * lag(spd_y) OVER w)) AS dspd,
    abs(sqrt(spd_x*spd_x + spd_y*spd_y) - sqrt(power(pos_x - lag(pos_x) OVER w, 2) + power(pos_y - lag(pos_y) OVER w, 2)) / greatest(send_time - lag(send_time) OVER w, 1e-3)) AS v_mismatch,
    count(*) OVER (PARTITION BY subset, slice, receiver_id, sender_pseudo) AS n_msgs_pseudo,
    (pos_x = lag(pos_x) OVER w AND pos_y = lag(pos_y) OVER w)::INT AS same_pos_as_prev,
    count(*) OVER (PARTITION BY subset, slice, receiver_id, round(pos_x, 0), round(pos_y, 0)) AS n_same_pos_cell
  FROM ml__m19_v2x_misbehaviour__veremi_ext
  WINDOW w AS (PARTITION BY subset, slice, receiver_id, sender_pseudo ORDER BY send_time)"""

CAN_SQL = """SELECT * FROM (SELECT can_id, dlc, data_0, data_1, data_2, data_3, data_4, data_5, data_6, data_7, label, label_raw, split, row_hash,
    ts_epoch - lag(ts_epoch) OVER (PARTITION BY capture ORDER BY ts_epoch) AS iat_any,
    ts_epoch - lag(ts_epoch) OVER (PARTITION BY capture, can_id ORDER BY ts_epoch) AS iat_same_id
  FROM ml__m7_can_ids__car_hacking) WHERE hash(row_hash) % 12 = 0"""

IEC_FUSED_SQL = """SELECT * EXCLUDE (ts, flow_id, src_ip, dst_ip, src_port, dst_port), 0.0 AS is_apdu_view, 0.0 AS alt_timeout
  FROM ml__ics_iec104__iec104_cic_15s
UNION ALL BY NAME SELECT *, 1.0 AS is_apdu_view, 0.0 AS alt_timeout FROM ml__ics_iec104__iec104_apdu_15s
UNION ALL BY NAME SELECT * EXCLUDE (ts, flow_id, src_ip, dst_ip, src_port, dst_port), 0.0 AS is_apdu_view, 1.0 AS alt_timeout
  FROM ml__ics_iec104__iec104_cic_alt_timeouts WHERE split = 'train'
UNION ALL BY NAME SELECT *, 1.0 AS is_apdu_view, 1.0 AS alt_timeout FROM ml__ics_iec104__iec104_apdu_alt_timeouts WHERE split = 'train'"""


# ------------------------------------------------------------------------------------------------ specs
IOT = "karna_ml.models.experts"
M3_SOURCES = [
    Source("edge_iiot", "ml__iot_edge__edge_iiotset_ml", target="label_raw",
           exclude=["tcp_checksum", "icmp_checksum", "tcp_seq", "tcp_ack", "tcp_ack_raw", "udp_stream", "icmp_seq_le"],
           derive="karna_ml.models.experts:derive_edge", extra_cols=EDGE_TEXT, weight_power=0.75, surface="iot"),
    Source("ton_iot", "ml__iot_ton__ton_iot_network", target="label_raw", exclude=["src_port"],
           categorical=["proto", "service", "conn_state", "dns_aa", "dns_rd", "dns_ra", "dns_rejected", "ssl_version", "ssl_cipher",
                        "ssl_resumed", "ssl_established", "http_method", "http_version", "http_orig_mime_types", "http_resp_mime_types",
                        "weird_name", "weird_notice"], surface="iot"),
    Source("x_iiotid", "ml__iot_xiiotid__x_iiotid", target="label_raw", exclude=["scr_port"],
           numeric_strings=["duration", "scr_bytes", "des_bytes", "scr_pkts", "scr_ip_bytes", "des_pkts", "des_ip_bytes", "total_bytes",
                            "total_packet", "paket_rate", "byte_rate", "scr_packts_ratio", "des_pkts_ratio", "scr_bytes_ratio", "des_bytes_ratio"],
           categorical=["protocol", "service"], surface="iiot"),
    Source("wustl_iiot", "ml__iot_wustl__wustl_iiot_2021", target="label_raw", exclude=["sport", "s_ip_id", "d_ip_id"], surface="iiot"),
    Source("ciciot2023", "ml__iot_ciciot2023__ciciot2023_partial", target="label_fine", cap_train=250_000, surface="iot", weight_power=0.75,
           params={"num_leaves": 63, "learning_rate": 0.1}),
    Source("iot23", "ml__iot_iot23__iot23_conn", target="label_raw", exclude=["orig_p"],
           categorical=["proto", "service", "conn_state", "history"], surface="iot"),
    Source("mqttset", "ml__iot_mqtt__mqttset_reduced", target="label_fine",
           categorical=["tcp_flags", "mqtt_conack_flags", "mqtt_conflags", "mqtt_hdrflags", "mqtt_msg", "mqtt_protoname"], surface="mqtt"),
    Source("nbaiot", "ml__iot_nbaiot__nbaiot_device2", target="label_raw", exclude=["device_id"], surface="iot"),
]

SPECS = [
    C.ModelSpec("M1", "IEC-104 IDS", M, ["ml__ics_iec104__iec104_cic_15s", "ml__ics_iec104__iec104_apdu_15s",
                                           "ml__ics_iec104__iec104_cic_alt_timeouts", "ml__ics_iec104__iec104_apdu_alt_timeouts"],
                [G("sources.iec104_fused.canonical.macro_f1", ">=", 0.90), G("sources.iec104_fused.canonical.normal_recall", ">=", 0.98)],
                surface="iec104", extra={"sources": [
                    Source("iec104_fused", "tmp_iec104_fused", setup_sql=IEC_FUSED_SQL, target="label_fine", exclude=["alt_timeout"],
                           numeric_strings=["fwd_header_len"], surface="iec104"),
                    Source("iec104_cic", "ml__ics_iec104__iec104_cic_15s", target="label_fine", exclude=["src_port", "dst_port"],
                           numeric_strings=["fwd_header_len"], surface="iec104", augment=f"{IOT}:augment_iec104_alt"),
                    Source("iec104_apdu", "ml__ics_iec104__iec104_apdu_15s", target="label_fine", surface="iec104"),
                    Source("iec104_cic_alt_timeouts", "ml__ics_iec104__iec104_cic_alt_timeouts", target="label_fine",
                           exclude=["src_port", "dst_port"], numeric_strings=["fwd_header_len"], surface="iec104"),
                    Source("iec104_apdu_alt_timeouts", "ml__ics_iec104__iec104_apdu_alt_timeouts", target="label_fine", surface="iec104")]},
                split_note="dataset-provided balanced train/test (split by capture file)"),
    C.ModelSpec("M2", "DNP3 IDS", M, ["ml__ics_dnp3__dnp3_cic_120s"], [G("sources.dnp3.canonical.macro_f1", ">=", 0.90)], surface="dnp3",
                extra={"sources": [Source("dnp3", "ml__ics_dnp3__dnp3_cic_120s", target="label_fine",
                                          exclude=["src_port", "column00"], surface="dnp3")]}, split_note="split by capture (provided)"),
    C.ModelSpec("M3", "IoT/IIoT network IDS (one model per source family)", M,
                [s.view for s in M3_SOURCES] + ["ml__iot_diad__cic_iot_diad2024_sample"],
                _src_gates("M3", [s.key for s in M3_SOURCES], 0.85, 0.97), surface="iot", extra={"sources": M3_SOURCES},
                split_note="provided/time/capture splits per source; Edge-IIoT, CICIoT2023, TON_IoT have no timestamps (effectively random within class)"),
    C.ModelSpec("M3b", "Kill-chain stage classifier (X-IIoTID class2)", M, ["ml__iot_xiiotid__x_iiotid"],
                [G("sources.xiiotid_stage.fine.macro_f1", ">=", 0.80)], surface="killchain",
                extra={"sources": [Source("xiiotid_stage", "ml__iot_xiiotid__x_iiotid", target="label_stage", canonical=None, exclude=["scr_port"],
                                          numeric_strings=M3_SOURCES[2].numeric_strings, categorical=["protocol", "service"], normal="normal",
                                          surface="killchain")]}),
    C.ModelSpec("M4", "Cyberattack vs natural fault (MSU)", M, ["ml__ics_msu__msu_power_system"],
                [G("sources.msu.fine.accuracy", ">=", 0.90)], algorithm="XGBoost", surface="pmu",
                extra={"sources": [Source("msu", "ml__ics_msu__msu_power_system", target="label_raw", canonical=None, exclude=["file_no", "scenario", "marker"],
                                          algo="xgb", normal="NoEvents",
                                          fixed_canonical={"Attack": "tamper_fdi", "Natural": "normal", "NoEvents": "normal"}, surface="pmu")]},
                split_note="split by scenario file (provided)"),
    C.ModelSpec("M5", "IoMT IDS", M, ["ml__iomt_wustl_ehms__wustl_ehms_2020", "ml__iomt_ecu_ioht__ecu_ioht"],
                [G("sources.wustl_ehms.operating_point.attack_recall", ">=", 0.90), G("sources.ecu_ioht.operating_point.attack_recall", ">=", 0.90)],
                surface="iomt", extra={"sources": [
                    Source("wustl_ehms", "ml__iomt_wustl_ehms__wustl_ehms_2020", target="label_raw", categorical=["flgs"], surface="iomt",
                           weight_power=1.0, recall_target=0.92),
                    Source("ecu_ioht", "ml__iomt_ecu_ioht__ecu_ioht", target="label_raw", exclude=["no", "time_s"],
                           categorical=["protocol", "info_tok"], derive=f"{IOT}:derive_ecu", extra_cols=["info"], surface="iomt",
                           weight_power=1.0, recall_target=0.92)]}),
    C.ModelSpec("M6", "5G / telecom IDS", M, ["ml__telecom_5g__nidd_5g"], [G("sources.nidd_5g.canonical.macro_f1", ">=", 0.90)],
                surface="telecom", extra={"sources": [Source("nidd_5g", "ml__telecom_5g__nidd_5g", target="label_raw", exclude=["src_index", "seq", "offset", "s_ttl", "d_ttl", "s_hops", "d_hops"],
                                                            categorical=["proto", "s_dsb", "d_dsb", "cause", "state"], cap_train=300_000,
                                                            surface="telecom")]},
                split_note="stratified subsample of 300k train rows (per plan)"),
    C.ModelSpec("M7", "CAN / transport OT IDS", M, ["ml__can_ciciov__ciciov2024_windows", "ml__m7_can_ids__car_hacking",
                                                   "ml__can_ciciov__ciciov2024_decimal"],
                [G("sources.ciciov_windows.canonical.binary_attack_f1", ">=", 0.95, "attack-vs-normal F1 (plan: F1 >= 0.95); 6-class macro-F1 reported")],
                surface="can", extra={"sources": [
                    Source("ciciov_windows", "ml__can_ciciov__ciciov2024_windows", target="label_raw", exclude=["win_id"], surface="can"),
                    Source("car_hacking", "tmp_car_hacking", setup_sql=CAN_SQL, target="label", canonical=None, cap_train=400_000, cap_test=300_000, surface="can",
                           fixed_canonical={"normal": "normal", "dos": "dos_ddos", "fuzzy": "injection_command",
                                            "spoofing_rpm": "tamper_fdi", "spoofing_gear": "tamper_fdi"})]},
                split_note="provided splits; Car-Hacking 1/12 deterministic subsample with inter-arrival features computed before sampling"),
    C.ModelSpec("M13", "Distribution transformer failure risk (Cauca)", M, ["ml__dt_failure__cauca_dt"],
                [G("sources.cauca_dt.fine.binary_attack_auroc", ">=", 0.75)], provenance="real", surface=None,
                extra={"sources": [Source("cauca_dt", "ml__dt_failure__cauca_dt", target="label", canonical=None, normal="ok",
                                          exclude=["transformer_idx", "year"], categorical=["type_of_clients", "type_of_installation"],
                                          weight_power=1.0, params={"num_leaves": 15, "learning_rate": 0.03, "min_data_in_leaf": 50})]},
                split_note="provided split; `year` excluded from inputs"),
    C.ModelSpec("M14", "Line fault type", M, ["ml__line_fault__fault_type", "ml__line_fault__fault_detect"],
                [G("sources.fault_type.fine.accuracy", ">=", 0.95)], provenance="real",
                extra={"sources": [Source("fault_type", "ml__line_fault__fault_type", target="label", canonical=None, normal="no_fault", exclude=["src_row"]),
                                   Source("fault_detect", "ml__line_fault__fault_detect", target="label", canonical=None, normal="no_fault",
                                          exclude=["src_row"])]}),
    C.ModelSpec("M19", "V2X / GPS misbehaviour (VeReMi Extension)", M, ["ml__m19_v2x_misbehaviour__veremi_ext"],
                [G("sources.veremi.fine.macro_f1", ">=", 0.85)], surface="v2x",
                extra={"sources": [Source("veremi", "tmp_veremi", setup_sql=VEREMI_SQL, target="label", canonical=None, cap_train=300_000, cap_test=210_022,
                                          exclude=["receiver_id", "sender", "sender_pseudo", "message_id", "rcv_time", "send_time"],
                                          fixed_canonical={"normal": "normal", "data_replay_sybil": "mitm_spoof", "random_speed_offset": "tamper_fdi"},
                                          surface="v2x")]},
                split_note="provided split by simulation slice; plausibility features computed per (receiver, pseudonym) stream; true sender id excluded"),
    C.ModelSpec("M25", "HTTP request classifier", M, ["ml__m25_http__csic2010", "ml__m25_http__cicids2017_web", "ml__m25_http__web_payloads"],
                [G("sources.csic2010.fine.f1_anomalous", ">=", 0.95)], surface="http",
                extra={"sources": [
                    Source("csic2010", "ml__m25_http__csic2010", target="label", canonical=None, normal="normal", categorical=["method"],
                           derive=f"{IOT}:derive_http", extra_cols=["url", "content"], augment=f"{IOT}:augment_http_payloads",
                           text_fn=f"{IOT}:http_text",
                           fixed_canonical={"normal": "normal", "anomalous_web": "injection_command"}, surface="http"),
                    Source("cicids2017_web", "ml__m25_http__cicids2017_web", target="label", canonical=None, exclude=["src_row"],
                           fixed_canonical={"normal": "normal", "brute_force": "brute_force", "xss": "injection_command", "sqli": "injection_command"},
                           surface="http_flow")]}),
    C.ModelSpec("M26", "DDoS detector (CIC-DDoS2019)", M, ["ml__m26_ddos__cicddos2019"], [G("sources.cicddos2019.fine.macro_f1", ">=", 0.95)],
                surface="ddos", extra={"sources": [Source("cicddos2019", "ml__m26_ddos__cicddos2019", target="label", canonical=None,
                                                         exclude=["src_row"], cap_test=243_517,
                                                         fixed_canonical={"normal": "normal", "*": "dos_ddos"}, surface="ddos")]},
                split_note="split by capture day (provided)"),
    C.ModelSpec("M27", "Phishing / defacement URL classifier", M, ["ml__m27_url__urls_unified", "muni__urls_unified"],
                [G("sources.urls.fine.f1_malicious", ">=", 0.95)], provenance="real", surface="url",
                extra={"sources": [Source("urls", "ml__m27_url__urls_unified", target="label", canonical=None, normal="benign",
                                          exclude=["is_gov_in_domain"], categorical=["tld", "file_ext"], derive=f"{IOT}:derive_url",
                                          extra_cols=["url"], cap_train=300_000, cap_test=207_224,
                                          fixed_canonical={"benign": "normal", "phishing": "other_attack", "defacement": "other_attack",
                                                           "malware": "malware_backdoor_c2"}, surface="url")]}),
]
for s in SPECS:
    s.module = M


def _post(spec: C.ModelSpec):
    """Model-specific extra metrics after the sources are trained."""
    def extra(d, metrics):
        out = {}
        if spec.name == "M25":
            # anomalous-class F1 for the CSIC gate + payload test-split detection rate
            m = metrics["sources"]["csic2010"]["fine"]
            out_f1 = m["per_class"]["anomalous_web"]["f1"]
            metrics["sources"]["csic2010"]["fine"]["f1_anomalous"] = out_f1
            pred = TabularPredictor(d)
            pt = lake.q("SELECT payload, example_query, label FROM ml__m25_http__web_payloads WHERE split='test'")
            X = pd.DataFrame({"url": "/" + pt["example_query"].fillna(pt["payload"]).astype(str), "content": pt["payload"].astype(str), "method": "GET"})
            p = pred.predict_proba(X, "csic2010")
            out["payload_test_detection_rate"] = float((p["anomalous_web"] >= 0.5).mean())
        if spec.name == "M27":
            m = metrics["sources"]["urls"]["fine"]
            metrics["sources"]["urls"]["fine"]["f1_malicious"] = m.get("binary_attack_f1")
        if spec.name == "M1":
            out["timeout_ablation"] = {k: metrics["sources"][k]["canonical"]["macro_f1"] for k in metrics["sources"]}
        return out
    return extra


def train(spec: C.ModelSpec) -> dict:
    return train_model(spec, spec.extra["sources"], _post(spec))


PREDICTOR = TabularPredictor
