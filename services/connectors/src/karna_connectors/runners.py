"""Connector runners: fetch (politely), parse with the tools/data parsers, run DV checks, write outputs.

Each runner returns a RunResult. Outputs go to <out_dir>/<connector>/ (parquet / jsonl) and raw downloads to
<out_dir>/raw/<connector>/; the offline lake build promotes them into data/processed (one writer for the lake).
"""
from __future__ import annotations

import gzip
import hashlib
import io
import json
import re
import urllib.parse
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Callable
from zoneinfo import ZoneInfo

import pandas as pd

from karna_common.settings import ROOT

from . import tools

IST = ZoneInfo("Asia/Kolkata")
CVE = re.compile(r"^CVE-\d{4}-\d{4,7}$")


@dataclass
class RunResult:
    rows: int = 0
    files: list[dict[str, Any]] = field(default_factory=list)
    outputs: list[str] = field(default_factory=list)
    dv: list[dict[str, Any]] = field(default_factory=list)
    notes: list[str] = field(default_factory=list)
    seen_keys: list[str] = field(default_factory=list)

    def check(self, name: str, ok: bool, detail: Any = None, level: str = "error") -> None:
        self.dv.append({"check": name, "ok": bool(ok), "level": level, "detail": detail})

    @property
    def ok(self) -> bool:
        return all(c["ok"] for c in self.dv if c["level"] == "error")


@dataclass
class Ctx:
    name: str
    cfg: dict[str, Any]
    http: Any
    out_dir: Path
    now: datetime
    seen: Callable[[str], bool]
    known_ciad: Callable[[], set[str]]
    lake_count: Callable[[str], int | None]
    anchors: list[dict[str, Any]] | None = None

    def raw_dir(self) -> Path:
        d = self.out_dir / "raw" / self.name
        d.mkdir(parents=True, exist_ok=True)
        return d

    def data_dir(self) -> Path:
        d = self.out_dir / self.name
        d.mkdir(parents=True, exist_ok=True)
        return d

    def save_raw(self, res: RunResult, name: str, data: bytes) -> Path:
        p = self.raw_dir() / Path(name).name
        tmp = p.with_suffix(p.suffix + ".part")
        tmp.write_bytes(data)
        tmp.replace(p)
        res.files.append({"name": p.name, "bytes": len(data), "sha256": hashlib.sha256(data).hexdigest()})
        return p

    def write_parquet(self, res: RunResult, df: pd.DataFrame, stem: str) -> None:
        p = self.data_dir() / f"{stem}.parquet"
        df.to_parquet(p, index=False)
        res.outputs.append(str(p.relative_to(self.out_dir)))


# ------------------------------------------------------------------ Grid-India (PSP, frequency, grid events)
def run_grid_india(c: Ctx) -> RunResult:
    gi = tools.load("fetch_grid_india")
    res = RunResult()
    since = (c.now - timedelta(days=c.cfg.get("lookback_days", 3))).astimezone(IST)
    frm, to = since.strftime("%Y-%m"), c.now.astimezone(IST).strftime("%Y-%m")
    listed = []
    for y, m in gi.months(frm, to):
        body = {"_source": "GRDW", "_type": c.cfg["file_type"], "_fileDate": gi.fy_of(y, m), "_month": f"{m:02d}"}
        listed += c.http.post_json(gi.API, body).get("retData") or []
    cand = []
    for f in listed:
        path = f["FilePath"]
        name = Path(urllib.parse.unquote(path)).name
        if c.cfg.get("ext") and not name.lower().endswith(c.cfg["ext"]):
            continue
        d = f.get("Field2") or ""
        if d and d < since.date().isoformat():
            continue
        if c.seen(path):
            continue
        cand.append((d, path, name))
    cand.sort(reverse=True)
    cand = cand[: c.cfg.get("max_files_per_run", 5)]
    res.check("listing", True, {"listed": len(listed), "new": len(cand)}, level="info")
    if not cand:
        res.notes.append("no new files")
        return res
    parser = c.cfg["parser"]
    for _, path, name in cand:
        url = gi.CDN + urllib.parse.quote(urllib.parse.unquote(path), safe="/")
        p = c.save_raw(res, name, c.http.get(url))
        if parser == "parse_psp_timeseries":
            _psp(c, res, p)
        elif parser == "extract_frequency_trace":
            _freq(c, res, p)
        elif parser == "parse_grid_disturbance":
            _gd(c, res, p)
        res.seen_keys.append(path)
    return res


def _psp(c: Ctx, res: RunResult, p: Path) -> None:
    df = tools.load("parse_psp_timeseries").parse(p)
    dv = c.cfg["dv"]
    res.check(f"{p.name}: rows >= {dv['min_rows']}", len(df) >= dv["min_rows"], len(df))
    res.check(f"{p.name}: frequency within {dv['freq_min_hz']}-{dv['freq_max_hz']} Hz",
              bool(df["frequency_hz"].between(dv["freq_min_hz"], dv["freq_max_hz"]).all()),
              [float(df["frequency_hz"].min()), float(df["frequency_hz"].max())])
    res.check(f"{p.name}: peak demand >= {dv['demand_min_mw']} MW", float(df["demand_met"].max()) >= dv["demand_min_mw"],
              float(df["demand_met"].max()))
    res.check(f"{p.name}: single operating day", df["ts"].notna().all() and df["ts"].dt.date.nunique() == 1,
              str(df["ts"].dt.date.iloc[0]) if len(df) else None)
    day = df["ts"].dt.date.iloc[0].isoformat() if len(df) else p.stem
    c.write_parquet(res, df, f"psp_15min_{day}")
    res.rows += len(df)


def _freq(c: Ctx, res: RunResult, p: Path) -> None:
    ft = tools.load("extract_frequency_trace")
    trace, info = ft.extract(p)
    dv = c.cfg["dv"]
    avg = info["printed"].get("avg_hz")
    res.check(f"{p.name}: printed average in {dv['avg_min_hz']}-{dv['avg_max_hz']} Hz",
              avg is not None and dv["avg_min_hz"] <= avg <= dv["avg_max_hz"], avg)
    res.check(f"{p.name}: 10 s trace reconstructed", info["trace"] == "ok", info["trace"], level="warn")
    daily = pd.DataFrame([{"date": info["date"], **info["printed"],
                           **{f"derived_{k}": v for k, v in (info.get("derived") or {}).items()}, "source_pdf": p.name}])
    c.write_parquet(res, daily, f"frequency_daily_{info['date']}")
    res.rows += 1
    if trace is not None:
        res.check(f"{p.name}: 8640 points", len(trace) == ft.POINTS_PER_DAY, len(trace))
        c.write_parquet(res, trace, f"frequency_10s_{info['date']}")
        c.write_parquet(res, ft.rollup_15min(trace), f"frequency_15min_{info['date']}")
        res.rows += len(trace)


def _gd(c: Ctx, res: RunResult, p: Path) -> None:
    gd = tools.load("parse_grid_disturbance")
    rows = gd.parse_pdf(p)
    df = pd.DataFrame(rows)
    dv = c.cfg["dv"]
    res.check(f"{p.name}: rows >= {dv['min_rows']}", len(df) >= dv["min_rows"], len(df))
    if not len(df):
        return
    df = gd.region_from_area(df)
    cats = set(df["category"].dropna()) - gd.VALID_CATEGORIES
    res.check(f"{p.name}: categories are GD-1..5 / GI-1..2 / NEAR-MISS", not cats, sorted(cats))
    pct = round(100 * pd.to_datetime(df["start"], errors="coerce").notna().mean(), 1) if "start" in df else 0.0
    res.check(f"{p.name}: start time parsed >= {dv['min_ts_parsed_pct']}%", pct >= dv["min_ts_parsed_pct"], pct)
    res.check(f"{p.name}: region resolved", df["region"].notna().mean() >= 0.9, round(100 * df["region"].notna().mean(), 1),
              level="warn")
    for col in df.columns:
        if df[col].dtype == object:
            df[col] = df[col].map(lambda v: v if v is None or isinstance(v, (str, int, float)) else str(v))
    c.write_parquet(res, df, f"grid_events_{p.stem}")
    res.rows += len(df)


# ------------------------------------------------------------------ CERT-In advisories (CIAD)
def run_certin(c: Ctx) -> RunResult:
    ca = tools.load("fetch_certin_advisories")
    res = RunResult()
    year = c.now.astimezone(IST).year
    page = c.http.get(f"{ca.BASE}?pageid=PUBADVLIST02&year={year}").decode("latin-1")
    listed = sorted(set(re.findall(rf"CIAD-{year}-\d{{4}}", page)), reverse=True)
    known = c.known_ciad()
    new = [x for x in listed if x not in known and not c.seen(x)][: c.cfg.get("max_new_per_run", 25)]
    res.check("index parsed", bool(listed), {"listed": len(listed), "already_in_lake": len([x for x in listed if x in known]),
                                             "new": len(new)})
    recs = []
    for code in new:
        html = c.http.get(f"{ca.BASE}?pageid=PUBVLNOTES02&VLCODE={code}").decode("latin-1")
        if code not in html:  # unknown code -> the site serves the index page
            res.notes.append(f"{code}: not published")
            continue
        c.save_raw(res, f"{code}.html", html.encode("utf-8"))
        rec = ca.parse(code, html)
        recs.append(rec)
        res.seen_keys.append(code)
        res.check(f"{code}: title present", bool(rec.get("title")), rec.get("title"))
        res.check(f"{code}: severity known", rec.get("severity") in c.cfg["dv"]["severities"], rec.get("severity"))
        res.check(f"{code}: CVE ids well-formed", all(CVE.match(x) for x in rec.get("cves") or []), len(rec.get("cves") or []))
    if recs:
        p = c.data_dir() / f"ciad_{c.now.strftime('%Y%m%dT%H%M')}.jsonl"
        p.write_text("\n".join(json.dumps(r, ensure_ascii=False) for r in recs) + "\n", encoding="utf-8")
        res.outputs.append(str(p.relative_to(c.out_dir)))
    res.rows = len(recs)
    return res


# ------------------------------------------------------------------ CISA KEV / FIRST EPSS
def run_kev(c: Ctx) -> RunResult:
    """Same columns as tools/data/process/cyber/vuln.py (cyber/kev)."""
    res = RunResult()
    data = c.http.get(c.cfg["url"])
    p = c.save_raw(res, "kev.json", data)
    k = json.loads(data)
    kv = k.get("vulnerabilities") or []
    res.check("catalogVersion present", bool(k.get("catalogVersion")), k.get("catalogVersion"))
    res.check("count matches entries", k.get("count") == len(kv), [k.get("count"), len(kv)])
    res.check("CVE ids well-formed", all(CVE.match(v.get("cveID", "")) for v in kv), len(kv))
    bad_dates = [v["cveID"] for v in kv if not re.match(r"^\d{4}-\d{2}-\d{2}$", v.get("dateAdded", ""))]
    res.check("dateAdded is ISO date", not bad_dates, bad_dates[:5])
    lake_n = c.lake_count("cyber__kev")
    if lake_n is not None:
        res.check("not smaller than the lake's KEV", len(kv) >= lake_n, {"feed": len(kv), "lake": lake_n}, level="warn")
    df = pd.DataFrame([{"cve": v["cveID"], "vendor_project": v["vendorProject"], "product": v["product"],
                        "vulnerability_name": v["vulnerabilityName"], "date_added": v["dateAdded"],
                        "short_description": v["shortDescription"], "required_action": v["requiredAction"],
                        "due_date": v["dueDate"], "known_ransomware_campaign_use": v["knownRansomwareCampaignUse"],
                        "notes": v.get("notes"), "cwes": v.get("cwes") or [], "catalog_version": k.get("catalogVersion")}
                       for v in kv])
    c.write_parquet(res, df, f"kev_{k.get('catalogVersion', 'x')}")
    res.rows = len(df)
    res.notes.append(f"raw {p.name}")
    return res


def run_epss(c: Ctx) -> RunResult:
    res = RunResult()
    data = c.http.get(c.cfg["url"])
    c.save_raw(res, "epss.csv.gz", data)
    text = gzip.decompress(data).decode("utf-8")
    first, _, rest = text.partition("\n")
    meta = dict(kv.split(":", 1) for kv in first.lstrip("#").split(",") if ":" in kv)
    res.check("model_version header", bool(meta.get("model_version")), meta)
    df = pd.read_csv(io.StringIO(rest))
    res.check("columns cve,epss,percentile", list(df.columns) == ["cve", "epss", "percentile"], list(df.columns))
    res.check(f"rows >= {c.cfg['dv']['min_rows']}", len(df) >= c.cfg["dv"]["min_rows"], len(df))
    res.check("epss and percentile in [0,1]", bool(df["epss"].between(0, 1).all() and df["percentile"].between(0, 1).all()))
    res.check("CVE ids well-formed", bool(df["cve"].str.match(CVE.pattern).all()))
    lake_n = c.lake_count("cyber__epss")
    if lake_n is not None:
        res.check("not smaller than the lake's EPSS", len(df) >= lake_n, {"feed": len(df), "lake": lake_n}, level="warn")
    df["model_version"] = meta.get("model_version")
    df["score_date"] = meta.get("score_date")
    c.write_parquet(res, df, f"epss_{(meta.get('score_date') or 'x')[:10]}")
    res.rows = len(df)
    return res


# ------------------------------------------------------------------ Open-Meteo (SLDC anchor cities)
def run_open_meteo(c: Ctx) -> RunResult:
    om = tools.load("fetch_open_meteo")
    res = RunResult()
    anchors = c.anchors if c.anchors is not None else _sldc_anchors()
    day = (c.now.astimezone(IST) - timedelta(days=c.cfg.get("days_back", 2))).date().isoformat()
    params = {"latitude": ",".join(str(a["lat"]) for a in anchors), "longitude": ",".join(str(a["lon"]) for a in anchors),
              "start_date": day, "end_date": day, "hourly": om.VARS, "timezone": "Asia/Kolkata"}
    data = c.http.get(c.cfg["url"], params=params)
    c.save_raw(res, f"open_meteo_{day}.json", data)
    js = json.loads(data)
    js = js if isinstance(js, list) else [js]
    res.check("one series per anchor", len(js) == len(anchors), [len(js), len(anchors)])
    frames = []
    dv = c.cfg["dv"]
    for a, s in zip(anchors, js):
        h = s.get("hourly") or {}
        n = len(h.get("time") or [])
        res.check(f"{a['code']}: equal-length hourly arrays", n > 0 and all(len(v) == n for v in h.values()), n)
        t = [x for x in h.get("temperature_2m") or [] if x is not None]
        res.check(f"{a['code']}: temperature plausible", bool(t) and dv["temp_min_c"] <= min(t) and max(t) <= dv["temp_max_c"],
                  [min(t), max(t)] if t else None)
        f = pd.DataFrame(h)
        f["code"], f["lat"], f["lon"] = a["code"], s.get("latitude"), s.get("longitude")
        frames.append(f)
    if frames:
        df = pd.concat(frames, ignore_index=True)
        c.write_parquet(res, df, f"weather_hourly_{day}")
        res.rows = len(df)
    return res


def _sldc_anchors() -> list[dict[str, Any]]:
    import csv
    rows = list(csv.DictReader((ROOT / "data" / "seed" / "sldcs.csv").open(encoding="utf-8")))
    return [{"code": r["code"], "lat": float(r["lat"]), "lon": float(r["lon"])} for r in rows if r.get("lat") and r.get("lon")]


RUNNERS: dict[str, Callable[[Ctx], RunResult]] = {
    "grid_india": run_grid_india, "certin": run_certin, "kev": run_kev, "epss": run_epss, "open_meteo": run_open_meteo,
}


def utcnow() -> datetime:
    return datetime.now(timezone.utc)
