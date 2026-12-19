"""Compliance engine: evaluates the 50 CERT-In controls for every scope (NLDC, 5 RLDCs, 37 SLDCs) from real
evidence, stores the results, rolls scores up the hierarchy, manages attestations, NTP drift samples, the
ATT&CK for ICS monitoring-coverage matrix and the ASVS self-assessment."""
from __future__ import annotations

import hashlib
import json
import re
import time
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable, Protocol

import yaml

from karna_common.audit import AuditLog
from karna_common.auth import Principal
from karna_common.lake import LakeReader, Query
from karna_common.live import LIVE_TABLES
from karna_common.oltp import Oltp
from karna_common.settings import ROOT, load_toml

from . import controls, evidence
from .ntp import Sampler
from .repo import DDL

AREAS = ["iot_security", "continuous_monitoring", "vulnerability_management", "supply_chain", "incident_response"]
REGIONS: tuple[str, ...] = ()  # filled from ref__rldc at startup (never hard-coded)
LOG_STORES = ("security_event", "sec_flow", "cyber_alert")
ASVS_MAP = yaml.safe_load((Path(__file__).parent / "asvs_map.yaml").read_text(encoding="utf-8"))


class Clock(Protocol):
    def now(self) -> float: ...


class SystemClock:
    def now(self) -> float:
        return time.time()


class NotFound(Exception):
    pass


class Unavailable(Exception):
    pass


class ComplianceService:
    def __init__(self, oltp: Oltp, audit: AuditLog, lake: LakeReader, cfg: dict[str, Any], sampler: Sampler,
                 ir_fetch: Callable[[], dict[str, Any] | None], doc_dir: Path, clock: Clock | None = None):
        self.oltp, self.audit, self.lake, self.cfg, self.sampler = oltp, audit, lake, cfg, sampler
        global REGIONS
        REGIONS = tuple(sorted(r["region"] for r in lake.public("ref__rldc", Query(columns=["region"], limit=None))))
        self.ir_fetch, self.doc_dir = ir_fetch, doc_dir
        self.clock = clock or SystemClock()
        self._model: dict[str, Any] | None = None
        oltp.migrate(DDL)

    # ------------------------------------------------------------------ hierarchy / scope
    def hierarchy(self) -> dict[str, Any]:
        sldc = self.lake.public("ref__sldc", Query(columns=["code", "state_ut", "rldc"], limit=None, order_by="code"))
        rldc = {r["id"]: r["region"] for r in self.lake.public("ref__rldc", Query(columns=["id", "region"], limit=None))}
        nodes = self.lake.public("ref__hierarchy_node", Query(limit=None))
        return {"sldc": {s["code"]: {"name": s["state_ut"], "region": rldc.get(s["rldc"])} for s in sldc},
                "nodes": nodes}

    def scopes(self) -> list[tuple[str, str, str | None]]:
        h = self.hierarchy()
        return ([("nldc", "IN", None)] + [("rldc", r, r) for r in REGIONS]
                + [("sldc", code, v["region"]) for code, v in h["sldc"].items()])

    def resolve_scope(self, p: Principal, scope: str | None) -> tuple[str, str, str | None]:
        if scope is None:
            lvl = p.scope.level.value
            scope = "IN" if lvl == "national" else p.scope.code
        if scope == "IN":
            if p.scope.level.value != "national":
                raise NotFound(scope)
            return "nldc", "IN", None
        if scope in REGIONS:
            if not (p.scope.level.value == "national" or p.sees_region(scope)):
                raise NotFound(scope)
            return "rldc", scope, scope
        info = self.hierarchy()["sldc"].get(scope)
        if info is None or not p.sees_area(scope, info["region"]):
            raise NotFound(scope)
        return "sldc", scope, info["region"]

    def _area_rows(self, rows: list[dict[str, Any]], st: str, sid: str) -> list[dict[str, Any]]:
        if st == "nldc":
            return rows
        if st == "rldc":
            return [r for r in rows if r["region"] == sid]
        return [r for r in rows if r["sldc_code"] == sid]

    # ------------------------------------------------------------------ evidence pieces
    def model(self) -> dict[str, Any]:
        if self._model is None:
            self._model = evidence.detection_model(self.lake)
        return self._model

    def coverage_for(self, fleet: dict[str, Any]) -> dict[str, Any]:
        m = self.model()
        collected = {s: fleet.get(evidence._ds_col(s), 0) for s in m["data_sources"]}
        rows, any_, full, with_det = [], 0, 0, 0
        for t in m["techniques"]:
            srcs = sorted({dc["data_source"] for dc in t["data_components"] if dc["data_source"]})
            got = [s for s in srcs if collected.get(s, 0) > 0]
            has_det = bool(t["detection_strategies"])
            with_det += has_det
            cov_any = has_det and bool(got)
            cov_full = has_det and bool(srcs) and len(got) == len(srcs)
            any_ += cov_any
            full += cov_full
            rows.append({**t, "data_sources": [{"name": s, "collected": collected.get(s, 0) > 0, "devices": collected.get(s, 0)}
                                               for s in srcs],
                         "coverage": "full" if cov_full else "partial" if cov_any else "none" if has_det else "no_detection"})
        return {"techniques": len(m["techniques"]), "techniques_with_detection": with_det, "covered_any": any_,
                "covered_full": full, "pct_full": round(100 * full / with_det, 2) if with_det else None,
                "data_sources": [{"name": s, "devices": n, "collected": n > 0,
                                  "rule": evidence.COLLECTION["sources"].get(s, {}).get("rule")} for s, n in collected.items()],
                "matrix": rows}

    def _retention(self) -> list[dict[str, Any]]:
        out = [{"store": f"live/{n}", "retention_days": LIVE_TABLES[n].retention_days, "region": self.cfg["log_storage_region"],
                "location": "Karna store (local disk)"} for n in LOG_STORES if n in LIVE_TABLES]
        out.append({"store": "audit_log", "retention_days": None, "region": self.cfg["log_storage_region"],
                    "location": "SQLite append-only, hash-chained; anchored on the ledger"})
        return out

    def _audit_status(self) -> dict[str, Any]:
        ok, broken = self.audit.verify()
        r = self.audit.oltp.con().execute("SELECT min(ts) m, count(*) n FROM audit_log").fetchone()
        age = round((self.clock.now() - r["m"]) / 86400, 1) if r["m"] else None
        return {"ok": ok, "first_broken_seq": broken, "entries": r["n"], "oldest_age_days": age}

    def ntp_latest(self) -> dict[str, Any] | None:
        # worst absolute offset of the most recent sampling round
        r = self.oltp.con().execute("SELECT * FROM cp_ntp_drift_sample WHERE ok = 1 AND ts = (SELECT max(ts) FROM "
                                    "cp_ntp_drift_sample WHERE ok = 1) ORDER BY abs(offset_ms) DESC, id DESC LIMIT 1").fetchone()
        if r is None:
            return None
        d = dict(r)
        d["rag"] = ("green" if abs(d["offset_ms"]) <= self.cfg["ntp_warn_ms"] else
                    "amber" if abs(d["offset_ms"]) <= self.cfg["ntp_crit_ms"] else "red")
        return d

    def sample_ntp(self, host: str = "karna-host") -> list[dict[str, Any]]:
        out = []
        now = self.clock.now()
        with self.oltp.tx() as c:
            for srv in self.cfg["ntp_servers"]:
                s = self.sampler.sample(srv)
                c.execute("INSERT INTO cp_ntp_drift_sample (ts, host, server, offset_ms, stratum, method, ok, error) "
                          "VALUES (?,?,?,?,?,?,?,?)", (now, host, srv, s.offset_ms, s.stratum, s.method,
                                                       int(s.offset_ms is not None), s.error))
                out.append(s.__dict__)
        worst = max((abs(s["offset_ms"]) for s in out if s["offset_ms"] is not None), default=None)
        if worst is not None and worst > self.cfg["ntp_warn_ms"]:
            self.audit.append("system", "ntp.drift", outcome="warn" if worst <= self.cfg["ntp_crit_ms"] else "critical",
                              detail={"max_abs_offset_ms": worst})
        return out

    def feeds(self) -> list[dict[str, Any]]:
        return [dict(r) for r in self.oltp.con().execute("SELECT * FROM cp_feed_status ORDER BY name")]

    def on_connector_loaded(self, data: dict[str, Any]) -> None:
        name = data.get("connector") or data.get("name")
        if not name:
            return
        with self.oltp.tx() as c:
            c.execute("INSERT INTO cp_feed_status VALUES (?,?,?,?,?) ON CONFLICT (name) DO UPDATE SET "
                      "last_loaded_at=excluded.last_loaded_at, rows=excluded.rows, ok=excluded.ok, detail=excluded.detail",
                      (name, self.clock.now(), data.get("rows"), int(bool(data.get("ok", True))),
                       json.dumps({k: data.get(k) for k in ("dv_checks", "files", "kind")}, default=str)))

    def ciad_latest(self) -> str | None:
        try:
            r = self.lake.sql_public("SELECT max(issued) AS m FROM cyber__certin_ciad")
            return str(r[0]["m"]) if r and r[0]["m"] else None
        except Exception:
            return None

    # ------------------------------------------------------------------ attestations
    def _covering(self, st: str, sid: str, region: str | None) -> set[str]:
        return {"IN"} | ({sid} if st != "nldc" else set()) | ({region} if st == "sldc" and region else set())

    def attestations_for(self, st: str, sid: str, region: str | None) -> dict[str, list[dict[str, Any]]]:
        cover = self._covering(st, sid, region)
        now = self.clock.now()
        out: dict[str, list[dict[str, Any]]] = {}
        for r in self.oltp.con().execute("SELECT * FROM cp_attestation WHERE revoked_at IS NULL AND valid_until > ?", (now,)):
            if r["scope_id"] in cover:
                out.setdefault(r["control_id"], []).append(dict(r))
        return out

    def add_attestation(self, p: Principal, control_id: str, scope: str | None, statement: str, valid_until: float,
                        doc: tuple[str, bytes] | None) -> dict[str, Any]:
        st, sid, _ = self.resolve_scope(p, scope)
        ctl = self.control(control_id)
        if ctl["check_type"] == "automated" and control_id not in ("VUL-07", "VUL-08"):
            raise ValueError(f"{control_id} is evaluated automatically and cannot be attested")
        now = self.clock.now()
        if valid_until <= now:
            raise ValueError("valid_until must be in the future")
        name = sha = size = None
        if doc:
            name, data = doc
            sha, size = hashlib.sha256(data).hexdigest(), len(data)
            self.doc_dir.mkdir(parents=True, exist_ok=True)
            (self.doc_dir / sha).write_bytes(data)
        aid = f"ATT-{uuid.uuid4().hex[:12]}"
        with self.oltp.tx() as c:
            c.execute("INSERT INTO cp_attestation VALUES (?,?,?,?,?,?,?,?,?,?,?,NULL,NULL)",
                      (aid, control_id, st, sid, statement, valid_until, name, sha, size, p.username, now))
        self.audit.append(p.username, "compliance.attest", target=f"{control_id}@{sid}",
                          detail={"attestation": aid, "doc_sha256": sha, "valid_until": valid_until})
        return dict(self.oltp.con().execute("SELECT * FROM cp_attestation WHERE id=?", (aid,)).fetchone())

    def revoke_attestation(self, p: Principal, aid: str) -> dict[str, Any]:
        r = self.oltp.con().execute("SELECT * FROM cp_attestation WHERE id=?", (aid,)).fetchone()
        if r is None:
            raise NotFound(aid)
        self.resolve_scope(p, r["scope_id"])
        with self.oltp.tx() as c:
            c.execute("UPDATE cp_attestation SET revoked_at=?, revoked_by=? WHERE id=? AND revoked_at IS NULL",
                      (self.clock.now(), p.username, aid))
        self.audit.append(p.username, "compliance.attest.revoke", target=aid)
        return dict(self.oltp.con().execute("SELECT * FROM cp_attestation WHERE id=?", (aid,)).fetchone())

    def list_attestations(self, p: Principal) -> list[dict[str, Any]]:
        out = []
        for r in self.oltp.con().execute("SELECT * FROM cp_attestation ORDER BY attested_at DESC"):
            try:
                self.resolve_scope(p, r["scope_id"])
            except NotFound:
                continue
            out.append(dict(r))
        return out

    # ------------------------------------------------------------------ evaluation
    def controls(self) -> list[dict[str, Any]]:
        rows = self.lake.sql_public("SELECT * FROM catalog__certin_control ORDER BY control_id")
        return [{**r, "weight": float(r["weight"])} for r in rows]

    def control(self, cid: str) -> dict[str, Any]:
        c = next((r for r in self.controls() if r["control_id"] == cid), None)
        if c is None:
            raise NotFound(cid)
        return c

    def evaluate(self, trigger: str = "schedule") -> dict[str, Any]:
        now = self.clock.now()
        try:
            fleet_rows = evidence.fleet_by_area(self.lake, self.cfg)
        except evidence.EvidenceError as e:
            raise Unavailable(str(e)) from e
        since = datetime.fromtimestamp(now - self.cfg["log_source_active_h"] * 3600, timezone.utc)
        live = evidence.live_sources_by_area(self.lake, since)
        try:
            self.model()
            model_ok = True
        except Exception:
            model_ok = False
        try:
            ir = self.ir_fetch()
        except Exception:
            ir = None
        ctls = self.controls()
        shared = {"ntp": self.ntp_latest(), "retention": self._retention(), "audit": self._audit_status(),
                  "feeds": self.feeds(), "ciad": self.ciad_latest()}
        run_id = f"RUN-{uuid.uuid4().hex[:10]}"
        results = []
        for st, sid, region in self.scopes():
            rows = self._area_rows(fleet_rows, st, sid)
            fleet = evidence.sum_rows(rows)
            if not fleet.get("n"):
                continue
            lv = None if live is None else sum(n for (rg, sl), n in live.items()
                                              if st == "nldc" or (st == "rldc" and rg == sid) or sl == sid)
            ir_s = None
            if ir is not None:
                ir_s = {**ir, "incidents": self._area_rows(ir["incidents"], st, sid),
                        "drills": [d for d in ir["drills"] if _drill_covers(d, st, sid, region)]}
            ctx = controls.Ctx(scope_type=st, scope_id=sid, fleet=fleet, live_devices=lv, cfg=self.cfg, now=now,
                               attestations=self.attestations_for(st, sid, region), ntp=shared["ntp"],
                               retention=shared["retention"], audit=shared["audit"], feeds=shared["feeds"],
                               ciad_latest=shared["ciad"], ir=ir_s,
                               coverage=self.coverage_summary(fleet) if model_ok else None)
            for ctl in ctls:
                status, score, ev = controls.evaluate(ctl["control_id"], ctl["check_type"], ctx)
                results.append((run_id, st, sid, ctl["control_id"], status, score, json.dumps(ev, default=str), now))
        with self.oltp.tx() as c:
            c.execute("INSERT INTO cp_run VALUES (?,?,?,?,?,?)", (run_id, now, self.clock.now(), trigger,
                                                                  len({r[2] for r in results}), None))
            c.executemany("INSERT INTO cp_evaluation VALUES (?,?,?,?,?,?,?,?)", results)
        self.audit.append("system" if trigger == "schedule" else trigger, "compliance.evaluate", target=run_id,
                          detail={"scopes": len({r[2] for r in results}), "controls": len(ctls),
                                  "ir_available": ir is not None, "live_views": live is not None})
        return {"run_id": run_id, "scopes": len({r[2] for r in results}), "evaluations": len(results)}

    def coverage_summary(self, fleet: dict[str, Any]) -> dict[str, Any]:
        cov = self.coverage_for(fleet)
        return {k: cov[k] for k in ("techniques", "techniques_with_detection", "covered_any", "covered_full", "pct_full")}

    def latest_run(self) -> str | None:
        r = self.oltp.con().execute("SELECT id FROM cp_run ORDER BY started_at DESC, rowid DESC LIMIT 1").fetchone()
        return r["id"] if r else None

    def scores(self, sid: str) -> dict[str, Any]:
        run = self.latest_run()
        if run is None:
            return {"status": "not_evaluated", "rag": "grey", "reason": "no evaluation run yet"}
        ctls = {c["control_id"]: c for c in self.controls()}
        rows = self.oltp.con().execute("SELECT control_id, status, score FROM cp_evaluation WHERE run_id=? AND scope_id=?",
                                       (run, sid)).fetchall()
        areas: dict[str, dict[str, Any]] = {a: {"num": 0.0, "den": 0.0, "total_w": 0.0, "counts": {}} for a in AREAS}
        for r in rows:
            c = ctls[r["control_id"]]
            a = areas[c["area"]]
            a["total_w"] += c["weight"]
            a["counts"][r["status"]] = a["counts"].get(r["status"], 0) + 1
            if r["status"] != "not_evaluated":
                a["num"] += c["weight"] * (r["score"] or 0)
                a["den"] += c["weight"]
        out = {}
        tn = td = tw = 0.0
        for k, a in areas.items():
            sc = round(100 * a["num"] / a["den"], 1) if a["den"] else None
            out[k] = {"score": sc, "rag": _rag(sc), "counts": a["counts"],
                      "evaluated_weight_pct": round(100 * a["den"] / a["total_w"], 1) if a["total_w"] else None}
            tn, td, tw = tn + a["num"], td + a["den"], tw + a["total_w"]
        overall = round(100 * tn / td, 1) if td else None
        ts = self.oltp.con().execute("SELECT started_at FROM cp_run WHERE id=?", (run,)).fetchone()[0]
        return {"scope": sid, "run_id": run, "evaluated_at": ts, "overall": overall, "rag": _rag(overall),
                "evaluated_weight_pct": round(100 * td / tw, 1) if tw else None, "areas": out}

    def tree(self, p: Principal) -> dict[str, Any]:
        h = self.hierarchy()
        st, sid, _ = self.resolve_scope(p, None)
        node = {"id": "NLDC", "scope": "IN", **self.scores("IN"), "children": []} if st == "nldc" else None
        regions = REGIONS if st == "nldc" else ((sid,) if st == "rldc" else ())
        kids = []
        for rg in regions:
            sl = [{"id": f"SLDC:{c}", "scope": c, "name": v["name"], **_brief(self.scores(c))}
                  for c, v in sorted(h["sldc"].items()) if v["region"] == rg]
            kids.append({"id": f"{rg}LDC", "scope": rg, **_brief(self.scores(rg)), "children": sl})
        if st == "nldc":
            kids += [{"id": f"SLDC:{c}", "scope": c, "name": v["name"], **_brief(self.scores(c))}
                     for c, v in sorted(h["sldc"].items()) if v["region"] is None]
            node["children"] = kids
            return node
        if st == "rldc":
            return kids[0]
        return {"id": f"SLDC:{sid}", "scope": sid, **self.scores(sid)}

    def evidence_for(self, cid: str, sid: str) -> dict[str, Any]:
        ctl = self.control(cid)
        run = self.latest_run()
        r = self.oltp.con().execute("SELECT * FROM cp_evaluation WHERE run_id=? AND scope_id=? AND control_id=?",
                                    (run, sid, cid)).fetchone() if run else None
        hist = [dict(x) for x in self.oltp.con().execute(
            "SELECT e.ts, e.status, e.score FROM cp_evaluation e WHERE scope_id=? AND control_id=? ORDER BY ts DESC LIMIT 30",
            (sid, cid))]
        return {"control": ctl, "scope": sid, "evaluation": {**dict(r), "evidence": json.loads(r["evidence"])} if r else None,
                "history": hist, "crosswalk": self.crosswalk(f"certin:{cid}")}

    # ------------------------------------------------------------------ catalogue views
    def crosswalk(self, uid: str) -> list[dict[str, Any]]:
        return self.lake.sql_public(
            "SELECT m.rel, m.strength, m.source, m.dst_uid AS uid, c.framework, c.native_id, c.title FROM catalog__control_map m "
            "LEFT JOIN catalog__control c ON c.uid = m.dst_uid WHERE m.src_uid = ? "
            "UNION ALL SELECT m.rel, m.strength, m.source, m.src_uid, c.framework, c.native_id, c.title FROM catalog__control_map m "
            "LEFT JOIN catalog__control c ON c.uid = m.src_uid WHERE m.dst_uid = ? ORDER BY 1, 4", [uid, uid])

    def catalog(self, framework: str | None, q: str | None, limit: int, offset: int) -> dict[str, Any]:
        w, prm = ["TRUE"], []
        if framework:
            w.append("framework = ?")
            prm.append(framework)
        if q:
            w.append("(title ILIKE ? OR text ILIKE ? OR native_id ILIKE ?)")
            prm += [f"%{q}%"] * 3
        where = " AND ".join(w)
        total = self.lake.sql_public(f"SELECT count(*) n FROM catalog__control WHERE {where}", prm)[0]["n"]
        rows = self.lake.sql_public(f"SELECT uid, framework, version, native_id, title, csf_function, asset_scope, status "
                                    f"FROM catalog__control WHERE {where} ORDER BY framework, native_id LIMIT ? OFFSET ?",
                                    [*prm, limit, offset])
        fw = self.lake.sql_public("SELECT framework, count(*) n FROM catalog__control GROUP BY 1 ORDER BY 1")
        return {"total": total, "frameworks": fw, "rows": rows, "provenance": "real"}

    def catalog_item(self, uid: str) -> dict[str, Any]:
        rows = self.lake.sql_public("SELECT * FROM catalog__control WHERE uid = ?", [uid])
        if not rows:
            raise NotFound(uid)
        item = rows[0]
        fw, nid = item["framework"], item["native_id"]
        detail: dict[str, Any] = {}
        if fw == "csf2":
            d = self.lake.sql_public("SELECT * FROM catalog__nist_csf2 WHERE csf_id = ?", [nid])
            detail["csf2"] = d[0] if d else None
        if fw == "sp800-53r5":
            d = self.lake.sql_public("SELECT * FROM catalog__nist_800_53r5 WHERE control_id = ?", [nid])
            detail["sp800_53"] = d[0] if d else None
            detail["d3fend"] = self.lake.sql_public("SELECT rel, d3fend_id FROM catalog__d3fend_nist_map WHERE control = ?", [nid])
        if fw == "d3fend":
            detail["sp800_53"] = self.lake.sql_public("SELECT control, control_name, rel FROM catalog__d3fend_nist_map "
                                                      "WHERE d3fend_id = ?", [nid])
        return {**item, **detail, "crosswalk": self.crosswalk(uid)}

    def csf_rollup(self, sid: str) -> dict[str, Any]:
        """CERT-In control results projected onto NIST CSF 2.0 functions through the catalogue crosswalk."""
        run = self.latest_run()
        if run is None:
            return {"status": "not_evaluated", "reason": "no evaluation run yet"}
        res = {r["control_id"]: dict(r) for r in self.oltp.con().execute(
            "SELECT control_id, status, score FROM cp_evaluation WHERE run_id=? AND scope_id=?", (run, sid))}
        maps = self.lake.sql_public(
            "SELECT m.src_uid, m.dst_uid, c.native_id, f.function, f.title FROM catalog__control_map m "
            "JOIN catalog__control c ON c.uid = m.src_uid JOIN catalog__nist_csf2 f ON 'csf2:' || f.csf_id = m.dst_uid "
            "WHERE c.framework = 'certin' AND m.rel = 'maps_to'")
        fn: dict[str, dict[str, Any]] = {}
        for m in maps:
            r = res.get(m["native_id"])
            if not r or r["status"] == "not_evaluated":
                continue
            f = fn.setdefault(m["function"] or "?", {"n": 0, "sum": 0.0, "controls": set()})
            f["n"] += 1
            f["sum"] += r["score"] or 0
            f["controls"].add(m["native_id"])
        return {"scope": sid, "functions": [{"function": k, "score": round(100 * v["sum"] / v["n"], 1), "controls": sorted(v["controls"])}
                                            for k, v in sorted(fn.items())]}

    def asvs(self) -> dict[str, Any]:
        rows = self.lake.sql_public("SELECT req_id, chapter_id, chapter_name, section_name, level, description "
                                    "FROM catalog__owasp_asvs5 ORDER BY chapter_id, section_id, req_id")
        out, chapters = [], {}
        for r in rows:
            m = ASVS_MAP.get(r["req_id"])
            status, tests = "not_assessed", []
            if m:
                tests = [{"id": t, "present": _test_exists(t)} for t in m["tests"]]
                status = "verified" if all(t["present"] for t in tests) else "test_missing"
            out.append({**r, "status": status, "implementation": m["impl"] if m else None, "tests": tests})
            ch = chapters.setdefault(r["chapter_name"], {"total": 0, "verified": 0})
            ch["total"] += 1
            ch["verified"] += status == "verified"
        return {"source": "OWASP ASVS 5.0 (catalog__owasp_asvs5)", "requirements": out,
                "summary": {"total": len(out), "verified": sum(1 for r in out if r["status"] == "verified"),
                            "chapters": chapters}}

    def grid_kpi(self, days: int) -> dict[str, Any]:
        rows = self.lake.sql_public(
            "SELECT date, coalesce(pct_49p90_to_50p05, derived_pct_in_iegc_band) AS pct_in_band, fvi, "
            "hours_outside_49_9_50_05 AS hours_outside, max_inst_hz, min_inst_hz FROM ops__frequency_daily "
            "ORDER BY date DESC LIMIT ?", [days])
        vals = [r["pct_in_band"] for r in rows if r["pct_in_band"] is not None]
        fvi = [r["fvi"] for r in rows if r["fvi"] is not None]
        return {"provenance": "historical", "source": "NLDC daily frequency profile (ops__frequency_daily)", "days": len(rows),
                "from": rows[-1]["date"] if rows else None, "to": rows[0]["date"] if rows else None,
                "avg_pct_in_iegc_band": round(sum(vals) / len(vals), 2) if vals else None,
                "worst_day_pct_in_band": min(vals) if vals else None,
                "avg_fvi": round(sum(fvi) / len(fvi), 4) if fvi else None, "series": rows[::-1]}

    def advisories(self, limit: int) -> list[dict[str, Any]]:
        return self.lake.sql_public("SELECT code, title, issued, severity, n_cves, url FROM cyber__certin_ciad "
                                    "ORDER BY issued DESC NULLS LAST, code DESC LIMIT ?", [limit])


def _test_exists(test_id: str) -> bool:
    path, _, fn = test_id.partition("::")
    f = ROOT / path
    return f.exists() and re.search(rf"^(async )?def {re.escape(fn)}\(", f.read_text(encoding="utf-8"), re.M) is not None


def _drill_covers(d: dict[str, Any], st: str, sid: str, region: str | None) -> bool:
    """A national drill covers every scope; a regional one its region and SLDCs; an SLDC drill only itself."""
    if d.get("region") is None:
        return True
    if st == "nldc":
        return True
    if st == "rldc":
        return d["region"] == sid
    return d["region"] == region and d.get("sldc_code") in (None, sid)


_TH = load_toml("thresholds")["compliance"]


def _rag(score: float | None) -> str:
    if score is None:
        return "grey"
    return "green" if score >= _TH["score_green"] else "amber" if score >= _TH["score_amber"] else "red"


def _brief(s: dict[str, Any]) -> dict[str, Any]:
    return {k: s.get(k) for k in ("overall", "rag", "evaluated_weight_pct", "run_id")} | {
        "areas": {a: {"score": v["score"], "rag": v.get("rag", _rag(v["score"])), "counts": v.get("counts", {}),
                      "evaluated_weight_pct": v.get("evaluated_weight_pct")} for a, v in (s.get("areas") or {}).items()}}
