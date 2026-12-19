"""intel service (port 8014, WP-S15): threat news, relevance to our assets, daily digest, the precautions
catalogue, semantic search (Qdrant) and IOC publication into sentinel.

Run: .venv/Scripts/python -m uvicorn karna_intel.main:build_app --factory --host 127.0.0.1 --port 8014
"""
from __future__ import annotations

import asyncio
import hashlib
import re
import threading
import time
from contextlib import asynccontextmanager
from datetime import datetime, timedelta, timezone
from importlib import resources
from pathlib import Path
from typing import Any, Literal

import structlog
from fastapi import Depends, FastAPI, HTTPException, Query as Q
from pydantic import BaseModel, ConfigDict, Field

from karna_common.app import create_app
from karna_common.audit import AuditLog
from karna_common.auth import Principal, require
from karna_common.bus import Bus
from karna_common.lake import LakeReader
from karna_common.oltp import Oltp
from karna_common.service_auth import require_service
from karna_common.settings import ROOT

from . import feeds, vectors
from .lakeviews import Lake, NotEvaluated, missing_views, not_evaluated_http
from .relevance import match
from .repo import IntelRepo
from .store import ItemStore

log = structlog.get_logger("intel")
REPLAY_DIR = Path(str(resources.files("karna_intel") / "replay"))
UID = re.compile(r"^[A-Za-z0-9_.:\-()]{2,64}$")
TECH = re.compile(r"^T[01]\d{3}(\.\d{3})?$")
from karna_common.settings import load_toml as _lt
_IP = _lt("policy")["intel"]
IOC_LOOKBACK_DAYS = _IP["ioc_lookback_days"]          # first IOC publication run: only IOCs first seen in the last 2 days
IOC_BATCH = _IP["ioc_batch"]                # per run; the rest wait for the next tick (storm protection)
IOC_INTERVAL_S = _IP["ioc_interval_s"]


class ReplayIn(BaseModel):
    model_config = ConfigDict(extra="forbid")
    feed: str = Field(pattern=r"^[a-z_]{2,32}$")


class PushIn(BaseModel):
    model_config = ConfigDict(extra="forbid")
    feed: str = Field(pattern=r"^[a-z_]{2,32}$")
    body: str = Field(max_length=20_000_000)
    previous_body: str | None = Field(default=None, max_length=50_000_000)   # ATT&CK release diff only


class IndexIn(BaseModel):
    model_config = ConfigDict(extra="forbid")
    collections: list[Literal["intel", "techniques", "precautions", "grid_events"]] = list(vectors.COLLECTIONS)


def _karna_detects() -> set[str] | None:
    """Techniques covered by Karna's own detection rules (sentinel's config/cyber_rules/*.yaml), if present."""
    d = ROOT / "config" / "cyber_rules"
    if not d.exists():
        return None
    out: set[str] = set()
    for p in d.glob("*.y*ml"):
        try:
            out |= set(re.findall(r"\bT[01]\d{3}(?:\.\d{3})?\b", p.read_text(encoding="utf-8")))
        except OSError:
            continue
    return out


def build_app(lake: LakeReader | None = None, oltp: Oltp | None = None, bus: Any = None,
              now: datetime | None = None, run_background: bool = True, qdrant_path: Path | None = None) -> FastAPI:
    L = Lake(lake or LakeReader())
    oltp = oltp or Oltp()
    bus = bus or Bus(oltp, "intel")
    audit = AuditLog(oltp, "intel")
    repo = IntelRepo(oltp)
    store = ItemStore(L, repo)
    index_state: dict[str, Any] = {"running": False, "last": vectors.read_meta()}
    emb_holder: dict[str, Any] = {}

    def _now() -> datetime:
        return now or datetime.now(timezone.utc)

    def guard(fn):
        try:
            return fn()
        except NotEvaluated as e:
            raise not_evaluated_http(e) from None

    async def ioc_loop() -> None:
        while True:
            try:
                await asyncio.to_thread(publish_iocs, "system:intel")
            except Exception as e:  # never let the loop die
                log.warning("ioc_publish_failed", error=str(e)[:200])
            await asyncio.sleep(IOC_INTERVAL_S)

    @asynccontextmanager
    async def lifespan(app: FastAPI):
        tasks = []
        if run_background:
            tasks = [asyncio.create_task(ioc_loop())]
            if hasattr(bus, "relay_forever"):
                tasks.append(asyncio.create_task(bus.relay_forever()))
        yield
        for t in tasks:
            t.cancel()

    app = create_app("intel", lifespan=lifespan, ready_checks={"lake_views": lambda: not missing_views()})

    # ---------------------------------------------------------------- relevance helpers
    def cve_meta(cves: list[str]) -> dict[str, dict[str, Any]]:
        if not cves:
            return {}
        return {r["cve"]: r for r in L.sql_public(
            "SELECT cve, cvss, epss, kev, kev_due_date FROM cyber__cve WHERE cve IN (SELECT unnest(?))", [cves])}

    def scored(p: Principal, items: list[dict[str, Any]]) -> list[dict[str, Any]]:
        fx = store.fleet(p.scope)
        meta = cve_meta(sorted({c for i in items for c in i.get("cves") or []}))
        return [{k: v for k, v in i.items() if k != "match_text"} | {"relevance": match(i, fx, meta)} for i in items]

    # ---------------------------------------------------------------- items
    @app.get("/intel/items")
    def items(relevant: bool | None = None, kind: str | None = Q(None, pattern=r"^[a-z_]{2,32}$"),
              source: str | None = Q(None, pattern=r"^[a-z_\-]{2,32}$"), category: str | None = Q(None, max_length=32),
              since: datetime | None = None, q: str | None = Q(None, max_length=80),
              sort: Literal["published", "score"] = "published", limit: int = Q(50, ge=1, le=500),
              offset: int = Q(0, ge=0), p: Principal = Depends(require("news:read"))) -> dict[str, Any]:
        def run():
            xs = store.all_items()
            if kind:
                xs = [i for i in xs if i["kind"] == kind]
            if source:
                xs = [i for i in xs if i["source"] == source or source in i.get("sources", [])]
            if category:
                xs = [i for i in xs if category in (i.get("categories") or [])]
            if since:
                s = (since if since.tzinfo else since.replace(tzinfo=timezone.utc)).isoformat()
                xs = [i for i in xs if (i.get("published") or "") >= s]
            if q:
                ql = q.lower()
                xs = [i for i in xs if ql in (i.get("title") or "").lower() or any(ql in c.lower() for c in i.get("cves") or [])]
            out = scored(p, xs)
            if relevant is not None:
                out = [i for i in out if i["relevance"]["relevant"] == relevant]
            if sort == "score":
                out.sort(key=lambda i: -i["relevance"]["score"])
            return {"total": len(out), "items": out[offset:offset + limit],
                    "relevance_rule": "cve | product | purl | technique match (vendor-only is not relevant)"}
        return guard(run)

    @app.get("/intel/items/{item_id}")
    def item(item_id: str, p: Principal = Depends(require("news:read"))) -> dict[str, Any]:
        if not UID.match(item_id):
            raise HTTPException(422, detail="bad id")

        def run():
            it = store.get(item_id)
            if it is None:
                raise HTTPException(404, detail="not_found")
            out = scored(p, [it])[0]
            out["d3fend"] = d3fend_for(out.get("techniques") or [])
            return out
        return guard(run)

    def d3fend_for(techniques: list[str]) -> list[dict[str, Any]]:
        if not techniques:
            return []
        return L.sql_public(
            "SELECT DISTINCT m.attack_id, m.d3fend_id, t.label, t.tactic FROM catalog__d3fend_attack_map m "
            "LEFT JOIN catalog__d3fend_technique t USING (d3fend_id) WHERE m.attack_id IN (SELECT unnest(?)) "
            "ORDER BY m.attack_id, t.tactic, t.label LIMIT 200", [techniques])

    # ---------------------------------------------------------------- digest
    @app.get("/intel/digest")
    def digest(days: int = Q(7, ge=1, le=90), p: Principal = Depends(require("news:read"))) -> dict[str, Any]:
        def run():
            end = _now()
            start = end - timedelta(days=days)
            s_iso = start.isoformat()
            win = [i for i in store.all_items() if (i.get("published") or "") >= s_iso]
            sc = scored(p, win)
            rel = sorted([i for i in sc if i["relevance"]["relevant"]], key=lambda i: -i["relevance"]["score"])
            kev = L.sql_public("SELECT cve, vendor_project, product, vulnerability_name, date_added, due_date, "
                               "known_ransomware_campaign_use FROM cyber__kev WHERE date_added >= ? ORDER BY date_added DESC",
                               [start.date()])
            kev_rel = scored(p, [{"id": k["cve"], "kind": "kev", "cves": [k["cve"]], "vendors": [], "title": k["vulnerability_name"]}
                                 for k in kev])
            for k, r in zip(kev, kev_rel):
                k["relevance"] = r["relevance"]
            detects = _karna_detects()
            changes = [i for i in sc if i["kind"] == "attack_technique_change"]
            for c in changes:
                c["d3fend"] = d3fend_for(c.get("techniques") or [])[:10]
                c["karna_detects"] = None if detects is None else bool(set(c["techniques"]) & detects)
            urlhaus = L.sql_public("SELECT count(*) AS n, count(*) FILTER (WHERE url_status = 'online') AS online, "
                                   "list(DISTINCT family) AS families FROM intel__urlhaus_in WHERE ts >= ?", [start])[0]
            feodo = L.sql_public("SELECT count(*) AS n, count(*) FILTER (WHERE c2_status = 'online') AS online, "
                                 "list(DISTINCT malware) AS malware FROM intel__feodo_c2")[0]
            by_kind: dict[str, int] = {}
            for i in sc:
                by_kind[i["kind"]] = by_kind.get(i["kind"], 0) + 1
            return {"window": {"start": s_iso, "end": end.isoformat(), "days": days},
                    "counts": {"items": len(sc), "relevant": len(rel), "by_kind": by_kind, "new_kev": len(kev)},
                    "top_relevant": rel[:25],
                    "new_kev": kev,
                    "new_attack_methods": changes,
                    "detection_coverage_source": "config/cyber_rules (sentinel)" if detects is not None else
                                                 "not evaluated: sentinel rules not present",
                    "ics_advisories": [i for i in sc if i["kind"] == "ics_advisory"][:25],
                    "certin": [i for i in sc if i["kind"] == "certin_advisory"][:25],
                    "news": [i for i in sc if i["kind"] == "news"][:25],
                    "iocs": {"urlhaus_in_new": urlhaus["n"], "urlhaus_in_online": urlhaus["online"],
                             "urlhaus_families": sorted(f for f in urlhaus["families"] or [] if f)[:20],
                             "feodo_c2": feodo["n"], "feodo_online": feodo["online"], "feodo_malware": feodo["malware"]}}
        return guard(run)

    # ---------------------------------------------------------------- precautions catalogue
    @app.get("/intel/controls")
    def controls(framework: str | None = Q(None, pattern=r"^[a-z0-9\-]{2,32}$"), q: str | None = Q(None, max_length=80),
                 csf_function: str | None = Q(None, max_length=16), asset_scope: str | None = Q(None, max_length=24),
                 limit: int = Q(100, ge=1, le=1000), offset: int = Q(0, ge=0),
                 _: Principal = Depends(require("news:read"))) -> dict[str, Any]:
        def run():
            where, params = ["TRUE"], []
            if framework:
                where.append("framework = ?")
                params.append(framework)
            if q:
                where.append("(title ILIKE ? OR text ILIKE ? OR native_id ILIKE ?)")
                params += [f"%{q}%"] * 3
            if csf_function:
                where.append("csf_function = ?")
                params.append(csf_function)
            if asset_scope:
                where.append("list_contains(asset_scope, ?)")
                params.append(asset_scope)
            w = " AND ".join(where)
            total = L.sql_public(f"SELECT count(*) AS n FROM catalog__control WHERE {w}", params)[0]["n"]
            rows = L.sql_public(f"SELECT uid, framework, version, native_id, title, text, csf_function, asset_scope, status "
                                f"FROM catalog__control WHERE {w} ORDER BY framework, native_id LIMIT ? OFFSET ?",
                                [*params, limit, offset])
            return {"total": total, "items": rows}
        return guard(run)

    @app.get("/intel/controls/frameworks")
    def frameworks(_: Principal = Depends(require("news:read"))) -> dict[str, Any]:
        def run():
            fw = L.sql_public("SELECT framework, version, count(*) AS controls FROM catalog__control GROUP BY ALL "
                              "ORDER BY controls DESC")
            maps = L.sql_public("SELECT source, rel, count(*) AS edges FROM catalog__control_map GROUP BY ALL "
                                "ORDER BY edges DESC")
            tot = L.sql_public("SELECT (SELECT count(*) FROM catalog__control) AS controls, "
                               "(SELECT count(*) FROM catalog__control_map) AS crosswalks")[0]
            return {"frameworks": fw, "crosswalk_sources": maps, **tot,
                    "note": "'all known precautions' = the union of these catalogues at the listed versions; CSF 2.0 is the hub"}
        return guard(run)

    @app.get("/intel/controls/{uid:path}")
    def control(uid: str, _: Principal = Depends(require("news:read"))) -> dict[str, Any]:
        if not UID.match(uid):
            raise HTTPException(422, detail="bad uid")

        def run():
            c = L.sql_public("SELECT * FROM catalog__control WHERE uid = ?", [uid])
            if not c:
                raise HTTPException(404, detail="not_found")
            out = c[0]
            out["maps_to"] = L.sql_public(
                "SELECT m.dst_uid AS uid, m.rel, m.source, m.strength, m.dst_kind, c.title, c.framework "
                "FROM catalog__control_map m LEFT JOIN catalog__control c ON c.uid = m.dst_uid WHERE m.src_uid = ? "
                "ORDER BY m.source, m.dst_uid LIMIT 500", [uid])
            out["mapped_from"] = L.sql_public(
                "SELECT m.src_uid AS uid, m.rel, m.source, m.strength, c.title, c.framework FROM catalog__control_map m "
                "LEFT JOIN catalog__control c ON c.uid = m.src_uid WHERE m.dst_uid = ? ORDER BY m.source, m.src_uid "
                "LIMIT 500", [uid])
            if out["framework"] == "d3fend":
                out["d3fend"] = L.sql_public("SELECT * FROM catalog__d3fend_technique WHERE d3fend_id = ?", [out["native_id"]])
                out["counters_attack"] = L.sql_public(
                    "SELECT DISTINCT attack_id, attack_label FROM catalog__d3fend_attack_map WHERE d3fend_id = ? "
                    "ORDER BY attack_id LIMIT 300", [out["native_id"]])
            return out
        return guard(run)

    @app.get("/intel/d3fend/{attack_id}")
    def d3fend(attack_id: str, _: Principal = Depends(require("news:read"))) -> dict[str, Any]:
        if not TECH.match(attack_id):
            raise HTTPException(422, detail="bad ATT&CK id")
        return guard(lambda: {"attack_id": attack_id, "countermeasures": d3fend_for([attack_id])})

    @app.get("/intel/techniques/{tid}")
    def technique(tid: str, _: Principal = Depends(require("news:read"))) -> dict[str, Any]:
        if not UID.match(tid):
            raise HTTPException(422, detail="bad id")

        def run():
            rows = L.sql_public("SELECT stix_id, type, external_id, name, status, modified, raw_json FROM "
                                "cyber__attack_ics_object WHERE external_id = ? OR stix_id = ? LIMIT 1", [tid, tid])
            if not rows:
                raise HTTPException(404, detail="not_found")
            import json as _j
            r = rows[0]
            raw = _j.loads(r.pop("raw_json"))
            r["description"] = (raw.get("description") or "")[:1500]
            r["url"] = next((x.get("url") for x in raw.get("external_references", []) if x.get("url")), None)
            r["tactics"] = [k.get("phase_name") for k in raw.get("kill_chain_phases", [])]
            r["d3fend"] = d3fend_for([tid]) if TECH.match(tid) else []
            return r
        return guard(run)

    # ---------------------------------------------------------------- search (Qdrant)
    def embedder() -> vectors.Embedder:
        if "e" not in emb_holder:
            emb_holder["e"] = vectors.Embedder()
        return emb_holder["e"]

    @app.get("/intel/search")
    def search(q: str = Q(min_length=2, max_length=300),
               collection: Literal["intel", "techniques", "precautions", "grid_events"] = "intel",
               limit: int = Q(10, ge=1, le=50), _: Principal = Depends(require("news:read"))) -> dict[str, Any]:
        try:
            qc, mode = vectors.client(qdrant_path)
            hits = vectors.search(qc, embedder(), collection, q, limit)
        except LookupError as e:
            raise HTTPException(503, detail={"rag": "grey", "status": "not_evaluated",
                                             "reason": f"{e}; POST /intel/index to build"}) from None
        return {"collection": collection, "embedder": embedder().kind, "qdrant": mode, "hits": hits}

    @app.get("/intel/index")
    def index_status(_: Principal = Depends(require("news:read"))) -> dict[str, Any]:
        return {"running": index_state["running"], "last": index_state["last"] or vectors.read_meta()}

    @app.post("/intel/index", status_code=202)
    def index_build(body: IndexIn, p: Principal = Depends(require("scenario:run"))) -> dict[str, Any]:
        if index_state["running"]:
            raise HTTPException(409, detail="index build already running")
        index_state["running"] = True
        audit.append(p.username, "intel.index.build", target="qdrant", detail={"collections": body.collections})

        def work() -> None:
            try:
                meta = vectors.build(L, store.all_items, body.collections, local_path=qdrant_path)
                index_state["last"] = meta
                emb_holder.pop("e", None)
                audit.append(p.username, "intel.index.built", target="qdrant", detail=meta)
            except Exception as e:
                index_state["last"] = {"error": f"{type(e).__name__}: {str(e)[:300]}"}
            finally:
                index_state["running"] = False

        threading.Thread(target=work, name="intel-index", daemon=True).start()
        return {"accepted": True, "collections": body.collections}

    # ---------------------------------------------------------------- ingest (replay / service push)
    def ingest(feed: str, bodies: list[bytes], mode: str, actor: str) -> dict[str, Any]:
        sha = hashlib.sha256(b"".join(bodies)).hexdigest()
        if feed in feeds.IOC_PARSERS:
            raise HTTPException(422, detail="IOC feeds are published, not ingested as items; use /intel/iocs/publish")
        try:
            if feed == "attack_ics":
                parsed = feeds.parse_attack_release(bodies[0], bodies[1])
            elif feed in feeds.ITEM_PARSERS:
                parsed = [i for b in bodies for i in feeds.ITEM_PARSERS[feed](b)]
            else:
                raise HTTPException(422, detail=f"unknown feed {feed!r}")
        except HTTPException:
            raise
        except Exception as e:
            with oltp.tx() as con:
                repo.add_run(feed=feed, mode=mode, sha256=sha, n_parsed=0, n_new=0, n_dup=0, actor=actor,
                             error=f"{type(e).__name__}: {str(e)[:200]}", con=con)
            raise HTTPException(422, detail=f"feed body did not parse: {type(e).__name__}") from None
        known = {a for i in store.all_items() for a in [i["id"], *i.get("merged_ids", [])]}
        fresh = [i for i in parsed if i["id"] not in known]
        with oltp.tx() as con:
            run_id = repo.add_run(feed=feed, mode=mode, sha256=sha, n_parsed=len(parsed), n_new=0, n_dup=0,
                                  actor=actor, error=None, con=con)
            n_new = repo.add_items(fresh, run_id, con)
            con.execute("UPDATE in_feed_run SET n_new = ?, n_duplicate = ? WHERE id = ?",
                        (n_new, len(parsed) - n_new, run_id))
            for i in fresh[:200]:
                bus.publish("intel.item.new", {"id": i["id"], "source": i["source"], "kind": i["kind"],
                                               "title": i["title"], "cves": i.get("cves", [])[:50],
                                               "techniques": i.get("techniques", [])}, con=con)
        audit.append(actor, "intel.ingest", target=f"feed:{feed}",
                     detail={"run_id": run_id, "mode": mode, "sha256": sha, "parsed": len(parsed), "new": n_new})
        return {"run_id": run_id, "feed": feed, "mode": mode, "parsed": len(parsed), "new": n_new,
                "duplicates": len(parsed) - n_new, "sha256": sha}

    @app.post("/intel/replay")
    def replay(body: ReplayIn, p: Principal = Depends(require("scenario:run"))) -> dict[str, Any]:
        """Scenario D9: replay a recorded feed snapshot (no network)."""
        files = feeds.REPLAY.get(body.feed)
        if not files:
            raise HTTPException(404, detail="no recorded snapshot for this feed")
        return ingest(body.feed, [(REPLAY_DIR / f).read_bytes() for f in files], "replay", p.username)

    @app.post("/internal/ingest")
    def push(body: PushIn, svc: str = Depends(require_service("intel"))) -> dict[str, Any]:
        """Connectors service pushes a fetched feed body (it owns scheduling and conditional GETs)."""
        bodies = [body.previous_body.encode(), body.body.encode()] if body.feed == "attack_ics" and body.previous_body \
            else [body.body.encode()]
        return ingest(body.feed, bodies, "push", f"svc:{svc}")

    @app.get("/intel/feeds")
    def feed_runs(_: Principal = Depends(require("news:read"))) -> dict[str, Any]:
        return {"feeds": sorted(set(feeds.ITEM_PARSERS) | {"attack_ics"} | set(feeds.IOC_PARSERS)),
                "replay_snapshots": feeds.REPLAY, "live_urls": feeds.LIVE_URLS, "runs": repo.runs()}

    # ---------------------------------------------------------------- IOCs
    def publish_iocs(actor: str, limit: int = IOC_BATCH) -> dict[str, Any]:
        """New URLhaus-India and Feodo IOCs since the watermark -> intel.ioc.new (one event each, deduped)."""
        sent: dict[str, int] = {"urlhaus": 0, "feodo": 0}
        wm = repo.watermark("urlhaus")
        since = datetime.fromisoformat(wm) if wm else _now() - timedelta(days=IOC_LOOKBACK_DAYS)
        rows = L.sql_public("SELECT url_id, ts, url, url_status, threat, host, ip, asn, family, tags FROM intel__urlhaus_in "
                            "WHERE ts > ? ORDER BY ts LIMIT ?", [since, limit])
        feodo = L.sql_public("SELECT dst_ip, dst_port, c2_status, malware, first_seen, last_online FROM intel__feodo_c2")
        last = None
        with oltp.tx() as con:
            for r in rows:
                last = r["ts"]
                if repo.ioc_seen(r["url"]):
                    continue
                ioc = {"type": "url", "value": r["url"], "source": "urlhaus_in", "first_seen": r["ts"].isoformat(),
                       "host": r["host"], "ip": r["ip"], "asn": r["asn"], "status": r["url_status"],
                       "threat": r["threat"], "family": r["family"], "tags": r["tags"] or []}
                env = bus.publish("intel.ioc.new", ioc, con=con)
                repo.mark_ioc(ioc, env.id, con)
                sent["urlhaus"] += 1
            for r in feodo:
                v = f"{r['dst_ip']}:{r['dst_port']}"
                if repo.ioc_seen(v):
                    continue
                ioc = {"type": "ip:port", "value": v, "ip": r["dst_ip"], "port": r["dst_port"], "source": "feodo_c2",
                       "status": r["c2_status"], "malware": r["malware"], "first_seen": r["first_seen"].isoformat(),
                       "last_online": str(r["last_online"])}
                env = bus.publish("intel.ioc.new", ioc, con=con)
                repo.mark_ioc(ioc, env.id, con)
                sent["feodo"] += 1
            if last is not None:
                repo.set_watermark("urlhaus", last.isoformat(), con)
            elif wm is None:
                repo.set_watermark("urlhaus", since.isoformat(), con)
        if sent["urlhaus"] or sent["feodo"]:
            audit.append(actor, "intel.ioc.publish", target="sentinel", detail=sent | {"since": since.isoformat()})
        return {"published": sent, "since": since.isoformat(), "more": len(rows) == limit}

    @app.post("/intel/iocs/publish")
    def iocs_publish(p: Principal = Depends(require("scenario:run"))) -> dict[str, Any]:
        return guard(lambda: publish_iocs(p.username))

    @app.get("/intel/iocs")
    def iocs(kind: Literal["url", "c2"] = "url", since: datetime | None = None, family: str | None = Q(None, max_length=48),
             status: Literal["online", "offline"] | None = None, limit: int = Q(100, ge=1, le=1000),
             _: Principal = Depends(require("news:read"))) -> dict[str, Any]:
        def run():
            if kind == "c2":
                return {"source": "abuse.ch Feodo Tracker", "items": L.sql_public(
                    "SELECT * FROM intel__feodo_c2 ORDER BY first_seen DESC")}
            where, params = ["TRUE"], []
            if since:
                where.append("ts >= ?")
                params.append(since)
            if family:
                where.append("family = ?")
                params.append(family)
            if status:
                where.append("url_status = ?")
                params.append(status)
            w = " AND ".join(where)
            rows = L.sql_public(f"SELECT url_id, ts, url, url_status, threat, tags, host, ip, asn, family FROM "
                                f"intel__urlhaus_in WHERE {w} ORDER BY ts DESC LIMIT ?", [*params, limit])
            fam = L.sql_public(f"SELECT family, count(*) AS n FROM intel__urlhaus_in WHERE {w} GROUP BY family "
                               f"ORDER BY n DESC LIMIT 20", params)
            return {"source": "abuse.ch URLhaus (India country + ASN feeds)", "items": rows, "families": fam,
                    "published_to_sentinel": repo.published_iocs(20)}
        return guard(run)

    @app.get("/intel/iocs/lookup")
    def lookup(value: str = Q(min_length=3, max_length=2048), _: Principal = Depends(require("news:read"))) -> dict[str, Any]:
        def run():
            v = value.strip()
            host = re.sub(r"^[a-z]+://", "", v.lower()).split("/")[0].split(":")[0]
            uh = L.sql_public("SELECT url, ts, url_status, threat, family, host, ip, asn FROM intel__urlhaus_in "
                              "WHERE url = ? OR host = ? OR ip = ? ORDER BY ts DESC LIMIT 20", [v, host, host])
            fe = L.sql_public("SELECT * FROM intel__feodo_c2 WHERE dst_ip = ?", [host])
            mu = L.sql_public("SELECT url, host, domain, source, label, first_seen, target, india_relevant, "
                              "is_gov_in_domain FROM muni__urls_unified WHERE url = ? OR host = ? OR domain = ? LIMIT 20",
                              [v, host, host])
            bad = [r for r in mu if r["label"] != "benign"]
            verdict = "malicious" if uh or fe or bad else ("known_benign" if mu else "unknown")
            return {"value": v, "verdict": verdict, "urlhaus_in": uh, "feodo_c2": fe, "url_corpus": mu}
        return guard(run)

    @app.get("/intel/urls/stats")
    def url_stats(_: Principal = Depends(require("news:read"))) -> dict[str, Any]:
        """Phishing / defacement / malware URL corpus (municipal portal panels, C6)."""
        def run():
            by = L.sql_public("SELECT source, label, count(*) AS n FROM muni__urls_unified GROUP BY ALL ORDER BY n DESC")
            india = L.sql_public("SELECT label, count(*) AS n, count(*) FILTER (WHERE is_gov_in_domain) AS gov_in "
                                 "FROM muni__urls_unified WHERE india_relevant GROUP BY label ORDER BY n DESC")
            targets = L.sql_public("SELECT target, count(*) AS n FROM muni__urls_unified WHERE india_relevant AND "
                                   "target IS NOT NULL AND label <> 'benign' GROUP BY target ORDER BY n DESC LIMIT 20")
            return {"by_source_label": by, "india_relevant": india, "top_india_targets": targets}
        return guard(run)

    app.state.repo, app.state.store, app.state.bus, app.state.publish_iocs = repo, store, bus, publish_iocs
    return app
