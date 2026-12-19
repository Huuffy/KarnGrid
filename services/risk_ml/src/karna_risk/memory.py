"""Grid event memory page: the 8,321 real Grid-India disturbance records, what M34 learned from
them, how well it does on events it never saw, and the event history behind a substation.

Data: ops__grid_events (raw records) and ml__grid_events (the cleaned, feature-joined table M34 trains on), both
public lake views. Model facts: ml/artefacts/registry.json and M34's metrics.json / shap_summary.json. Nothing here is
invented: every number is read from those files or counted from the lake.
"""
from __future__ import annotations

import json
import time
from typing import Any

from fastapi import Depends, FastAPI, HTTPException, Query as Q

from karna_common.auth import Principal, require
from karna_common.lake import LakeReader
from karna_common.settings import ROOT

# Plain-words names for the features the escalation head weighs most (shown on the page).
FEATURE_WORDS = {
    "radial_antecedent": "the area was already fed radially (one path) before the trip",
    "hist_el_gd_share": "how often this element's past trips became grid disturbances",
    "first_kv": "voltage level of the first element that tripped",
    "region": "region",
    "hist_area_gd_share": "how often trips in this area became grid disturbances",
    "first_kind": "kind of element (line, transformer, bus, generator)",
    "prior_outage": "another element was already out before the trip",
    "hist_area_mw_med": "typical MW lost in this area's past events",
    "trigger_cause": "first cause (earth fault, lightning, CT failure…)",
    "antecedent_load_mw": "load just before the trip",
    "hist_el_mw_med": "typical MW lost when this element tripped before",
    "hist_area_n_all": "number of past events in this area",
    "hist_el_days_since": "days since this element last tripped",
    "hist_area_n365": "events in this area in the last year",
    "pmu_fault_seen": "a PMU recorded the fault",
    "hist_el_n_all": "number of past trips of this element",
    "wx_wind_24h_max_kmh": "strongest wind in the last 24 h",
    "wx_rh_pct": "humidity",
    "hour_ist": "hour of day",
    "sub_n365": "trips at this substation in the last year",
    "sub_n30": "trips at this substation in the last 30 days",
    "sub_days_since": "days since this substation last tripped",
    "voltage_kv": "substation voltage",
}
CATEGORY_WORDS = {
    "GD-1": "Grid disturbance, category 1 (least severe GD)", "GD-2": "Grid disturbance, category 2",
    "GD-3": "Grid disturbance, category 3", "GD-4": "Grid disturbance, category 4", "GD-5": "Grid disturbance, category 5 (most severe)",
    "GI-1": "Grid incident, category 1", "GI-2": "Grid incident, category 2", "NEAR-MISS": "Near miss",
}


def _artefact(name: str) -> dict[str, Any]:
    reg = json.loads((ROOT / "ml" / "artefacts" / "registry.json").read_text(encoding="utf-8"))["models"]
    m = reg.get(name)
    if not m:
        raise HTTPException(503, detail=f"{name} not trained")
    return m


def register(app: FastAPI, lake: LakeReader) -> None:
    cache: dict[str, Any] = {}

    @app.get("/memory/summary")
    def summary(p: Principal = Depends(require("risk:read"))) -> dict[str, Any]:
        # the history and the trained model only change with a lake rebuild or a retrain: compute once per hour
        hit = cache.get("summary")
        if hit and time.time() - hit[0] < 3600:
            return hit[1]
        out = _summary()
        cache["summary"] = (time.time(), out)
        return out

    def _summary() -> dict[str, Any]:
        q = lake.sql_public
        raw = q("SELECT count(*) AS n FROM ops__grid_events")[0]["n"]
        span = q("SELECT count(*) AS n, min(start_ts)::DATE::VARCHAR AS first, max(start_ts)::DATE::VARCHAR AS last, "
                 "sum(escalated::INT) AS escalated FROM ml__grid_events")[0]
        by_year = q("SELECT year(start_ts) AS year, count(*) AS n, sum(escalated::INT) AS escalated FROM ml__grid_events GROUP BY 1 ORDER BY 1")
        by_cause = q("SELECT coalesce(cause, 'unknown') AS cause, count(*) AS n, round(avg(escalated::INT), 3) AS escalation_rate "
                     "FROM ml__grid_events GROUP BY 1 ORDER BY 2 DESC")
        by_region = q("SELECT coalesce(region, 'unknown') AS region, count(*) AS n FROM ml__grid_events GROUP BY 1 ORDER BY 2 DESC")
        by_cat = q("SELECT coalesce(category, 'unlabelled') AS category, count(*) AS n FROM ml__grid_events GROUP BY 1 ORDER BY 2 DESC")
        for r in by_cat:
            r["meaning"] = CATEGORY_WORDS.get(r["category"], "Not categorised in the source")
        m34 = _artefact("M34")
        d = ROOT / m34["artefact_dir"]
        metrics = json.loads((d / "metrics.json").read_text(encoding="utf-8"))
        shap = json.loads((d / "shap_summary.json").read_text(encoding="utf-8")) if (d / "shap_summary.json").exists() else {}
        top = sorted((shap.get("escalation", {}).get("mean_abs") or {}).items(), key=lambda kv: -kv[1])[:10]
        rec = metrics.get("recurrence_30d", {})
        return {
            "data": {"raw_records": raw, "modelled_events": span["n"], "first": span["first"], "last": span["last"],
                     "escalated": span["escalated"], "split": metrics.get("data"), "by_year": by_year, "by_cause": by_cause,
                     "by_region": by_region, "by_category": by_cat,
                     "source": "Grid-India (POSOCO) grid disturbance and grid incident reports, 2017 to 2026"},
            "model": {"name": "M34", "title": m34.get("title"), "version": m34.get("version"), "algorithm": m34.get("algorithm"),
                      "split": m34.get("split"), "trained_at": m34.get("created_at"), "notes": m34.get("notes"),
                      "gates": m34.get("gates", [])},
            "heads": [
                {"key": "precedent", "name": "M34 precedent search", "algorithm": "LSA over character n-grams of the report text + structured features, cosine similarity",
                 "question": "Has this happened before? Finds the 5 most similar past disturbances.",
                 "result": {"top5_same_cause": metrics.get("precedent", {}).get("p_at_5_cause"),
                            "top5_same_outcome": metrics.get("precedent", {}).get("p_at_5_escalation_agreement"),
                            "queries": metrics.get("precedent", {}).get("n_queries")}},
                {"key": "escalation", "name": "M34 escalation", "algorithm": "LightGBM with monotone constraints, isotonic calibration",
                 "question": "Will this trip become a grid disturbance?",
                 "result": {k: metrics.get("escalation", {}).get(k) for k in ("auroc", "precision", "recall", "brier", "ece", "n_test", "prevalence")},
                 "learned": [{"feature": f, "words": FEATURE_WORDS.get(f, f.replace("_", " ")), "weight": w} for f, w in top]},
                {"key": "recurrence", "name": "M34 recurrence", "algorithm": "LightGBM on substation × 30-day windows (also a 7-day head)",
                 "question": "Which substations are most likely to trip again in the next 30 days?",
                 "result": {k: rec.get(k) for k in ("auroc", "pr_auc", "prevalence", "top_decile_lift", "top_100_precision", "positives", "n")},
                 "baseline": rec.get("baseline_count365")},
                {"key": "p_natural", "name": "M34 natural or cyber", "algorithm": "Isolation Forest over natural events, conformal p-value",
                 "question": "Does this trip look like the natural ones, or like a cyber-caused trip?",
                 "result": metrics.get("p_natural"),
                 "status": ("evaluated on simulated cyber-caused trips" if isinstance(metrics.get("p_natural"), dict)
                            and metrics["p_natural"].get("auroc_vs_injected") is not None else "waits for simulated cyber-caused trips"),
                 "method": m34.get("notes")},
            ],
            "related": {"name": "M35", "title": _artefact("M35").get("title"), "status": _artefact("M35").get("status"),
                        "what": "Matches an ongoing attack's technique sequence against past cyber campaigns (separate from grid events)."},
        }

    @app.get("/memory/events")
    def events(q: str | None = Q(None, max_length=80), cause: str | None = Q(None, max_length=40),
               region: str | None = Q(None, max_length=8), substation: str | None = Q(None, max_length=40),
               escalated: bool | None = None, limit: int = Q(50, ge=1, le=200), offset: int = Q(0, ge=0),
               p: Principal = Depends(require("risk:read"))) -> dict[str, Any]:
        """Search the real event history (newest first)."""
        w, prm = "TRUE", []
        if q:
            w += " AND text ILIKE ?"
            prm.append(f"%{q}%")
        if cause:
            w += " AND cause = ?"
            prm.append(cause)
        if region:
            w += " AND region = ?"
            prm.append(region)
        if substation:
            w += " AND list_contains(substation_ids, ?)"
            prm.append(substation)
        if escalated is not None:
            w += " AND escalated = ?"
            prm.append(escalated)
        total = lake.sql_public(f"SELECT count(*) AS n FROM ml__grid_events WHERE {w}", prm)[0]["n"]
        rows = lake.sql_public(
            "SELECT event_id, start_ts::VARCHAR AS start, region, state, category, cause, escalated, mw_lost, restore_min, "
            f"n_elements, first_kind, first_kv, left(text, 400) AS text FROM ml__grid_events WHERE {w} "
            "ORDER BY start_ts DESC LIMIT ? OFFSET ?", [*prm, limit, offset])
        return {"total": total, "items": rows}
