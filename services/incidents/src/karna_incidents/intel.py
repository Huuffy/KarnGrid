"""Threat context from the real catalogues: technique resolution (revoked map), attribution (ATT&CK for ICS
groups/software/campaigns), mitigations and D3FEND countermeasures, and the real grid-event history (8,321 NLDC
GD/GI events). All reads go through LakeReader public views; see lakeviews.NEEDED_PUBLIC."""
from __future__ import annotations

import re
from datetime import datetime
from typing import Any

from karna_common.lake import LakeReader

from .lakeviews import sql_public

TECH_RE = re.compile(r"^T\d{4}(\.\d{3})?$")


def clean_techniques(ts: list[str]) -> list[str]:
    out = []
    for t in ts:
        t = t.strip().upper()
        if not TECH_RE.match(t):
            raise ValueError(f"bad ATT&CK technique id {t!r}")
        if t not in out:
            out.append(t)
    return out


class Intel:
    def __init__(self, lake: LakeReader):
        self.lake = lake

    def resolve(self, techniques: list[str]) -> list[dict[str, Any]]:
        """Each input id with its current id (revoked ids follow cyber__attack_ics_revoked_map), name and tactics."""
        ts = clean_techniques(techniques)
        if not ts:
            return []
        rv = {r["old_id"]: r for r in sql_public(
            self.lake, "SELECT old_id, new_id, change FROM cyber__attack_ics_revoked_map WHERE old_id IN "
                       "(SELECT unnest(?))", [ts])}
        cur = {t: (rv[t]["new_id"] if t in rv and rv[t]["new_id"] else t) for t in ts}
        info = {r["technique_id"]: r for r in sql_public(
            self.lake, "SELECT technique_id, name, tactics, url FROM cyber__attack_ics_technique "
                       "WHERE technique_id IN (SELECT unnest(?))", [list(set(cur.values()) | set(ts))])}
        out = []
        for t in ts:
            c = cur[t]
            i = info.get(c) or info.get(t) or {}
            out.append({"id": t, "current_id": c, "change": rv.get(t, {}).get("change"), "name": i.get("name"),
                        "tactics": list(i.get("tactics") or []), "url": i.get("url"), "known": bool(i)})
        return out

    @staticmethod
    def _ids(resolved: list[dict[str, Any]]) -> list[str]:
        return sorted({r["id"] for r in resolved} | {r["current_id"] for r in resolved})

    def attribution(self, techniques: list[str]) -> dict[str, Any]:
        """Groups, software and campaigns that use the techniques (ATT&CK for ICS), ranked by overlap."""
        res = self.resolve(techniques)
        ids = self._ids(res)
        if not ids:
            return {"techniques": [], "groups": [], "software": [], "campaigns": []}
        rel = sql_public(self.lake,
                         "SELECT src_type, src_id, dst_id FROM cyber__attack_ics_relationship WHERE relationship_type = 'uses' "
                         "AND dst_type = 'attack-pattern' AND dst_id IN (SELECT unnest(?))", [ids])
        hits: dict[str, dict[str, set[str]]] = {"intrusion-set": {}, "malware": {}, "tool": {}, "campaign": {}}
        for r in rel:
            hits.setdefault(r["src_type"], {}).setdefault(r["src_id"], set()).add(r["dst_id"])
        n = len({r["current_id"] for r in res})

        def rank(kind_rows: list[dict[str, Any]], key: str, hit: dict[str, set[str]]) -> list[dict[str, Any]]:
            out = []
            for row in kind_rows:
                m = sorted(hit.get(row[key], set()))
                out.append({**{k: (list(v) if isinstance(v, (list, tuple)) else v) for k, v in row.items()},
                            "matched_techniques": m, "overlap": round(len(m) / max(n, 1), 3)})
            return sorted(out, key=lambda r: (-len(r["matched_techniques"]), r["name"]))

        g_ids = list(hits["intrusion-set"])
        s_ids = list(hits["malware"]) + list(hits.get("tool", {}))
        c_ids = list(hits["campaign"])
        groups = sql_public(self.lake, "SELECT group_id, name, aliases, url, left(description, 600) AS description "
                                       "FROM cyber__attack_ics_group WHERE group_id IN (SELECT unnest(?))", [g_ids]) if g_ids else []
        soft = sql_public(self.lake, "SELECT software_id, name, software_type, aliases, url, left(description, 600) AS description "
                                     "FROM cyber__attack_ics_software WHERE software_id IN (SELECT unnest(?))", [s_ids]) if s_ids else []
        camps = sql_public(self.lake, "SELECT campaign_id, name, first_seen, last_seen, url, left(description, 800) AS description "
                                      "FROM cyber__attack_ics_campaign WHERE campaign_id IN (SELECT unnest(?))", [c_ids]) if c_ids else []
        attributed = {}
        if c_ids:
            for r in sql_public(self.lake, "SELECT src_id, dst_id FROM cyber__attack_ics_relationship WHERE "
                                           "relationship_type = 'attributed-to' AND src_id IN (SELECT unnest(?))", [c_ids]):
                attributed.setdefault(r["src_id"], []).append(r["dst_id"])
        camp_rows = rank(camps, "campaign_id", hits["campaign"])
        for c in camp_rows:
            c["attributed_to"] = attributed.get(c["campaign_id"], [])
        return {"techniques": res, "groups": rank(groups, "group_id", hits["intrusion-set"]),
                "software": rank(soft, "software_id", {**hits["malware"], **hits.get("tool", {})}),
                "campaigns": camp_rows, "provenance": "real", "source": "MITRE ATT&CK for ICS"}

    def defend(self, techniques: list[str]) -> dict[str, Any]:
        """ATT&CK ICS mitigations (`mitigates`) and D3FEND countermeasures for the techniques."""
        res = self.resolve(techniques)
        ids = self._ids(res)
        if not ids:
            return {"techniques": [], "mitigations": [], "d3fend": []}
        mits = sql_public(self.lake,
                          "SELECT m.mitigation_id, m.name, left(m.description, 400) AS description, m.url, "
                          "list(DISTINCT r.dst_id ORDER BY r.dst_id) AS techniques FROM cyber__attack_ics_relationship r "
                          "JOIN cyber__attack_ics_mitigation m ON m.mitigation_id = r.src_id "
                          "WHERE r.relationship_type = 'mitigates' AND r.dst_id IN (SELECT unnest(?)) "
                          "GROUP BY ALL ORDER BY len(techniques) DESC, m.mitigation_id", [ids])
        d3 = sql_public(self.lake,
                        "SELECT a.d3fend_id, any_value(c.title) AS name, list(DISTINCT a.attack_id ORDER BY a.attack_id) AS techniques, "
                        "list(DISTINCT a.def_property) AS how, list(DISTINCT a.def_artifact)[1:5] AS artifacts "
                        "FROM catalog__d3fend_attack_map a LEFT JOIN catalog__control c ON c.framework = 'd3fend' "
                        "AND c.native_id = a.d3fend_id WHERE a.attack_id IN (SELECT unnest(?)) GROUP BY a.d3fend_id "
                        "ORDER BY len(techniques) DESC, count(*) DESC, a.d3fend_id LIMIT 40", [ids])
        return {"techniques": res, "mitigations": mits, "d3fend": d3, "provenance": "real",
                "source": "MITRE ATT&CK for ICS + MITRE D3FEND"}

    # ------------------------------------------------------------------ grid events (real history)
    GE_COLS = ("event_id, start_ts, restore_ts, region, category, area, owner_agency, duration, gen_loss_mw, "
               "load_loss_mw, energy_unserved_mu, elements_tripped, left(details, 600) AS details, source_file")

    def grid_events(self, *, region: str | None, category: str | None, since: datetime | None,
                    until: datetime | None, q: str | None, limit: int, offset: int) -> dict[str, Any]:
        where, params = ["TRUE"], []
        if region:
            where.append("region = ?")
            params.append(region)
        if category:
            where.append("category = ?")
            params.append(category)
        if since:
            where.append("start_ts >= ?")
            params.append(since)
        if until:
            where.append("start_ts < ?")
            params.append(until)
        if q:
            where.append("(details ILIKE ? OR elements_tripped ILIKE ? OR area ILIKE ?)")
            params += [f"%{q}%"] * 3
        w = " AND ".join(where)
        total = sql_public(self.lake, f"SELECT count(*) AS n FROM ops__grid_events WHERE {w}", params)[0]["n"]
        rows = sql_public(self.lake, f"SELECT {self.GE_COLS} FROM ops__grid_events WHERE {w} "
                                     "ORDER BY start_ts DESC NULLS LAST, event_id LIMIT ? OFFSET ?", [*params, limit, offset])
        return {"provenance": "historical", "source": "NLDC monthly grid disturbance/incident reports (GD/GI)",
                "total": total, "rows": rows}

    def grid_event(self, event_id: str) -> dict[str, Any] | None:
        rows = sql_public(self.lake, "SELECT * FROM ops__grid_events WHERE event_id = ? LIMIT 1", [event_id])
        return rows[0] if rows else None

    def grid_event_summary(self, region: str | None) -> dict[str, Any]:
        w, p = ("region = ?", [region]) if region else ("TRUE", [])
        by_year = sql_public(self.lake, f"SELECT year(start_ts) AS year, category, count(*) AS n, "
                                        f"round(sum(coalesce(load_loss_mw, 0)), 1) AS load_loss_mw, "
                                        f"round(sum(coalesce(gen_loss_mw, 0)), 1) AS gen_loss_mw "
                                        f"FROM ops__grid_events WHERE {w} AND start_ts IS NOT NULL GROUP BY ALL ORDER BY 1, 2", p)
        by_region = sql_public(self.lake, f"SELECT region, count(*) AS n FROM ops__grid_events WHERE {w} GROUP BY 1 ORDER BY 2 DESC", p)
        return {"provenance": "historical", "by_year_category": by_year, "by_region": by_region}
