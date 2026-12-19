"""Routing via the local GraphHopper (India OSM, car profile) with a clearly-labelled straight-line fallback.

Coordinates are GeoJSON [lon, lat] everywhere in Karna; GraphHopper's `point=` takes lat,lon, so the swap
happens only at that boundary.
"""
from __future__ import annotations

import math
from typing import Any, Callable

import httpx

EARTH_KM = 6371.0088


def haversine_km(a: tuple[float, float], b: tuple[float, float]) -> float:
    (lon1, lat1), (lon2, lat2) = a, b
    p1, p2 = math.radians(lat1), math.radians(lat2)
    dp, dl = p2 - p1, math.radians(lon2 - lon1)
    h = math.sin(dp / 2) ** 2 + math.cos(p1) * math.cos(p2) * math.sin(dl / 2) ** 2
    return 2 * EARTH_KM * math.asin(math.sqrt(h))


class Router:
    def __init__(self, base_url: str, est_speed_kmh: float, get: Callable[..., Any] | None = None, timeout: float = 4.0):
        self.base, self.speed, self.timeout = base_url.rstrip("/"), est_speed_kmh, timeout
        self._get = get or httpx.get

    def route(self, frm: tuple[float, float], to: tuple[float, float]) -> dict[str, Any]:
        try:
            r = self._get(f"{self.base}/route", params=[("point", f"{frm[1]},{frm[0]}"), ("point", f"{to[1]},{to[0]}"),
                                                         ("profile", "car"), ("points_encoded", "false"),
                                                         ("instructions", "false")], timeout=self.timeout)
            if r.status_code == 200:
                path = r.json()["paths"][0]
                return {"source": "graphhopper", "estimated": False, "distance_km": round(path["distance"] / 1000, 2),
                        "duration_min": round(path["time"] / 60000, 1),
                        "geometry": {"type": "LineString", "coordinates": path["points"]["coordinates"]}}
            reason = f"graphhopper HTTP {r.status_code}"
        except (httpx.HTTPError, KeyError, IndexError, ValueError) as e:
            reason = f"graphhopper unavailable ({type(e).__name__})"
        d = haversine_km(frm, to)
        return {"source": "straight_line", "estimated": True, "label": "estimated",
                "reason": reason, "distance_km": round(d, 2), "duration_min": round(d / self.speed * 60, 1),
                "assumed_speed_kmh": self.speed,
                "geometry": {"type": "LineString", "coordinates": [list(frm), list(to)]}}
