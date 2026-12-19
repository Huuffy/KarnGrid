"""NTP drift sampling (CERT-In Directions (i)): Windows `w32tm /stripchart` against NIC/NPL-traceable
servers, with ntplib as a cross-platform fallback. Runners are injectable so tests use recorded outputs."""
from __future__ import annotations

import re
import socket
import subprocess
from dataclasses import dataclass
from typing import Callable

# "11:02:05, +00.0123456s" (w32tm /stripchart /dataonly)
_W32 = re.compile(r"^\s*\d{1,2}:\d{2}:\d{2},\s*([+-]\d+\.\d+)s\s*$", re.M)


@dataclass
class Sample:
    server: str
    offset_ms: float | None
    stratum: int | None
    method: str
    error: str | None = None


def parse_w32tm(out: str) -> float | None:
    """Offset in ms from w32tm stripchart output (median of the samples), None if no sample line."""
    vals = sorted(float(m) * 1000 for m in _W32.findall(out))
    if not vals:
        return None
    return round(vals[len(vals) // 2], 3)


def run_w32tm(server: str, samples: int = 3, timeout: float = 20) -> str:
    p = subprocess.run(["w32tm", "/stripchart", f"/computer:{server}", f"/samples:{samples}", "/dataonly"],
                       capture_output=True, text=True, timeout=timeout)
    return p.stdout + p.stderr


def ntplib_query(server: str, timeout: float = 3) -> tuple[float, int]:
    import ntplib
    r = ntplib.NTPClient().request(server, version=3, timeout=timeout)
    return r.offset * 1000, r.stratum


class Sampler:
    def __init__(self, w32tm: Callable[[str], str] | None = run_w32tm,
                 ntp: Callable[[str], tuple[float, int]] | None = ntplib_query):
        self.w32tm, self.ntp = w32tm, ntp

    def sample(self, server: str) -> Sample:
        err = None
        if self.w32tm is not None:
            try:
                off = parse_w32tm(self.w32tm(server))
                if off is not None:
                    return Sample(server, off, None, "w32tm")
                err = "w32tm returned no sample"
            except (OSError, subprocess.SubprocessError) as e:
                err = f"w32tm: {type(e).__name__}"
        if self.ntp is not None:
            try:
                off, stratum = self.ntp(server)
                return Sample(server, round(off, 3), stratum, "ntplib")
            except (OSError, socket.gaierror, Exception) as e:  # ntplib raises NTPException
                err = f"{err + '; ' if err else ''}ntplib: {type(e).__name__}"
        return Sample(server, None, None, "ntplib" if self.ntp is not None else "w32tm", err)
