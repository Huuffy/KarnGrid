"""Raw / interim roots that fall back to the archive (config/policy.toml [data]).

`RawRoot(local, archive) / "its_car_hacking"` returns data/raw/its_car_hacking when it exists, otherwise the same
folder in the archive (D:/t/karna_archive/...). Only the first path component is resolved; nothing is copied or
written. Used by every tools/data/process/*/_lake.py / _common.py so archived sources can be re-processed in place.
"""
from __future__ import annotations

import tomllib
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]


def _archive(key: str) -> Path | None:
    try:
        cfg = tomllib.loads((ROOT / "config" / "policy.toml").read_text(encoding="utf-8")).get("data", {})
    except OSError:
        return None
    v = cfg.get(key)
    return Path(v) if v else None


class RawRoot(type(Path())):
    """A Path whose first `/ name` falls back to the archive when the local folder is missing."""
    _archive_dir: Path | None = None

    def __truediv__(self, key):  # noqa: D105
        local = Path(str(self)) / key
        arch = type(self)._archive_dir
        if not local.exists() and arch is not None:
            first = Path(str(key)).parts[0] if str(key) else ""
            if first and (arch / first).exists():
                return arch / key
        return local


def raw_root() -> Path:
    cls = type("RawRootRaw", (RawRoot,), {"_archive_dir": _archive("raw_archive")})
    return cls(ROOT / "data" / "raw")


def interim_root() -> Path:
    cls = type("RawRootInterim", (RawRoot,), {"_archive_dir": _archive("interim_archive")})
    return cls(ROOT / "data" / "interim")


def logical_rel(p) -> str:
    """Project-relative POSIX path for manifests. A source read from the archive is recorded at its logical place
    (data/raw/... or data/interim/...), so manifests are the same whether the source is local or archived."""
    p = Path(p).resolve()
    try:
        return p.relative_to(ROOT).as_posix()
    except ValueError:
        pass
    for key, logical in (("raw_archive", "data/raw"), ("interim_archive", "data/interim")):
        a = _archive(key)
        if a is not None:
            try:
                return f"{logical}/{p.relative_to(a.resolve()).as_posix()}"
            except ValueError:
                continue
    return p.as_posix()
