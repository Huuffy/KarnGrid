"""Role (permission group) → permissions, from config/rbac.toml. Deny by default."""
from __future__ import annotations

from functools import lru_cache

from .settings import load_toml


@lru_cache
def _cfg() -> dict:
    return load_toml("rbac")


def permissions_for(group: str) -> list[str]:
    groups = _cfg()["groups"]
    if group not in groups:
        return []
    perms = groups[group]["permissions"]
    if perms == ["*"]:
        return sorted(all_permissions())
    return sorted(perms)


def all_permissions() -> set[str]:
    return set(_cfg()["permissions"].keys())


def needs_step_up(permission: str) -> bool:
    return permission in set(_cfg()["step_up"]["permissions"])


def describe(permission: str) -> str:
    return _cfg()["permissions"].get(permission, "")
