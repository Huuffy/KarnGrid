"""Provision Mosquitto users and ACLs: one identity per publisher, no shared or default credentials,
least privilege per topic subtree. Topics: karna/<region>/<area>/<class>/<device>/...

Users:
- `ingest`                read karna/#
- `gw-<AREA>`             write karna/<region>/<AREA>/#        one per SLDC control area (from the lake's ref__sldc;
                                                               region = RLDC code, e.g. NRLDC -> NR; the island
                                                               areas AN and LD report to no RLDC and use region IN)
- `gw-NLDC`               write karna/IN/NLDC/#
- `gw-RLDC_<region>`      write karna/<region>/RLDC_<region>/#  one per RLDC
- per-device users        readwrite karna/<region>/<area>/<class>/<device>/#  (--devices CSV: device_id,region,area,class)
- `karna-test-device`     readwrite karna/TEST/TEST/test/karna-test-device/#  (infra test suite)

Credentials (documented path for the simulator and other publishers):
  store/keys/mqtt/credentials.json  = {"<user>": "<AES-256-GCM token>"}, each value encrypted with
  karna_security.fieldcrypto.FieldCrypto.from_dir(store/keys) using field name "mqtt:<user>".
  Read one with:  from scripts.mqtt_users import credential;  credential("gw-MH")
  or:             FieldCrypto.from_dir(keys_dir).decrypt(json[user], f"mqtt:{user}")
Broker files: store/mosquitto/passwd (PBKDF2-SHA512 via mosquitto_passwd -U) and store/mosquitto/acl.
Existing credentials are kept; re-running adds new users only. Reload: scripts\\infra.ps1 restart mosquitto.

Run: .venv\\Scripts\\python -I scripts\\mqtt_users.py [--devices fleet.csv]
"""
from __future__ import annotations

import argparse
import csv
import json
import os
import re
import secrets
import subprocess
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
MQ = ROOT / "store" / "mosquitto"
PASSWD = ROOT / "infra" / "mosquitto" / "mosquitto_passwd.exe"
SAFE = re.compile(r"^[A-Za-z0-9_.\-]{1,64}$")
TEST_DEVICE = ("karna-test-device", "TEST", "TEST", "test")
ISLAND_REGION = "IN"


def keys_dir() -> Path:
    return Path(os.environ.get("KARNA_KEYS_DIR", ROOT / "store" / "keys"))


def cred_path() -> Path:
    return keys_dir() / "mqtt" / "credentials.json"


def _crypto():
    from karna_security.fieldcrypto import FieldCrypto
    return FieldCrypto.from_dir(keys_dir())


def load_credentials() -> dict[str, str]:
    p = cred_path()
    legacy = MQ / "credentials.json"            # earlier location; migrated on the next provision()
    if not p.exists() and legacy.exists():
        p = legacy
    if not p.exists():
        return {}
    fc = _crypto()
    return {u: fc.decrypt(v, f"mqtt:{u}") for u, v in json.loads(p.read_text()).items()}


def credential(user: str) -> str:
    return load_credentials()[user]


def areas_from_lake() -> list[tuple[str, str]]:
    """(region, area) for every SLDC control area, from the real hierarchy (never hand-listed)."""
    from karna_common.lake import LakeReader, Query
    rows = LakeReader().public("ref__sldc", Query(columns=["code", "rldc"], order_by="code", limit=None))
    return [((r["rldc"] or "").removesuffix("LDC") or ISLAND_REGION, r["code"]) for r in rows]


def regions_from_lake() -> list[str]:
    from karna_common.lake import LakeReader, Query
    return [r["region"] for r in LakeReader().public("ref__rldc", Query(columns=["region"], order_by="region"))]


def provision(devices: list[tuple[str, str, str, str]], areas: list[tuple[str, str]] | None = None,
              regions: list[str] | None = None) -> dict[str, int]:
    areas = areas_from_lake() if areas is None else areas
    regions = regions_from_lake() if regions is None else regions
    MQ.mkdir(parents=True, exist_ok=True)
    cred_path().parent.mkdir(parents=True, exist_ok=True)
    fc = _crypto()
    creds = load_credentials()

    rules: dict[str, list[str]] = {"ingest": ["read karna/#"]}
    rules["gw-NLDC"] = ["write karna/IN/NLDC/#"]
    for reg in regions:
        rules[f"gw-RLDC_{reg}"] = [f"write karna/{reg}/RLDC_{reg}/#"]
    for reg, area in areas:
        rules[f"gw-{area}"] = [f"write karna/{reg}/{area}/#"]
    for dev, region, area, cls in [TEST_DEVICE, *devices]:
        rules[dev] = [f"readwrite karna/{region}/{area}/{cls}/{dev}/#"]
    for u, rs in rules.items():
        if not SAFE.match(u) or any(not all(SAFE.match(p) or p in "#+" for p in r.split(" ", 1)[1].split("/")) for r in rs):
            raise ValueError(f"unsafe identifier in {u!r}: {rs}")
        creds.setdefault(u, secrets.token_urlsafe(32))

    tmp = cred_path().with_suffix(".tmp")
    tmp.write_text(json.dumps({u: fc.encrypt(p, f"mqtt:{u}") for u, p in sorted(creds.items())}, indent=1))
    os.replace(tmp, cred_path())
    (MQ / "credentials.json").unlink(missing_ok=True)

    plain = MQ / "passwd"
    plain.write_text("".join(f"{u}:{p}\n" for u, p in sorted(creds.items())), encoding="ascii")
    r = subprocess.run([str(PASSWD), "-U", str(plain)], capture_output=True, text=True)
    if r.returncode:
        plain.unlink(missing_ok=True)
        raise RuntimeError(f"mosquitto_passwd -U failed: {r.stderr}")
    acl = ["# GENERATED by scripts/mqtt_users.py: least-privilege topic isolation per publisher"]
    for u in sorted(rules):
        acl += [f"user {u}", *[f"topic {r}" for r in rules[u]], ""]
    (MQ / "acl").write_text("\n".join(acl), encoding="ascii")
    return {"users": len(rules), "gateways": len([u for u in rules if u.startswith("gw-")]),
            "areas": len(areas), "devices": len(devices) + 1}


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--devices", type=Path, help="CSV with device_id,region,area,class")
    a = ap.parse_args()
    devs: list[tuple[str, str, str, str]] = []
    if a.devices:
        with open(a.devices, newline="", encoding="utf-8") as f:
            for row in csv.DictReader(f):
                devs.append((row["device_id"], row["region"], row["area"], row["class"]))
    print(json.dumps(provision(devs)))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
