"""Seed the demo C-CMP contacts (config/ccmp_demo.yaml) through the incidents API, so CERT-In reports carry a
point of contact. Names are synthetic (fleet_spec synthetic_names), phones generated, emails on a .example domain;
the organisation and address are the reporting entity's (ref__nldc). Each PUT is audited and the phone is encrypted.

Usage (stack running): .venv/Scripts/python tools/ops/seed_ccmp.py
"""
import hashlib
import sys
from pathlib import Path

import duckdb
import yaml

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "tools" / "demo"))
from client import Session  # noqa: E402


def main() -> int:
    cfg = yaml.safe_load((ROOT / "config" / "ccmp_demo.yaml").read_text(encoding="utf-8"))
    names = yaml.safe_load((ROOT / "config" / "fleet_spec.yaml").read_text(encoding="utf-8"))["synthetic_names"]
    con = duckdb.connect(str(ROOT / "store" / "karna.duckdb"), read_only=True)
    org, addr = con.execute("SELECT org, address FROM ref__nldc").fetchone()
    s = Session("nldc.admin", step_up=True)
    for role, r in cfg["roles"].items():
        h = int(hashlib.sha256(role.encode()).hexdigest(), 16)
        name = f"{names['first'][h % len(names['first'])]} {names['last'][(h // 97) % len(names['last'])]}"
        phone = f"+91 9{h % 10**9:09d}"
        body = {"name": name, "designation": r["designation"], "organisation": org, "address": addr,
                "email": f"{r['email']}@{cfg['email_domain']}", "phone": phone, "synthetic": True}
        res = s.c.put(f"{s.base}/incidents/ccmp/contacts/{role}", json=body, headers=s.h)
        print(role, res.status_code, name if res.status_code == 200 else res.text[:200])
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
