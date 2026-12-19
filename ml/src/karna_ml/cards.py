"""Model cards: docs/model_cards/<M>.md generated from the registry, metrics.json, the spec and each dataset's
_manifest.json (licence, citation). Limitations are written per model in LIMITATIONS (human-authored)."""
from __future__ import annotations

import json

from . import artefacts as A
from .models import MODELS
from .paths import MODEL_CARDS

LIMITATIONS: dict[str, list[str]] = {
    "M1": ["CICFlowMeter flow statistics cannot see the IEC-104 ASDU type, so single commands, set-points, resets and reads (and their DoS variants) "
           "look alike; the fused flow+APDU model adds COT/type-id process-information counts but the per-command type id is not in either view.",
           "Normal traffic is separated perfectly; the shortfall is between attack families."],
    "M3": ["Edge-IIoTset, CICIoT2023 and TON_IoT carry no timestamps, so their provided splits are random within class.",
           "Rare classes (CICIoT2023 web attacks: tens of test rows) dominate the macro-F1 shortfall; attack-vs-normal F1 >= 0.97 on every source.",
           "CIC-IoT-DIAD is never trained on; it is the out-of-distribution set for M36-U leave-one-dataset-out."],
    "M4": ["An earlier run scored 1.0 because the `scenario` id column was a feature (a label leak); it is excluded. Splits are by scenario file, "
           "so the model must generalise to unseen scenarios, which is much harder than the random-row splits behind published ~0.9-0.95 results."],
    "M6": ["The lake split is by time inside Combined.csv; test UDP floods differ from training floods (packet size, rate), so the model under-detects them. "
           "An `offset` (record position) column and TTL/hop counts (testbed path) were removed as capture artefacts."],
    "M13": ["Colombian (Cauca) distribution transformers; Indian DT attributes are mapped where possible. `year` is excluded."],
    "M14": ["LLL and LLLG faults are physically near-indistinguishable from phase currents/voltages alone (zero-sequence current is ~0 for a "
            "balanced fault), which caps accuracy."],
    "M16": ["The lake's CVE table carries CVSS for only ~5% of CVEs and the NVD v3 score only for KEV entries (a label leak, removed). "
            "Today's EPSS is computed after many of these CVEs were exploited, so EPSS variants are reported as look-ahead references only."],
    "M17": ["Labels come from simulator campaigns (synthetic, disclosed); pending until the simulator writes runs."],
    "M10": ["Trains on simulator telemetry (synthetic, disclosed)."], "M20": ["Trains on SUMO runs (synthetic, disclosed)."],
    "M23": ["Trains on synthetic HES command logs (disclosed)."],
    "M24": ["Only 8 real DLMS sessions exist; the policy gate is checked on template-derived (synthetic) sessions."],
    "M26": ["CIC-DDoS2019 test day contains reflection families whose flows are near-identical (portmap/netbios/LDAP/UDP-lag); "
            "attack-vs-normal is reliable, family-level macro-F1 is not."],
    "M28": ["Neither CloudTrail set has per-event labels; the AUROC gate is not claimed. The proxy AUROC mixes attack signal with account shift."],
    "M34": ["Cause classes are weak labels from versioned keyword rules on the same text the precedent index embeds; a 200-event blind "
            "hand-check measures their agreement. Asset links are inferred by fuzzy name matching within region.",
            "The escalation head uses antecedent text flags (area fed radially, prior outage) as a proxy for topology knowledge; an ablation without them is reported.",
            "Recurrence uses realised monthly/weekly state weather as a stand-in for the forecast the live system will use.",
            "p_natural cannot be gated until the simulator injects cyber-induced trips (D5/D10)."],
    "M35": ["v1 is uncalibrated: the probability link is a default logistic until simulator scenario runs exist. Step order inside an entry "
            "comes from the ATT&CK tactic order (relationships carry no per-step timestamps)."],
    "M36": ["Experts were trained with every family; the withheld-family test exercises M36-U + novelty only.",
            "Context features (asset class, Purdue level, exposure, KEV/EPSS, intel hits) are not present in the replayed datasets; the fusion "
            "learns from expert/M36-U votes and the surface, and accepts context at serve time only through the expert votes."],
    "M18": ["SGCC labels are utility-provided (theft yes/no per consumer); LCL theft patterns are synthetic (disclosed)."],
    "M21": ["Thresholds come from training (normal) data only; HAI/SWaT/WADI test captures differ from training captures (plant drift)."],
}


def _fmt(v):
    if isinstance(v, float):
        return f"{v:.4f}"
    return "–" if v is None else str(v)


def card(name: str, e: dict) -> str:
    spec = MODELS.get(name)
    d = A.ARTEFACTS.parent.parent / e["artefact_dir"] if e.get("artefact_dir") else None
    m = A.read_json(d / "metrics.json") if d and (d / "metrics.json").exists() else {}
    lines = [f"# {name}: {e['title']}", "",
             f"- **Status:** {e['status']} · **version** {e['version']} · **created** {e.get('created_at')}",
             f"- **Algorithm:** {e.get('algorithm')}",
             f"- **Provenance chip:** {e.get('provenance_chip')}",
             f"- **Split:** {e.get('split') or 'dataset-provided train/test (by capture or time)'}",
             f"- **Artefact:** `{e.get('artefact_dir')}` (SHA256SUMS verified on load)", "",
             "## Gates (plan) vs measured", "", "| Metric | Target | Measured | Pass |", "|---|---|---|---|"]
    for g in e.get("gates", []):
        lines.append(f"| {g['desc'] or g['metric']} (`{g['metric']}`) | {g['op']} {_fmt(g['target'])} | {_fmt(g['value'])} | "
                     f"{'PASS' if g['pass'] else ('FAIL' if g['pass'] is False else 'pending')} |")
    lines += ["", "## Data", "", "| Dataset | Provenance | Licence | Citation | Rows |", "|---|---|---|---|---|"]
    for ds in e.get("datasets", []):
        lic = ds.get("licence")
        cit = ds.get("citation")
        lines.append(f"| `{ds['dataset']}` | {ds.get('prov')} | {'; '.join(lic) if isinstance(lic, list) else lic} | "
                     f"{'; '.join(cit) if isinstance(cit, list) else cit} | {ds.get('rows_out')} |")
    lines += ["", "## Key metrics", "", "```json", json.dumps({k: v for k, v in m.items() if k not in ("gates",)}, indent=1, default=str)[:6000], "```", ""]
    lim = LIMITATIONS.get(name, [])
    if e.get("notes"):
        lim = [e["notes"]] + lim
    if lim:
        lines += ["## Limitations and disclosures", ""] + [f"- {x}" for x in lim] + [""]
    if e.get("provenance_chip") == "synthetic":
        lines += ["**Synthetic-label disclosure:** this model's labels/training data are generated by the Karna simulator.", ""]
    lines += ["Licences: several sources are non-commercial (CC BY-NC-SA, CIC terms, HCRL, iTrust); fine for research use, to be swapped "
              "or relicensed for commercial use.", ""]
    return "\n".join(lines)


def write_all() -> list[str]:
    MODEL_CARDS.mkdir(parents=True, exist_ok=True)
    out = []
    for name, e in A.load_registry()["models"].items():
        (MODEL_CARDS / f"{name}.md").write_text(card(name, e), encoding="utf-8")
        out.append(name)
    return out
