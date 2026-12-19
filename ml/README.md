# karna-ml

Trainers, artefacts, registry and in-process serving for Karna's models M1–M36.
Python runs only through the root venv (`.venv\Scripts\python`). The package is installed editable by
`karna.py install` (or `uv pip install -e ml`).

## Commands
```
.venv\Scripts\python -m karna_ml list                 # registry: status, gate pass/fail, headline metrics
.venv\Scripts\python -m karna_ml train M34            # one model (one job at a time: RAM rule, peak RSS <= 4 GB)
.venv\Scripts\python -m karna_ml train all            # every model, sequentially
.venv\Scripts\python -m karna_ml eval                 # re-check every gate from metrics.json + SHA256SUMS; exit 1 on a failing trained model
.venv\Scripts\python -I tools\data\process\grid\grid_event_features.py   # M34 features -> data/processed/ml/grid_events
.venv\Scripts\python -m pytest ml\tests -q            # parser golden cases, leakage, artefact smoke, gate assertions
```

## Layout
```
ml/src/karna_ml/
  core.py            ModelSpec, Gate, LightGBM helpers, metrics, SHAP, finish() -> metrics.json + registry
  tabular.py         generic supervised experts (sources, canonical aggregation, TabularPredictor)
  lake.py            read-only DuckDB over store/karna.duckdb views (view SQL copied into memory; 2 GB limit)
  artefacts.py       artefact layout, SHA256SUMS, registry.json
  serve.py           load(name), CyberBrain
  grid_events/       M34 element parser, cause rules, asset linker, history features (shared with the lake build)
  models/            m34_grid_events, m35_campaign, experts, anomaly, grid_models, m36_cyber, pending
ml/artefacts/<M>/<version>/   model files + features.json + metrics.json + shap_summary.json + SHA256SUMS
ml/artefacts/registry.json    name, version, status, metrics, gates (pass/fail), provenance chip, datasets (licence/citation), created_at
ml/features/common_flow.yaml  M36-U common flow schema;  class_to_technique.yaml  canonical/fine class -> ATT&CK
```

## Serving API (stable; used by risk-ml and sentinel)
```python
from karna_ml import serve

serve.available()                    # {"M1": "trained", "M17": "pending_simulator", ...}
m = serve.load("M27")                # cached per process; verifies SHA256SUMS; raises serve.ModelUnavailable if pending/tampered
m.predict_proba(df)                  # tabular experts: DataFrame over the model's classes (source=... for multi-source models)
m.canonical_proba(df, source=None)   # cyber experts: DataFrame over the 13 canonical classes
m.explain(df)                        # top SHAP factors per row
```
Model-specific helpers:

| Model | Call | Returns |
|---|---|---|
| M34 | `match(trip: dict, k=5)` | `{precedents[...], p_escalation, mw_p50, mw_p90, p_natural, why, model, version}`. `trip` keys: `elements`, `details`, `region`, `state`, `start_ts`, optional `antecedent_load_mw`, `wx_*` |
| M34 | `recurrence_scores(horizon="30d"\|"7d", top=50, scope=None)` | ranked substations (`substation_id, region, state, voltage_kv, p, sub_n30, sub_n365, ...`) |
| M34 | `precedents(df, k)`, `predict_proba(df)`, `mw_quantiles(df)`, `p_natural(df)` | precedent lists; P(escalation); MW P50/P90; natural-likelihood p-value |
| M35 | `match(techniques: list[str], top=3)` | campaigns with `probability` (uncalibrated in v1: `calibrated: false`), matched steps, `next_techniques` (+ D3FEND), assets, CIAD, intel |
| M15 | `forecast_national(hours=48)` | DataFrame `ts, p10, p50, p90` (MW) from the latest lake data |
| M33 | `latest(top=50, scope=None, threshold=None)` | substations ranked by P(equipment failure within 30 d) |
| M17 | `load("M17")` | raises `ModelUnavailable` until the simulator writes campaign runs (trainer: `models/pending.py`) |

### CyberBrain (sentinel)
```python
brain = serve.CyberBrain()           # loads M36 (universal, fusion, novelty, technique map); experts load lazily per surface
r = brain.score("iec104", {...native columns of that surface...})   # dict for one event, list for a DataFrame
# r = {surface, canonical_class ("novel_attack" when novelty fires), fused_class, fine_class, confidence,
#      techniques [{id, name, original, domain}], killchain_stage, novelty, novel_attack,
#      expert_votes [{model, source, class, fine_class, p, p_attack}], shap_top [{model, feature, value, shap, class}],
#      model_versions}
brain.surfaces()                     # surface -> expert / flow mapping
```
Surfaces are dataset keys (`iec104_cic`, `iec104_apdu`, `dnp3_cic`, `msu`, `edge_iiot`, `ton_iot`, `x_iiotid`, `wustl_iiot`,
`ciciot2023`, `iot23`, `mqttset`, `nbaiot`, `diad`, `wustl_ehms`, `ecu_ioht`, `nidd_5g`, `ciciov_windows`, `car_hacking`, `veremi`,
`csic2010`, `cicids2017_web`, `cicddos2019`, `urls`, `beth`, `batadal`, `hai`, `swat`, `wadi`, `sgcc`, `lcl_patterns`, `dlms`,
`cloudtrail`) or aliases (`iec104`, `dnp3`, `iot`, `iiot`, `mqtt`, `iomt`, `telecom`, `can`, `v2x`, `http`, `http_flow`, `ddos`, `url`,
`host`, `water`, `water_process`, `ami_meter`, `cloud_api`, `device_baseline`). Features are the surface's native lake columns;
flow surfaces also accept the common flow schema directly. Time-series surfaces (`hai`, `swat`, `wadi`, `batadal`) should be
passed as ordered batches (the residual score is smoothed and detrended over past samples).

Resident memory: M36 boosters + novelty forests + experts loaded on demand (LightGBM text models are a few MB each).

## Rules that the code enforces
- Train on `split='train'`, evaluate on `test`; `replay` rows are only used by the M36 replay suite. Caps are class-stratified and
  deterministic (hash of `row_hash`). Tests assert no `row_hash` overlap between splits.
- Identifier and capture-artefact columns are excluded (ports chosen by the OS, flow ids, sequence numbers, checksums, record
  offsets, scenario ids, TTL/hop counts that encode the testbed path).
- Thresholds of unsupervised models come from training data only; every metric is computed once on the test split.
- M34 uses a time split (train < 2024-07, val 2024-07..2025-06, test 2025-07..2026-09) and history features that only see earlier events.
