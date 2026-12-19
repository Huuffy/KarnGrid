<div align="center">

![header](https://capsule-render.vercel.app/api?type=waving&color=0:0B0B0B,100:D4A017&height=200&section=header&text=KarnGrid&fontSize=72&fontColor=fff&animation=fadeIn&fontAlignY=38&desc=Cyber-Risk%20Command%20Centre%20for%20India's%20Power%20Grid&descAlignY=60&descAlign=50)

<a href="https://git.io/typing-svg"><img src="https://readme-typing-svg.demolab.com?font=Fira+Code&weight=600&size=22&pause=1000&color=D4A017&center=true&vCenter=true&width=820&lines=NLDC+%E2%86%92+RLDC+%E2%86%92+SLDC+%E2%86%92+substation+%E2%86%92+device;206k+devices+on+real+grid+and+city+sites;Detect%2C+explain+and+isolate+cyber+attacks;CERT-In+6-hour+report+in+one+click" alt="Typing SVG" /></a>

<br/>

![Python](https://img.shields.io/badge/Python-3.13-3776AB?style=for-the-badge&logo=python&logoColor=white)
![FastAPI](https://img.shields.io/badge/FastAPI-Microservices-009688?style=for-the-badge&logo=fastapi&logoColor=white)
![Expo](https://img.shields.io/badge/Expo-SDK_58-000020?style=for-the-badge&logo=expo&logoColor=white)
![React Native](https://img.shields.io/badge/React_Native-0.88-61DAFB?style=for-the-badge&logo=react&logoColor=black)
![TypeScript](https://img.shields.io/badge/TypeScript-6-3178C6?style=for-the-badge&logo=typescript&logoColor=white)
![DuckDB](https://img.shields.io/badge/DuckDB-Data_Lake-FFF000?style=for-the-badge&logo=duckdb&logoColor=black)
![NATS](https://img.shields.io/badge/NATS-JetStream-27AAE1?style=for-the-badge&logo=natsdotio&logoColor=white)
![MapLibre](https://img.shields.io/badge/MapLibre_GL-5-396CB2?style=for-the-badge&logo=maplibre&logoColor=white)
![LightGBM](https://img.shields.io/badge/LightGBM_+_SHAP-ML-F7931E?style=for-the-badge&logo=scikitlearn&logoColor=white)
![Hyperledger](https://img.shields.io/badge/Hyperledger_Besu-QBFT-2F3134?style=for-the-badge&logo=hyperledger&logoColor=white)

</div>

---

## What Is KarnGrid?

India's power grid is run as a hierarchy: the **National Load Despatch Centre** at the top, **5 regional centres** (NR, WR, SR, ER, NER) below it, then **state control areas**, the transmission and distribution companies, their substations, and finally the field devices: RTUs, relays, meters, transformer monitors. The smart city sits on top of that grid: traffic signals, water SCADA, smart meters and municipal portals all go dark when a feeder trips.

**KarnGrid (product name Karñ) is a command centre for that whole stack.** It shows health and cyber risk with red / amber / green status at every level, from all of India down to one device. It catches attacks, explains them in plain words, tells the operator who to call, isolates the device with two-person approval, and drafts the CERT-In incident report before the 6-hour clock runs out.

| | |
|---|---|
| **National admins** | See all of India: every region, state, owner and device, with status rolled up the hierarchy. |
| **Regional / state operators** | See only their own scope. Scope is enforced on the server in every service, not just hidden in the UI. Out-of-scope objects return 404. |
| **SOC analysts** | Get one triage queue where attacks are grouped into campaigns and failures into clusters, with explanations, attack paths and blast radius. |
| **Field teams** | Get a "team to contact" for every critical device, built from the DISCOM circle → division → sub-division → section structure. |

### At a glance

| | |
|---|---|
| Hierarchy | NLDC → 5 RLDCs → SLDC state control areas → owner (PGCIL / STU / DISCOM) → substation → device |
| Fleet | **206k** devices (35.6k live-reporting) placed on real OSM substations and city sites |
| Real sites | **3,388** substations + **50,608** ITS, water and municipal sites from OpenStreetMap |
| Grid history | **8,321** real Grid-India disturbance records learned by the event-memory model |
| City domains | Traffic systems (ITS) · Water SCADA · Smart-grid AMI · Municipal cloud portals |
| Attack scenarios | **18** replayable scenarios (botnets, RTU takeover, firmware implants, PLC tampering, ransomware…) |
| Services | **19** FastAPI microservices behind one gateway, plus a device simulator |
| Platforms | Web · Android · iOS from one Expo codebase |
| Map | Survey-of-India compliant boundary (J&K and Ladakh shown in full) |

---

## Screenshots

<div align="center">

| Command: what needs a decision now | State drill-down: Gujarat |
|---|---|
| ![Command](screenshots/command.png) | ![Grid state](screenshots/grid-state.png) |

| Respond: campaigns, clusters, isolation | Attack paths and blast radius |
|---|---|
| ![Respond](screenshots/respond.png) | ![Attack paths](screenshots/attack-paths.png) |

| CERT-In incident report |
|---|
| ![CERT-In](screenshots/certin.png) |

</div>

---

## Features

### 🗺️ Hierarchical monitoring

- **Drill down the real grid** from national to regional, state, owner, substation and device, on one layout at every level.
- **RAG roll-up**: voltage against the CEA Grid Standards 2010 bands, frequency against the IEGC 49.90–50.05 Hz band. Every threshold lives in `config/thresholds.toml`.
- **Live telemetry** over HMAC-signed MQTT envelopes, with per-device keys, replay protection and a quarantine gate.
- **Map**: substations, feeders and city sites on MapLibre, with connection links across the grid and the four city domains.

### 🚨 Alerts and triage

- **Rules engine**: threshold-with-duration, rate-of-change, stale, flatline, event-memory and ML anomaly rules.
- **Grouped queue**: attacks become campaigns and failures become clusters, so you decide once for the whole group.
- **SLA tracking, maintenance suppression, site correlation** and one-tap crew dispatch.
- **Maintenance timeline**: Gantt, calendar and predictive work orders.

### 🛡️ Cyber detection: Sentinel

- **Rules plus ML**: signature rules, supervised experts and a unified attack model trained on public ICS / IoT intrusion datasets.
- **Attack stories** along the kill chain, mapped to MITRE ATT&CK for ICS.
- **Cyber vs natural**: the grid event-memory model tells a cyber-caused trip from a weather or equipment fault (AUROC 0.86).
- **Decoys and honeytokens**: low-interaction Modbus / IEC-104 decoys that alert on the first touch.
- **Threat intel**: CISA ICS advisories, KEV and CERT-In feeds matched against your own fleet.

### 🎯 Risk and attack paths

- **Attack graph**: k-shortest paths from the internet or a vendor VPN to the crown jewels (control centres, PLCs, AMI head-ends).
- **What-if**: patch, segment, rotate credentials or isolate, and see how much fleet risk drops before you change anything.
- **Blast radius**: which essential sites lose power, and for how long, given their backup hours.
- **SHAP explanations** for every risk score, in plain language.

### 🔌 Isolation and response

- **Four isolation levels**, previewed with route, impact, substitutes and cost.
- **Two-person rule** for critical devices: a second operator must approve.
- **Released by the field team's site report** (or an administrator), never on a timer.
- **Red / Blue / Judge loop** on the digital twin: replay real attacks, score the defence, report the gaps.

### 📋 CERT-In compliance

- **6-hour incident report**: the 2023 CERT-In form, pre-filled from incident data, with the operator filling in only what the system can't know. Exports to PDF.
- **50 CERT-In controls** evaluated continuously, with ATT&CK-for-ICS coverage and an ASVS self-assessment.
- **Playbooks** for every CERT-In incident category.

### 🔐 Security by design

- **Argon2id** passwords, **EdDSA JWTs** with JWKS rotation, **TOTP** MFA and RFC 9470 step-up for sensitive actions.
- **Every route** declares a permission (`config/rbac.toml`) and a test fails if one doesn't.
- **Service-to-service** calls are signed with per-service Ed25519 keys.
- **Append-only, hash-chained audit log**, with checkpoints anchored on a 4-node **Hyperledger Besu QBFT** network.
- **AES-GCM field encryption** for crew PII.

---

## Architecture

```
                 ┌──────────────────────── Expo app (web · Android · iOS) ─────────────────────────┐
                 │  Command · Grid hierarchy · Respond · Attack paths · CERT-In · Compliance · ...  │
                 └───────────────────────────────────────┬──────────────────────────────────────────┘
                                                         │  /api/<service>/...
                                              ┌──────────▼──────────┐
                                              │  Gateway  (Caddy /  │
                                              │  dev gateway :8000) │
                                              └──────────┬──────────┘
   ┌──────────┬──────────┬──────────┬──────────┬─────────┼─────────┬──────────┬──────────┬──────────┐
 identity   assets    ingest    alerts   incidents   sentinel  risk_ml   cyber   compliance   ...19
   │          │          │          │          │          │         │         │          │
   └──────────┴────┬─────┴──────────┴──────────┴────┬─────┴─────────┴─────────┴──────────┘
                   │                                │
         ┌─────────▼─────────┐            ┌─────────▼─────────┐        ┌───────────────────┐
         │ DuckDB data lake  │            │  NATS JetStream   │        │  Besu QBFT ledger │
         │ (scoped reader)   │            │  (outbox + relay) │        │  (audit anchors)  │
         └───────────────────┘            └───────────────────┘        └───────────────────┘
                   ▲
         ┌─────────┴─────────┐
         │ Simulator: fleet  │──── MQTT (TLS, per-device HMAC) ────▶ ingest
         │ + attack replays  │
         └───────────────────┘
```

| Service | Port | Responsibility |
|---|---|---|
| gateway | 8000 | Single entry point, CSRF, routing |
| identity | 8001 | Login, MFA, sessions, JWKS, demo accounts |
| assets | 8002 | Hierarchy, RAG roll-up, asset register, map layers |
| ingest | 8003 | Verified device telemetry into the lake and the bus |
| alerts | 8004 | Rules engine, triage queue, SLA, dispatch |
| incidents | 8005 | Incident lifecycle, CERT-In clocks and reports, isolation |
| maintenance | 8006 | Work orders, Gantt, maintenance windows |
| cyber | 8007 | Vulnerabilities, KEV exposure, posture |
| risk_ml | 8008 | Risk scores, SHAP, attack paths, forecasts, diversion |
| compliance | 8009 | CERT-In controls, ATT&CK coverage, ASVS |
| realtime | 8010 | WebSocket fan-out |
| ledger | 8011 | Hash anchoring on Besu |
| connectors | 8012 | Scheduled public-data connectors |
| devsecops | 8013 | Code and dependency scanning (SARIF) |
| intel | 8014 | Threat news, relevance, daily digest |
| decoy | 8015 | Protocol decoys and honeytokens |
| store | 8016 | Sole writer of live lake tables |
| sentinel | 8017 | Cyber alert centre: detection, stories, escalation |
| judge | 8018 | Red / Blue / Judge validation loop |

---

## Tech Stack

| Layer | Technology |
|---|---|
| Frontend | Expo SDK 58, React Native 0.88, Expo Router, TypeScript, Unistyles, Zustand, TanStack Query |
| Maps and charts | MapLibre GL / MapLibre React Native, ECharts |
| Backend | Python 3.13, FastAPI, Pydantic, uvicorn (app factories) |
| Data | DuckDB lake over Parquet, SQLite (WAL) for transactional state, Qdrant for semantic search |
| Messaging | NATS JetStream (transactional outbox), Mosquitto MQTT over TLS |
| ML | LightGBM, XGBoost, scikit-learn, SHAP, RapidFuzz, PyTorch (training only) |
| Ledger | Hyperledger Besu QBFT (4 validators), Solidity contracts, web3.py |
| Routing | GraphHopper (crew routing on the India road network) |
| Infra | Native Windows services, no Docker. Caddy with mkcert TLS for the edge |

---

## Project Structure

```
├── karna.py              # CLI: install · seed · start · stop · status · attack · ledger
├── frontend/             # Expo app (routes in src/app/, features in src/features/)
├── services/             # 19 FastAPI microservices, one package each
├── libs/
│   ├── security/         # Argon2id, EdDSA JWT + JWKS, TOTP, HMAC telemetry, AES-GCM, hash chain
│   ├── common/           # settings, require(), scoped LakeReader, OLTP, audit log, event bus
│   ├── contracts/        # shared Pydantic DTOs and event schemas
│   └── testing/          # token factory, route-guard assertions
├── ml/                   # model trainers, registry and in-process serving
├── simulator/            # synthetic fleet runtime and attack-scenario replays
├── ledger/               # Solidity contracts for the Besu network
├── config/               # every threshold, policy, rule and scenario (nothing hard-coded)
├── tools/data/           # pipelines that build the lake from public sources
├── data/seed/            # curated seeds: SLDCs, DISCOMs, hierarchy, CERT-In controls
└── scripts/              # native infra install / start, certs, Besu network
```

---

## Getting Started

### Prerequisites

- Windows 10/11, **Python 3.13** with [uv](https://github.com/astral-sh/uv), **Node.js 20+**
- Native infrastructure (NATS, Mosquitto, Qdrant, Caddy, Besu, GraphHopper), downloaded and pinned by `scripts/install-infra.ps1`

### Setup

```powershell
# 1. Python environment and editable installs of every lib and service
py -3.13 -m venv .venv
.venv\Scripts\python karna.py install

# 2. Native infrastructure (one time)
powershell -File scripts\install-infra.ps1

# 3. Build the data lake from public sources (see tools/data/)
.venv\Scripts\python tools\data\build_store.py

# 4. Demo accounts from the real hierarchy (re-run to reset the demo)
.venv\Scripts\python karna.py seed

# 5. Start everything
.venv\Scripts\python karna.py infra start
.venv\Scripts\python karna.py start
.venv\Scripts\python karna.py status
```

### Run the app

```powershell
cd frontend
npm install
npx expo start --web --port 8081
```

Open **http://localhost:8081** and pick a demo account (national, regional or state) on the sign-in screen.

### Replay an attack

```powershell
.venv\Scripts\python karna.py attack run T2    # water PLC tampering, explained step by step
```

### Configuration

Create a `.env` in the project root (it is git-ignored):

| Variable | Purpose |
|---|---|
| `KARNA_ENV` | `dev` / `test` / `prod`. Demo accounts refuse to boot in `prod` |
| `BEDROCK_API_KEY` · `BEDROCK_REGION` · `BEDROCK_MODEL_ID` | Optional: the LLM response briefing, one cached call per incident |

---

## Data Sources

All data is public or synthetic. **No real people, phone numbers or crews**: every contact is generated.

- **Grid-India / POSOCO**: daily power-supply reports, frequency profiles, grid disturbance reports
- **CEA**: substation lists, grid standards, cyber-security regulations
- **OpenStreetMap**: substations, lines and city sites (traffic, water, municipal)
- **CERT-In**: advisories, the incident reporting form, smart-city guidelines
- **CISA**: ICS advisories and the Known Exploited Vulnerabilities catalogue
- **MITRE**: ATT&CK for ICS and D3FEND
- **Public intrusion datasets**: CICIoT2023, Edge-IIoTset, TON_IoT and others for model training
- **Open-Meteo**: historical weather for load and fault correlation

---

## Roadmap

- [x] Hierarchical grid dashboard with RAG roll-up and scoped access
- [x] Alert triage, maintenance timeline and team to contact
- [x] Cyber detection, attack stories, attack paths and blast radius
- [x] Isolation with two-person approval and field release
- [x] CERT-In 6-hour report and compliance controls
- [x] Hash-chained audit log anchored on a Besu ledger
- [x] 48-hour load forecast and power-diversion recommendations
- [ ] Customer-support module
- [ ] Linux deployment

---

<div align="center">

**Built by [Huuffy](https://github.com/Huuffy)**

![footer](https://capsule-render.vercel.app/api?type=waving&color=0:D4A017,100:0B0B0B&height=120&section=footer)

</div>
