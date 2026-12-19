"""Event subjects and payload schemas shared by every service.

Every event is an `Envelope` with a typed `data` payload. Subjects are hierarchical; streams group them.
Consumers must be idempotent on `Envelope.id`.
"""
from __future__ import annotations

import uuid
from datetime import datetime, timezone
from typing import Any, Literal

from pydantic import BaseModel, Field

STREAMS: dict[str, list[str]] = {
    "TELEMETRY": ["tel.>"],
    "SECURITY": ["sec.>"],
    "ALERTS": ["alert.>"],
    "INCIDENTS": ["incident.>"],
    "RISK": ["risk.>", "forecast.>"],
    "ASSETS": ["asset.>", "device.>", "firmware.>"],
    "LEDGER": ["ledger.>"],
    "AUDIT": ["audit.>"],
    "CYBER": ["cyber.>", "decoy.>", "waf.>", "cloud.>", "intel.>", "devsecops.>"],
    "TASKS": ["task.>"],
    "SIM": ["sim.>"],
    "CONNECTORS": ["connector.>"],
}


def stream_for(subject: str) -> str:
    for name, subs in STREAMS.items():
        for s in subs:
            if subject.startswith(s[:-1]):
                return name
    raise ValueError(f"no stream for subject {subject!r}")


class Envelope(BaseModel):
    id: str = Field(default_factory=lambda: uuid.uuid4().hex)
    subject: str
    source: str                      # producing service
    ts: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))
    region: str | None = None        # scope for realtime fan-out filtering
    sldc_code: str | None = None
    data: dict[str, Any]


# ---------------- payloads (documented contracts; producers validate before publish) ----------------
class TelemetryState(BaseModel):     # tel.state.<device>
    device_id: str
    ts: datetime
    metrics: dict[str, float]
    rag: Literal["green", "amber", "red", "grey"] = "grey"


class SecFlow(BaseModel):            # sec.flow.<surface>
    device_id: str
    ts: datetime
    surface: str                     # iec104|dnp3|iot|iomt|5g|can|v2x|water|dlms|http|ddos|url|cloud|host
    features: dict[str, Any]
    source_dataset: str | None = None
    truth_label: str | None = None   # only on simulator replays; detectors must never read it


class SecEvent(BaseModel):           # sec.event.<kind>
    device_id: str | None
    ts: datetime
    kind: str                        # hmac_reject|replay|quarantine|auth_fail|default_creds|firmware_mismatch|...
    details: dict[str, Any] = {}


class AlertEvent(BaseModel):         # alert.opened / alert.updated
    alert_id: str
    rule: str
    kind: str                        # threshold|rate|stale|quality|ml|recurrence|precedent|...
    severity: Literal["info", "low", "medium", "high", "critical"]
    state: str
    device_id: str | None = None
    site_id: str | None = None
    title: str
    techniques: list[str] = []
    evidence: dict[str, Any] = {}


class CyberAlertEvent(BaseModel):    # cyber.alert.opened / updated
    alert_id: str
    story_id: str | None
    priority: Literal["P1", "P2", "P3", "P4"]
    canonical_class: str
    confidence: float
    techniques: list[str]
    device_id: str | None
    title: str
    state: str


class IncidentEvent(BaseModel):      # incident.opened|updated|clock.warn|closed
    incident_id: str
    category: int | None
    state: str
    title: str
    certin_due_at: datetime | None = None


class RiskUpdated(BaseModel):        # risk.updated
    entity_type: str
    entity_id: str
    score: float
    likelihood: float
    impact: float
    rag: str
    p_natural: float | None = None


class TaskEvent(BaseModel):          # task.created|updated|closed
    task_id: str
    kind: str
    state: str
    asset_id: str | None
    crew_id: str | None


class LedgerAppend(BaseModel):       # ledger.append
    contract: Literal["AuditAnchor", "FirmwareRegistry", "IncidentNotary", "ScanAttestation"]
    method: str
    entity_type: str
    entity_id: str
    args: dict[str, Any]


class SimTruth(BaseModel):           # sim.truth.<scenario>
    scenario: str
    step: str
    ts: datetime
    device_id: str | None
    technique: str | None
    canonical_class: str | None
    expected: list[str] = []
