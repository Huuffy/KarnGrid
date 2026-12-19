"""Background work for the ledger service: the NATS `ledger.append` / `audit.checkpoint` consumer, the audit
checkpoint job and the pending-transaction reconciler. The ledger is asynchronous and never on the hot path:
if NATS or the chain is down these loops back off and retry; monitoring is unaffected.

`ledger.append` messages are karna_contracts.events.Envelope objects published with karna_common.bus.Bus;
the request is Envelope.data (a bare dict is accepted too):
  {"kind": "incident", "report_id": "...", "report_hash": "<hex>", "evidence_root": "<hex>|null", "detected_at": 1798...}
  {"kind": "incident_evidence", "report_id": "...", "evidence_root": "<hex>"}
  {"kind": "firmware", "vendor": "ABB", "sha256": "<hex>", "model": "...", "version": "...", "sbom_hash": .., "vex_hash": ..}
  {"kind": "firmware_revoke", "sha256": "<hex>", "org": "CERT-IN", "reason": "..."}
  {"kind": "scan", "scan_id": "...", "commit_sha": "<hex>", "sbom_hash": .., "results_hash": "<hex>", "fix_pr_hash": ..}
  {"kind": "scan_fix", "scan_id": "...", "fix_pr_hash": "<hex>"}
  {"kind": "audit"}                       (anchor now; same as an audit.checkpoint message)
Optional "org" picks the signing org (NLDC, RLDC-WR, RLDC-SR, CERT-IN). Each result is published to
`ledger.confirmed`.
"""
from __future__ import annotations

import asyncio
import json
from typing import Any

import structlog

from .adapter import LedgerOffline, LedgerRevert
from .domain import LedgerService

log = structlog.get_logger("ledger.jobs")

SUBJECT_APPEND = "ledger.append"
SUBJECT_CONFIRMED = "ledger.confirmed"
SUBJECT_CHECKPOINT = "audit.checkpoint"


def handle(svc: LedgerService, m: dict[str, Any]) -> dict[str, Any]:
    k = m.get("kind")
    org = m.get("org")
    if k == "audit":
        return svc.anchor_audit()
    if k == "incident":
        return svc.notarise_incident(m["report_id"], m["report_hash"], m.get("evidence_root"), int(m["detected_at"]),
                                     org=org or "CERT-IN")
    if k == "incident_evidence":
        return svc.add_incident_evidence(m["report_id"], m["evidence_root"], org=org or "CERT-IN")
    if k == "firmware":
        return svc.publish_firmware(m["vendor"], m["sha256"], m["model"], m["version"], m.get("sbom_hash"),
                                    m.get("vex_hash"))
    if k == "firmware_revoke":
        return svc.revoke_firmware(m["sha256"], org or "CERT-IN", m.get("reason", ""))
    if k == "scan":
        return svc.attest_scan(m["scan_id"], m["commit_sha"], m.get("sbom_hash"), m["results_hash"],
                               m.get("fix_pr_hash"), org=org or "NLDC")
    if k == "scan_fix":
        return svc.record_scan_fix(m["scan_id"], m["fix_pr_hash"], org=org or "NLDC")
    raise ValueError(f"unknown ledger.append kind {k!r}")


async def checkpoint_loop(svc: LedgerService, interval_s: int, stop: asyncio.Event) -> None:
    while not stop.is_set():
        try:
            r = await asyncio.to_thread(svc.anchor_audit)
            if r.get("anchored"):
                log.info("audit_anchored", **{k: r[k] for k in ("anchor_id", "from_seq", "to_seq", "block")})
            await asyncio.to_thread(svc.reconcile)
        except (LedgerOffline, LedgerRevert) as e:
            log.warning("checkpoint_skipped", error=str(e))
        except Exception:
            log.exception("checkpoint_failed")
        try:
            await asyncio.wait_for(stop.wait(), timeout=interval_s)
        except asyncio.TimeoutError:
            pass


async def nats_loop(svc: LedgerService, url: str, stop: asyncio.Event, bus: Any | None = None) -> None:
    """Durable consumers on `ledger.append` and `audit.checkpoint` through karna_common.bus.Bus: messages are
    Envelopes, deduplicated on the Envelope id via `processed_event`; results go out on `ledger.confirmed`
    through the outbox. If NATS is down Bus retries the subscription; if the chain is down the handler raises,
    the message is not acked and JetStream redelivers it later (an anchoring request is never lost)."""
    from karna_common.bus import Bus

    bus = bus or Bus(svc.oltp, "ledger", nats_url=url)

    async def on_append(env: Any) -> None:
        await process_append(svc, bus, env)

    async def on_checkpoint(env: Any) -> None:
        await asyncio.to_thread(svc.anchor_audit)        # LedgerOffline propagates -> redelivery

    await bus.subscribe(SUBJECT_APPEND, "ledger-append", on_append)
    await bus.subscribe(SUBJECT_CHECKPOINT, "ledger-checkpoint", on_checkpoint)
    relay = asyncio.create_task(bus.relay_forever())
    try:
        await stop.wait()
    finally:
        relay.cancel()
        try:
            await bus.close()
        except Exception:
            pass


async def process_append(svc: LedgerService, bus: Any, env: Any) -> dict[str, Any]:
    """Handle one `ledger.append` Envelope (or a bare dict). Reverts and bad requests are answered on
    `ledger.confirmed` with ok=false; LedgerOffline is raised so the message is redelivered."""
    raw = env.model_dump(mode="json") if hasattr(env, "model_dump") else dict(env)
    body = raw.get("data", raw) if isinstance(raw.get("data", raw), dict) else raw
    event_id = raw.get("id")
    try:
        res = await asyncio.to_thread(handle, svc, body)
        out = {"ok": True, "request_id": event_id, "kind": body.get("kind"), "result": _jsonable(res)}
    except (LedgerRevert, ValueError, KeyError) as e:
        out = {"ok": False, "request_id": event_id, "kind": body.get("kind"), "error": str(e)}
    bus.publish(SUBJECT_CONFIRMED, out)
    return out


def _jsonable(v: Any) -> Any:
    return json.loads(json.dumps(v, default=str))
