"""LedgerService: anchoring and verification.

On chain: hashes and metadata only (audit checkpoint heads + row Merkle roots, firmware/SBOM/VEX hashes,
incident report hashes + evidence roots, scan hashes). Never PII, telemetry or raw evidence.

Badges: green = final on the QBFT chain with every validator up; amber = pending, not yet
anchored, or ledger degraded (fewer validators up); red = LEDGER MISMATCH (local data differs from the
chain) or untrusted firmware; grey = ledger offline (monitoring is unaffected).
"""
from __future__ import annotations

import hashlib
import sqlite3
import threading
import time
from dataclasses import asdict
from pathlib import Path
from typing import Any

import structlog

from karna_common.audit import AuditLog
from karna_common.oltp import Oltp
from karna_security import chain

from . import merkle
from .adapter import CONTRACTS, LedgerAdapter, LedgerOffline, LedgerRevert
from .config import LOG_ID, ORG_ROLE, ORGS, LedgerSettings
from .keys import CheckpointSigner
from .repo import LedgerRepo

log = structlog.get_logger("ledger")

ZERO32 = b"\0" * 32
ANPR_BATCH = "ITS-ANPR-EVIDENCE"
ANPR_VIEW = "its__anpr_indian_plates"


class NotFound(Exception):
    pass


def b32(hexstr: str | None) -> bytes:
    """0x-optional 64-hex (or 40-hex git SHA-1, left-aligned) -> bytes32."""
    if not hexstr:
        return ZERO32
    h = hexstr.removeprefix("0x").lower()
    if len(h) == 40:
        return bytes.fromhex(h).ljust(32, b"\0")
    if len(h) != 64:
        raise ValueError(f"expected a 64-hex (or 40-hex) hash, got {len(h)} chars")
    return bytes.fromhex(h)


def id32(s: str) -> bytes:
    """Readable ids up to 32 bytes are stored as-is (right-padded); longer ids as their SHA-256."""
    raw = s.encode()
    return raw.ljust(32, b"\0") if len(raw) <= 32 else hashlib.sha256(raw).digest()


def hx(b: bytes) -> str:
    return bytes(b).hex()


def sha256_file(p: Path) -> str:
    h = hashlib.sha256()
    with open(p, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def results_hash_of(doc: Any) -> str:
    """SHA-256 of a scan report's canonical JSON (what ScanAttestation stores as resultsHash)."""
    return hashlib.sha256(chain.canonical(doc)).hexdigest()


class LedgerService:
    def __init__(self, adapter: LedgerAdapter, repo: LedgerRepo, oltp: Oltp, signer: CheckpointSigner,
                 settings: LedgerSettings, audit: AuditLog, root: Path, lake: Any | None = None):
        self.a, self.repo, self.oltp, self.signer, self.s = adapter, repo, oltp, signer, settings
        self.audit, self.root, self.lake = audit, root, lake
        self._dep: dict[str, Any] | None = None
        self._lock = threading.RLock()
        self._mismatch_logged: set[str] = set()

    # ---------------- deployment ----------------
    @property
    def chain_key(self) -> str:
        return self.deployment()["chain_key"]

    def deployment(self) -> dict[str, Any]:
        """Contracts for the current chain, deploying them once (NLDC signs) if this chain has none."""
        with self._lock:
            if self._dep is not None:
                return self._dep
            key = f"{self.a.backend}:{self.a.chain_id()}:{self.a.genesis_hash()}"
            dep = self.repo.deployment(key)
            if dep is None:
                dep = self._deploy(key)
            self._dep = dep
            return dep

    def _deploy(self, key: str) -> dict[str, Any]:
        orgs = {o: self.a.address_of(o) for o in ORGS}
        codes = [id32(o) for o in ORGS]
        reg = self.a.deploy("NLDC", "OrgRegistry", list(orgs.values()), codes, [ORG_ROLE[o] for o in ORGS])
        addrs = {"OrgRegistry": reg}
        for n in CONTRACTS[1:]:
            addrs[n] = self.a.deploy("NLDC", n, reg)
        self.repo.save_deployment(key, self.a.backend, self.a.chain_id(), addrs, orgs)
        log.info("ledger_deployed", chain_key=key, **addrs)
        return self.repo.deployment(key) or {}

    def _addr(self, name: str) -> str:
        return self.deployment()["addresses"][name]

    # ---------------- generic write with index ----------------
    def _write(self, kind: str, ref: str, org: str, contract: str, fn: str, args: tuple, payload: dict[str, Any],
               wait: bool = True) -> dict[str, Any]:
        key = self.chain_key
        tx_id = self.repo.add_tx(key, kind, ref, org, payload)
        try:
            r = self.a.transact(org, contract, self._addr(contract), fn, *args, wait=wait)
        except LedgerRevert as e:
            self.repo.update_tx(tx_id, status="reverted", error=e.error)
            raise
        except LedgerOffline as e:
            self.repo.update_tx(tx_id, status="failed", error=f"offline: {e}")
            raise
        self.repo.update_tx(tx_id, status=r.status, tx_hash=r.tx_hash, block=r.block)
        return {"tx_id": tx_id, "tx_hash": r.tx_hash, "status": r.status, "block": r.block, "logs": r.logs}

    def reconcile(self) -> int:
        """Resolve pending transactions (sent without waiting) from their receipts."""
        n = 0
        for t in self.repo.pending(self.chain_key):
            r = self.a.receipt(t["tx_hash"])
            if r is not None:
                self.repo.update_tx(t["id"], status=r.status, block=r.block)
                n += 1
        return n

    # ---------------- badges ----------------
    def health(self) -> dict[str, Any]:
        h = self.a.health()
        return asdict(h)

    def _badge(self, state: str, label: str, *, block: int | None = None, h: dict[str, Any] | None = None,
               **detail: Any) -> dict[str, Any]:
        h = h or self.health()
        vals = f"{h['validators_up']}/{h['validators_total']}"
        if state == "green" and h["validators_up"] < h["validators_total"]:
            state, label = "amber", f"{label} · ledger degraded {vals}"
        qbft = self.a.qbft_seals(block) if (block is not None and h["bft"] and state != "grey") else None
        return {"state": state, "label": label, "block": block, "validators": vals, "backend": h["backend"],
                "bft": h["bft"], "qbft": qbft, **detail}

    def _final_label(self, block: int | None, h: dict[str, Any]) -> str:
        if h["bft"]:
            return f"On ledger · block #{block} · QBFT final · {h['validators_up']}/{h['validators_total']} validators"
        return f"On ledger · block #{block} · Anvil single node (no BFT, disclosed)"

    def offline_badge(self, reason: str) -> dict[str, Any]:
        return {"state": "grey", "label": "Ledger offline (monitoring unaffected)", "block": None,
                "validators": "0/" + str(len(self.s.rpc_urls) if self.s.backend == "besu" else 1),
                "backend": self.s.backend, "bft": self.s.backend == "besu", "reason": reason}

    def _mismatch(self, ref: str, detail: dict[str, Any]) -> None:
        if ref in self._mismatch_logged:
            return
        self._mismatch_logged.add(ref)
        try:
            self.audit.append("ledger-svc", "LEDGER_MISMATCH", target=ref, outcome="alert", detail=detail)
        except Exception:  # never block verification on the audit write
            log.exception("audit_append_failed")

    def _block_of(self, ref: str) -> int | None:
        t = self.repo.tx_for(self.chain_key, ref)
        return t["block"] if t and t["status"] == "final" else None

    # ---------------- audit checkpoints ----------------
    def anchor_audit(self) -> dict[str, Any]:
        """Anchor the audit rows written since the last anchor; the other three orgs attest."""
        with self._lock:
            addr = self._addr("AuditAnchor")
            log_id = id32(LOG_ID)
            last = int(self.a.call("AuditAnchor", addr, "lastSeq", log_id))
            cp = self.audit.checkpoint()
            if cp is None or cp["seq"] <= last:
                return {"anchored": False, "reason": "nothing_new", "last_anchored_seq": last}
            ok, bad = self.audit.verify()
            if not ok:
                self._mismatch(f"audit:{bad}", {"reason": "local chain broken", "first_bad_seq": bad})
                return {"anchored": False, "reason": "audit_chain_broken", "first_bad_seq": bad}
            rows = self.audit.oltp.con().execute("SELECT seq, hash FROM audit_log WHERE seq > ? AND seq <= ? ORDER BY seq",
                                           (last, cp["seq"])).fetchall()
            leaves = [(r["seq"], r["hash"]) for r in rows]
            frm, to = leaves[0][0], leaves[-1][0]
            head, root = leaves[-1][1], merkle.merkle_root([h for _, h in leaves])
            msg = chain.canonical({"log": LOG_ID, "chain_id": self.a.chain_id(), "from": frm, "to": to,
                                   "head": head, "root": root})
            sig = self.signer.sign(msg)
            sig_hash = hashlib.sha256(sig).digest()
            ref = f"audit:{frm}-{to}"
            res = self._write("audit", ref, "NLDC", "AuditAnchor", "anchor",
                              (log_id, frm, to, bytes.fromhex(head), bytes.fromhex(root), sig_hash),
                              {"from": frm, "to": to, "head": head, "root": root, "sig_hash": sig_hash.hex()})
            anchor_id = next((l["args"]["id"] for l in res["logs"] if l["event"] == "Anchored"), None)
            if anchor_id is None:
                anchor_id = int(self.a.call("AuditAnchor", addr, "count")) - 1
            self.repo.save_anchor(self.chain_key, anchor_id, leaves,
                                  {"from_seq": frm, "to_seq": to, "head_hash": head, "rows_root": root,
                                   "signature": sig.hex(), "pubkey": self.signer.public_hex()})
            attest = self.attest_all(anchor_id, to)
            return {"anchored": True, "anchor_id": anchor_id, "from_seq": frm, "to_seq": to, "head_hash": head,
                    "rows_root": root, "tx_hash": res["tx_hash"], "block": res["block"], "status": res["status"],
                    "attestations": attest}

    def _observed_head(self, to_seq: int) -> str:
        """An attesting org recomputes the chain from its own read-only view of the audit database."""
        path = Path(self.audit.oltp.path)
        con = sqlite3.connect(f"file:{path.as_posix()}?mode=ro", uri=True, timeout=10)
        con.row_factory = sqlite3.Row
        try:
            rows = con.execute("SELECT * FROM audit_log WHERE seq <= ? ORDER BY seq", (to_seq,)).fetchall()
        finally:
            con.close()
        entries = [({k: r[k] for k in ("seq", "ts", "service", "actor", "action", "target", "outcome", "detail")},
                    r["prev_hash"], r["hash"]) for r in rows]
        ok, _ = chain.verify_chain(entries)
        if not ok or not rows:
            return hashlib.sha256(b"karna:observed-chain-broken").hexdigest()
        return rows[-1]["hash"]

    def attest_all(self, anchor_id: int, to_seq: int) -> list[dict[str, Any]]:
        out = []
        observed = self._observed_head(to_seq)
        sent = []
        for org in ORGS[1:]:
            try:
                r = self._write("attest", f"attest:{anchor_id}:{org}", org, "AuditAnchor", "attest",
                                (anchor_id, bytes.fromhex(observed)), {"anchor_id": anchor_id, "observed": observed},
                                wait=False)
                sent.append((org, r))
            except (LedgerRevert, LedgerOffline) as e:
                out.append({"org": org, "status": "error", "error": str(e)})
        for org, r in sent:
            rc = self.a.receipt(r["tx_hash"], wait_s=self.s.receipt_timeout_s)
            if rc is not None:
                self.repo.update_tx(r["tx_id"], status=rc.status, block=rc.block)
            out.append({"org": org, "status": rc.status if rc else "pending", "tx_hash": r["tx_hash"]})
        return out

    def verify_audit(self, seq: int) -> dict[str, Any]:
        row = self.audit.oltp.con().execute("SELECT seq, hash FROM audit_log WHERE seq=?", (seq,)).fetchone()
        if row is None:
            raise NotFound(f"audit row {seq}")
        h = self.health()
        addr = self._addr("AuditAnchor")
        found, aid = self.a.call("AuditAnchor", addr, "anchorFor", id32(LOG_ID), seq)
        if not found:
            return self._badge("amber", "Pending · not yet anchored", h=h, seq=seq,
                               detail="anchored at the next audit checkpoint")
        a = self.a.call("AuditAnchor", addr, "get", aid)
        frm, to, head_on, root_on = int(a[1]), int(a[2]), hx(a[3]), hx(a[4])
        attestations, disputes = int(a[8]), int(a[9])
        cur = self.audit.oltp.con().execute("SELECT * FROM audit_log WHERE seq <= ? ORDER BY seq", (to,)).fetchall()
        entries = [({k: r[k] for k in ("seq", "ts", "service", "actor", "action", "target", "outcome", "detail")},
                    r["prev_hash"], r["hash"]) for r in cur]
        local_ok, bad_idx = chain.verify_chain(entries)
        cur_leaves = [(r["seq"], r["hash"]) for r in cur if frm <= r["seq"] <= to]
        cur_root = merkle.merkle_root([x for _, x in cur_leaves])
        cur_head = cur_leaves[-1][1] if cur_leaves and cur_leaves[-1][0] == to else None
        block = self._block_of(f"audit:{frm}-{to}")
        base = {"seq": seq, "anchor_id": aid, "range": [frm, to], "head_on_chain": head_on, "rows_root_on_chain": root_on,
                "attestations": attestations, "disputes": disputes, "local_chain_ok": local_ok}
        if local_ok and cur_head == head_on and cur_root == root_on:
            return self._badge("green", self._final_label(block, h), block=block, h=h, **base)
        # Mismatch: name the first diverging row from the anchored leaves (trusted only if they match the chain).
        cached = self.repo.anchor_leaves(self.chain_key, frm, to)
        first = None
        if cached and merkle.merkle_root([x for _, x in cached]) == root_on:
            now = dict(cur_leaves)
            first = next((s for s, x in cached if now.get(s) != x), None)
        elif not local_ok and bad_idx is not None:
            first = entries[bad_idx][0]["seq"]
        detail = {**base, "first_diverging_seq": first, "current_head": cur_head, "current_rows_root": cur_root}
        self._mismatch(f"audit:{frm}-{to}", detail)
        return self._badge("red", "LEDGER MISMATCH", block=block, h=h, **detail)

    # ---------------- vendors + firmware ----------------
    def vendor_org(self, vendor: str) -> str:
        return f"VENDOR:{vendor.upper()}"

    def approve_vendor(self, vendor: str, org: str) -> dict[str, Any]:
        if org not in ORGS:
            raise ValueError(f"unknown org {org}")
        reg = self._addr("OrgRegistry")
        va = self.a.address_of(self.vendor_org(vendor))
        role = int(self.a.call("OrgRegistry", reg, "roleOf", va))
        if role == 5:
            return {"vendor": vendor, "address": va, "active": True, "approvals": 2}
        pending = hx(self.a.call("OrgRegistry", reg, "pendingVendorCode", va)) != hx(ZERO32)
        fn, args = ("approveVendor", (va,)) if pending else ("proposeVendor", (va, id32(f"VENDOR-{vendor.upper()}")))
        res = self._write("vendor", f"vendor:{vendor.upper()}:{org}", org, "OrgRegistry", fn, args,
                          {"vendor": vendor.upper(), "address": va, "step": fn})
        n = int(self.a.call("OrgRegistry", reg, "vendorApprovalCount", va))
        active = int(self.a.call("OrgRegistry", reg, "roleOf", va)) == 5
        return {"vendor": vendor.upper(), "address": va, "active": active, "approvals": n, "tx_hash": res["tx_hash"],
                "block": res["block"]}

    def publish_firmware(self, vendor: str, sha256: str, model: str, version: str, sbom_hash: str | None,
                         vex_hash: str | None) -> dict[str, Any]:
        sha = sha256.removeprefix("0x").lower()
        return self._write("firmware", f"firmware:{sha}", self.vendor_org(vendor), "FirmwareRegistry", "publish",
                           (b32(sha), model, version, b32(sbom_hash), b32(vex_hash)),
                           {"vendor": vendor.upper(), "sha256": sha, "model": model, "version": version,
                            "sbom_hash": sbom_hash, "vex_hash": vex_hash})

    def revoke_firmware(self, sha256: str, org: str, reason: str) -> dict[str, Any]:
        sha = sha256.removeprefix("0x").lower()
        signer = org if org in ORGS else self.vendor_org(org)
        return self._write("firmware_revoke", f"firmware_revoke:{sha}", signer, "FirmwareRegistry", "revoke",
                           (b32(sha), reason), {"sha256": sha, "reason": reason})

    def verify_firmware(self, sha256: str) -> dict[str, Any]:
        sha = sha256.removeprefix("0x").lower()
        b32(sha)
        h = self.health()
        addr = self._addr("FirmwareRegistry")
        trusted = bool(self.a.call("FirmwareRegistry", addr, "isTrusted", b32(sha)))
        f = self.a.call("FirmwareRegistry", addr, "get", b32(sha))
        published = f[0] != "0x0000000000000000000000000000000000000000"
        info = {"sha256": sha, "trusted": trusted, "published": published}
        if published:
            info |= {"vendor_address": f[0], "model": f[1], "version": f[2], "sbom_hash": hx(f[3]), "vex_hash": hx(f[4]),
                     "published_at": int(f[5]), "revoked": bool(f[6]), "revoke_reason": f[8] or None}
        block = self._block_of(f"firmware:{sha}")
        if trusted:
            return self._badge("green", self._final_label(block, h) + " · trusted firmware", block=block, h=h, **info)
        pend = self.repo.tx_for(self.chain_key, f"firmware:{sha}")
        if not published and pend and pend["status"] == "pending":
            return self._badge("amber", "Pending · firmware publish not final", h=h, **info)
        reason = "revoked" if published and info.get("revoked") else ("vendor deactivated" if published else "not on ledger")
        return self._badge("red", f"NOT TRUSTED · {reason} · install blocked", block=block, h=h, install_allowed=False,
                           **info)

    # ---------------- incidents + evidence ----------------
    def notarise_incident(self, report_id: str, report_hash: str, evidence_root: str | None, detected_at: int,
                          org: str = "CERT-IN") -> dict[str, Any]:
        return self._write("incident", f"incident:{report_id}", org, "IncidentNotary", "notarise",
                           (id32(report_id), b32(report_hash), b32(evidence_root), int(detected_at)),
                           {"report_id": report_id, "report_hash": report_hash, "evidence_root": evidence_root,
                            "detected_at": int(detected_at)})

    def add_incident_evidence(self, report_id: str, evidence_root: str, org: str = "CERT-IN") -> dict[str, Any]:
        return self._write("incident_evidence", f"incident_evidence:{report_id}:{evidence_root[:16]}", org,
                           "IncidentNotary", "addEvidence", (id32(report_id), b32(evidence_root)),
                           {"report_id": report_id, "evidence_root": evidence_root})

    def _incident_record(self, report_id: str) -> dict[str, Any] | None:
        r = self.a.call("IncidentNotary", self._addr("IncidentNotary"), "get", id32(report_id))
        if r[4] == "0x0000000000000000000000000000000000000000":
            return None
        return {"report_hash": hx(r[0]), "evidence_roots": [hx(x) for x in r[1]], "detected_at": int(r[2]),
                "notarised_at": int(r[3]), "org_address": r[4]}

    def verify_incident(self, report_id: str, report_hash: str | None = None,
                        evidence_root: str | None = None) -> dict[str, Any]:
        h = self.health()
        rec = self._incident_record(report_id)
        if rec is None:
            pend = self.repo.tx_for(self.chain_key, f"incident:{report_id}")
            label = "Pending · notarisation not final" if pend and pend["status"] == "pending" else "Not on ledger yet"
            return self._badge("amber", label, h=h, report_id=report_id, on_chain=None)
        block = self._block_of(f"incident:{report_id}")
        info = {"report_id": report_id, "on_chain": rec}
        problems = []
        if report_hash and report_hash.removeprefix("0x").lower() != rec["report_hash"]:
            problems.append("report_hash")
        if evidence_root and evidence_root.removeprefix("0x").lower() not in rec["evidence_roots"]:
            problems.append("evidence_root")
        if problems:
            self._mismatch(f"incident:{report_id}", {"fields": problems})
            return self._badge("red", "LEDGER MISMATCH", block=block, h=h, mismatched=problems, **info)
        return self._badge("green", self._final_label(block, h), block=block, h=h, **info)

    def anchor_anpr_evidence(self, org: str = "NLDC", limit: int | None = None) -> dict[str, Any]:
        """ITS-8: hash every ANPR plate image (real CC0 dataset, lake view its__anpr_indian_plates) and notarise
        the Merkle root of the image hashes as an evidence batch."""
        if not self.lake:
            raise LedgerOffline("lake not available")
        from karna_common.lake import Query
        rows = self.lake.public(ANPR_VIEW, Query(columns=["image_file", "image_path"], order_by="image_file", limit=None))
        seen: dict[str, str] = {}
        for r in rows:
            seen.setdefault(r["image_file"], r["image_path"])
        items = sorted(seen.items())[: limit or None]
        leaves = []
        for item, rel in items:
            p = self.root / rel
            leaves.append({"item": item, "path": rel, "sha256": sha256_file(p)})
        root = merkle.merkle_root([l["sha256"] for l in leaves])
        manifest = hashlib.sha256(chain.canonical([[l["item"], l["sha256"]] for l in leaves])).hexdigest()
        rec = self._incident_record(ANPR_BATCH)
        if rec is None:
            res = self.notarise_incident(ANPR_BATCH, manifest, root, int(time.time()), org=org)
            root_index = 0
        else:
            if root in rec["evidence_roots"]:
                root_index = rec["evidence_roots"].index(root)
                self.repo.save_evidence(self.chain_key, ANPR_BATCH, root_index, leaves)
                return {"batch_id": ANPR_BATCH, "items": len(leaves), "evidence_root": root, "root_index": root_index,
                        "already_anchored": True}
            res = self.add_incident_evidence(ANPR_BATCH, root, org=org)
            root_index = len(rec["evidence_roots"])
        self.repo.save_evidence(self.chain_key, ANPR_BATCH, root_index, leaves)
        return {"batch_id": ANPR_BATCH, "items": len(leaves), "evidence_root": root, "manifest_hash": manifest,
                "root_index": root_index, "tx_hash": res["tx_hash"], "block": res["block"], "status": res["status"]}

    def verify_evidence(self, batch_id: str, item: str) -> dict[str, Any]:
        leaf = self.repo.evidence_item(self.chain_key, batch_id, item)
        if leaf is None:
            raise NotFound(f"{batch_id}/{item}")
        h = self.health()
        rec = self._incident_record(batch_id)
        if rec is None or leaf["root_index"] >= len(rec["evidence_roots"]):
            return self._badge("amber", "Pending · evidence batch not final", h=h, batch_id=batch_id, item=item)
        root_on = rec["evidence_roots"][leaf["root_index"]]
        leaves = self.repo.evidence_leaves(self.chain_key, batch_id, leaf["root_index"])
        cache_ok = merkle.merkle_root(leaves) == root_on
        p = self.root / leaf["path"]
        current = sha256_file(p) if p.exists() else None
        proof = merkle.proof(leaves, leaf["idx"])
        proof_ok = current is not None and merkle.verify_proof(current, proof, root_on)
        info = {"batch_id": batch_id, "item": item, "anchored_sha256": leaf["sha256"], "current_sha256": current,
                "evidence_root": root_on, "proof": proof, "leaf_cache_ok": cache_ok}
        block = self._block_of(f"incident:{batch_id}")
        if cache_ok and proof_ok:
            return self._badge("green", self._final_label(block, h) + " · evidence intact", block=block, h=h, **info)
        self._mismatch(f"evidence:{batch_id}/{item}", {"anchored": leaf["sha256"], "current": current})
        return self._badge("red", "LEDGER MISMATCH · evidence tainted", block=block, h=h, **info)

    # ---------------- scans ----------------
    def attest_scan(self, scan_id: str, commit_sha: str, sbom_hash: str | None, results_hash: str,
                    fix_pr_hash: str | None, org: str = "NLDC") -> dict[str, Any]:
        return self._write("scan", f"scan:{scan_id}", org, "ScanAttestation", "attest",
                           (id32(scan_id), b32(commit_sha), b32(sbom_hash), b32(results_hash), b32(fix_pr_hash)),
                           {"scan_id": scan_id, "commit_sha": commit_sha, "sbom_hash": sbom_hash,
                            "results_hash": results_hash, "fix_pr_hash": fix_pr_hash})

    def record_scan_fix(self, scan_id: str, fix_pr_hash: str, org: str = "NLDC") -> dict[str, Any]:
        return self._write("scan_fix", f"scan_fix:{scan_id}", org, "ScanAttestation", "recordFix",
                           (id32(scan_id), b32(fix_pr_hash)), {"scan_id": scan_id, "fix_pr_hash": fix_pr_hash})

    def verify_scan(self, scan_id: str, results_hash: str | None = None) -> dict[str, Any]:
        h = self.health()
        s = self.a.call("ScanAttestation", self._addr("ScanAttestation"), "get", id32(scan_id))
        if s[6] == "0x0000000000000000000000000000000000000000":
            pend = self.repo.tx_for(self.chain_key, f"scan:{scan_id}")
            label = "Pending · attestation not final" if pend and pend["status"] == "pending" else "Not on ledger yet"
            return self._badge("amber", label, h=h, scan_id=scan_id, on_chain=None)
        rec = {"commit_sha": hx(s[0]), "sbom_hash": hx(s[1]), "results_hash": hx(s[2]), "fix_pr_hash": hx(s[3]),
               "scanned_at": int(s[4]), "fixed_at": int(s[5]) or None, "org_address": s[6]}
        block = self._block_of(f"scan:{scan_id}")
        if results_hash and results_hash.removeprefix("0x").lower() != rec["results_hash"]:
            self._mismatch(f"scan:{scan_id}", {"expected": rec["results_hash"], "got": results_hash})
            return self._badge("red", "LEDGER MISMATCH · scan report altered", block=block, h=h, scan_id=scan_id,
                               on_chain=rec)
        return self._badge("green", self._final_label(block, h), block=block, h=h, scan_id=scan_id, on_chain=rec,
                           remediated=rec["fixed_at"] is not None)

    # ---------------- status ----------------
    def status(self) -> dict[str, Any]:
        h = self.health()
        if not h["online"]:
            return {"badge": self.offline_badge("no validator answers"), "health": h}
        dep = self.deployment()
        addr = dep["addresses"]["AuditAnchor"]
        last = int(self.a.call("AuditAnchor", addr, "lastSeq", id32(LOG_ID)))
        anchors = int(self.a.call("AuditAnchor", addr, "count"))
        cp = self.audit.checkpoint()
        lag = (cp["seq"] - last) if cp else 0
        now = int(time.time())
        stale = h["last_block_ts"] is not None and now - h["last_block_ts"] > 30
        if stale:
            badge = {"state": "amber", "label": f"Blocks halted · no block for {now - h['last_block_ts']} s "
                                               f"({h['validators_up']}/{h['validators_total']} validators up)"}
        elif h["validators_up"] < h["validators_total"]:
            badge = {"state": "amber", "label": f"Ledger degraded {h['validators_up']}/{h['validators_total']}"}
        else:
            badge = {"state": "green", "label": self._final_label(h["block"], h).replace("On ledger · ", "Ledger live · ")}
        return {"badge": badge | {"backend": h["backend"], "bft": h["bft"]}, "health": h,
                "deployment": {"chain_key": dep["chain_key"], "addresses": dep["addresses"], "orgs": dep["orgs"]},
                "audit": {"log_id": LOG_ID, "last_anchored_seq": last, "local_head_seq": cp["seq"] if cp else 0,
                          "unanchored_rows": lag, "anchors": anchors,
                          "checkpoint_interval_s": self.s.checkpoint_interval_s,
                          "checkpoint_pubkey": self.signer.public_hex()},
                "tx": self.repo.counts(dep["chain_key"]),
                "disclosure": None if h["bft"] else "Anvil fallback: single node, no BFT fault tolerance"}
