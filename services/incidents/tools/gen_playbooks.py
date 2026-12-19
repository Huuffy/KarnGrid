"""Generate the incident playbooks in config/playbooks/ from the real catalogues.

- category/cat_NN.yaml: one playbook per CERT-In Annexure-I category: the who/what/when/where/how/tool
  skeleton (identify -> contain -> report -> eradicate -> recover -> lessons) plus category-specific steps.
- technique/<ID>.yaml: one playbook per seed detection technique (research 04 "Seed detection rules"), whose
  steps are the ATT&CK for ICS mitigations that `mitigates` the technique (cyber__attack_ics_relationship, revoked
  ids resolved through cyber__attack_ics_revoked_map) and whose detect/verify tools are the D3FEND countermeasures
  mapped to it (catalog__d3fend_attack_map).

Run once per catalogue refresh and review the diff (playbooks are approved config, not runtime output):
  .venv/Scripts/python -I services/incidents/tools/gen_playbooks.py
"""
from __future__ import annotations

import sys
from pathlib import Path

import duckdb
import yaml

ROOT = Path(__file__).resolve().parents[3]
OUT = ROOT / "config" / "playbooks"

ROLES = {
    "incident_commander": "SLDC/RLDC shift-in-charge (incident commander)",
    "ciso": "Utility CISO",
    "isd": "Information Security Division (ISD) analyst",
    "ot_engineer": "SCADA/OT engineer (control centre)",
    "field": "Field crew of the owning maintenance unit",
    "crisis_officer": "Cyber-crisis declaring officer (C-CMP)",
    "certin_poc": "CERT-In Point of Contact (Directions iii)",
}
COMM = [
    {"when": "T+0", "who": "isd", "to": "incident_commander, ciso", "how": "Karna S8 incident command + phone"},
    {"when": "T+60m", "who": "ciso", "to": "crisis_officer", "how": "C-CMP escalation if crisis criteria met"},
    {"when": "before T+6h", "who": "certin_poc", "to": "CERT-In (incident@cert-in.org.in), CSIRT-Power",
     "how": "CERT-In form PDF generated in Karna; email drafted only (never auto-sent)"},
    {"when": "before T+24h (sabotage)", "who": "ciso", "to": "Sectoral CERT, CERT-In, NCIIPC (protected system)",
     "how": "CEA 2021 Art 12(c),(d) report"},
]

# Category-specific containment/eradication (what, who, where, how, tool). Safety: no automatic actuation.
SPECIFIC: dict[int, list[tuple[str, str, str, str, str]]] = {
    1: [("Identify scanning source and targeted hosts/ports", "isd", "IDS / firewall logs", "Correlate sec.flow scan signatures by source", "Karna sentinel story view"),
        ("Block the scanning source at the perimeter firewall after review", "ot_engineer", "ESP firewall", "Operator-approved deny rule", "Firewall console")],
    2: [("Isolate compromised critical system from the control network (operator decision)", "ot_engineer", "Control centre / substation LAN", "Move to quarantine VLAN with step-up approval", "Karna device quarantine (operator-approved)"),
        ("Preserve volatile and disk evidence before rebuild", "isd", "Affected host", "Forensic image; hash into evidence locker", "Karna evidence locker")],
    3: [("Disable affected accounts and revoke sessions/keys", "isd", "Identity provider / jump host", "Account lockout, key rotation", "Karna security centre"),
        ("Review access logs for lateral movement", "isd", "SIEM", "Query logon sessions 30 days back", "SIEM")],
    4: [("Take defaced site to maintenance page; preserve copy", "isd", "Web server", "Snapshot + hash before restore", "Karna evidence locker")],
    5: [("Isolate infected hosts; block C2 indicators", "isd", "Endpoints / egress", "EDR isolation and IOC block (operator-approved)", "EDR, Karna IOC block"),
        ("Verify backups are clean before restore", "ot_engineer", "Backup store", "Restore test on isolated host", "Backup console")],
    6: [("Harden or fail over the attacked server/network device", "isd", "Data centre", "Apply vendor fix or ACL", "Device console")],
    7: [("Reset credentials of spoofed/phished users; block sender/domain", "isd", "Mail gateway / IdP", "Credential reset, domain block", "Mail gateway")],
    8: [("Engage ISP/CDN scrubbing; rate-limit at edge", "isd", "Internet edge", "Upstream filtering request", "ISP NOC"),
        ("Keep SCADA comms on dedicated paths; verify RTU polling", "ot_engineer", "Control centre", "Check comms-loss alarms per RTU", "SCADA/EMS")],
    9: [("Confirm process state with field crew; switch to manual/local control if required", "field", "Affected substation / plant", "Operator-confirmed local control per switching instructions", "Field app S18"),
        ("Block unauthorised master/commands at the ESP (operator-approved)", "ot_engineer", "ESP firewall / RTU", "Allow-list control servers only", "Firewall / RTU config"),
        ("Verify protection settings and logic against the approved baseline", "ot_engineer", "IEDs / PLCs", "Compare settings and firmware hash with ledger", "Karna firmware ledger")],
    10: [("Patch or virtual-patch the vulnerable application", "isd", "Application server / WAF", "WAF rule + vendor patch", "WAF")],
    11: [("Determine data categories and records affected; legal notification", "ciso", "Data stores", "Data-flow review", "DLP")],
    12: [("Stop the leak path and revoke exposed secrets", "isd", "Repo / storage / share", "Revoke keys, remove public links", "Karna devsecops")],
    13: [("Quarantine affected IoT devices or head-end (operator-approved)", "ot_engineer", "AMI head-end / IoT platform", "Quarantine via head-end; block device keys", "Karna device quarantine"),
         ("Push signed firmware / rotate device credentials", "field", "Device site", "OEM-signed image only (CEA Art 5(c)(5))", "Firmware ledger")],
    14: [("Freeze affected payment flows with the payment provider", "ciso", "Payment gateway", "Provider incident line", "Provider console")],
    15: [("Take down malicious app listing; notify users", "isd", "App stores", "Takedown request", "App store console")],
    16: [("Report fake app for takedown; publish advisory to consumers", "isd", "App stores", "Takedown request", "App store console")],
    17: [("Recover the social media account; enable MFA", "isd", "Social platform", "Platform recovery process", "Platform console")],
    18: [("Revoke compromised cloud keys/roles; enable logging on all regions", "isd", "Cloud tenant", "IAM key rotation; CloudTrail on", "Cloud console")],
    19: [("Isolate affected blockchain/robotics/drone systems; preserve ledgers and logs", "isd", "Affected platform", "Isolation and log export", "Platform console")],
    20: [("Suspend affected AI/ML model or endpoint; preserve training/inference logs", "isd", "ML platform", "Roll back to last approved model", "Model registry")],
}

TECHNIQUES = ["T0855", "T0848", "T0836", "T0843", "T0857", "T0831", "T0813", "T0812", "T0859", "T0822", "T0886",
              "T0846", "T0888", "T0830", "T0856", "T0832", "T0878", "T0872", "T0814", "T0815", "T0847", "T0839",
              "T0862", "T0826"]

# ATT&CK mitigation -> who carries it out (by the mitigation's nature).
WHO = {"M0800": "ot_engineer", "M0801": "isd", "M0802": "ot_engineer", "M0804": "isd", "M0807": "ot_engineer",
       "M0810": "ot_engineer", "M0811": "ot_engineer", "M0813": "isd", "M0815": "ot_engineer", "M0816": "isd",
       "M0817": "isd", "M0818": "ot_engineer", "M0920": "ot_engineer", "M0921": "isd", "M0922": "isd",
       "M0926": "isd", "M0927": "isd", "M0928": "isd", "M0930": "ot_engineer", "M0931": "ot_engineer",
       "M0932": "isd", "M0934": "ot_engineer", "M0935": "ot_engineer", "M0937": "ot_engineer", "M0938": "isd",
       "M0941": "isd", "M0942": "ot_engineer", "M0945": "ot_engineer", "M0947": "ot_engineer", "M0948": "isd",
       "M0949": "isd", "M0950": "isd", "M0951": "isd", "M0953": "ot_engineer", "M0954": "ot_engineer"}


def first_sentence(text: str | None) -> str:
    t = (text or "").strip().replace("\n", " ")
    i = t.find(". ")
    return (t[: i + 1] if 0 < i < 300 else t[:300]).strip()


def category_playbook(cat: dict) -> dict:
    n = cat["id"]
    steps = [
        {"phase": "identify", "what": "Validate the alert/story, scope affected assets and assign incident commander",
         "who": "isd", "when_sla": "T+15m", "where": "SLDC/RLDC SOC", "how": "Review evidence, ATT&CK techniques and blast radius",
         "tool": "Karna S7 triage / S8 incident command"},
        {"phase": "identify", "what": "Start the CERT-In 6 h clock (24 h for sabotage) and record noticed_at",
         "who": "incident_commander", "when_sla": "T+15m", "where": "Karna S8", "how": "Incident opened with CERT-In category",
         "tool": "Karna incidents"},
    ]
    for what, who, where, how, tool in SPECIFIC[n]:
        steps.append({"phase": "contain", "what": what, "who": who, "when_sla": "T+60m", "where": where, "how": how, "tool": tool})
    steps += [
        {"phase": "contain", "what": "Hash and lodge evidence (logs, captures, images) with chain of custody",
         "who": "isd", "when_sla": "T+2h", "where": "Karna evidence locker (India)", "how": "sha256 + custody record; Merkle root notarised",
         "tool": "Karna evidence locker / ledger IncidentNotary"},
        {"phase": "report", "what": "Generate the CERT-In incident report and email draft; CERT-In PoC submits",
         "who": "certin_poc", "when_sla": "T+5h", "where": "Karna S8", "how": "Review every form field; step-up to generate",
         "tool": "Karna CERT-In report (ReportLab PDF)"},
        {"phase": "eradicate", "what": "Remove attacker access and root cause; apply fixes",
         "who": "isd", "when_sla": "T+24h", "where": "Affected systems", "how": "Per vendor remediation and ATT&CK mitigations",
         "tool": "Karna recommendations"},
        {"phase": "recover", "what": "Restore service from known-good state and monitor for recurrence",
         "who": "ot_engineer", "when_sla": "T+72h", "where": "Affected systems", "how": "Staged restoration with heightened monitoring",
         "tool": "Karna S2 walls / sentinel"},
        {"phase": "lessons", "what": "Root cause analysis, corrective actions, lessons to ISAC-Power; update C-CMP",
         "who": "ciso", "when_sla": "T+30d", "where": "Karna S8 RCA", "how": "CEA Art 10(b),(h); Art 11",
         "tool": "Karna RCA / lessons / C-CMP"},
    ]
    for i, s in enumerate(steps, 1):
        s["step_no"] = i
        s["confirm"] = "operator"  # no automatic actuation
    return {"id": f"PB-CAT-{n:02d}", "name": f"CERT-In ({cat['roman']}) {cat['title'][:80]}", "kind": "category",
            "certin_categories": [n], "attack_techniques": [], "severity_trigger": "high" if cat["ot_applicable"] else "medium",
            "version": 1, "roles": ROLES, "comm_matrix": COMM, "steps": steps,
            "sources": ["CERT-In Smart City Guidelines Sec 15", "CERT-In Directions 28-Apr-2022", "CEA 2021 Art 10-12"]}


def technique_playbook(con: duckdb.DuckDBPyConnection, tid: str) -> dict | None:
    rv = con.execute("SELECT new_id FROM cyber__attack_ics_revoked_map WHERE old_id = ? AND new_id IS NOT NULL", [tid]).fetchone()
    ids = [tid] + ([rv[0]] if rv else [])
    tech = con.execute("SELECT technique_id, name, tactics FROM cyber__attack_ics_technique WHERE technique_id = ?", [ids[-1]]).fetchone()
    if not tech:
        return None
    mits = con.execute(
        "SELECT DISTINCT m.mitigation_id, m.name, m.description FROM cyber__attack_ics_relationship r "
        "JOIN cyber__attack_ics_mitigation m ON m.mitigation_id = r.src_id WHERE r.relationship_type = 'mitigates' "
        "AND r.dst_id IN (SELECT unnest(?)) ORDER BY m.mitigation_id", [ids]).fetchall()
    d3 = con.execute(
        "SELECT a.d3fend_id, any_value(c.title) AS title, count(*) AS n FROM catalog__d3fend_attack_map a "
        "LEFT JOIN catalog__control c ON c.framework = 'd3fend' AND c.native_id = a.d3fend_id "
        "WHERE a.attack_id IN (SELECT unnest(?)) GROUP BY a.d3fend_id ORDER BY n DESC, a.d3fend_id LIMIT 8", [ids]).fetchall()
    d3_tools = [f"{d}{' ' + t if t else ''}" for d, t, _ in d3]
    steps = [{"phase": "identify", "what": f"Confirm {tech[1]} ({tech[0]}) activity on the affected assets",
              "who": "isd", "when_sla": "T+15m", "where": "SOC / sentinel story", "how": "Check detections and raw evidence",
              "tool": ", ".join(d3_tools[:4]) or "Karna sentinel", "refs": {"d3fend": [d for d, _, _ in d3[:4]]}}]
    for mid, name, desc in mits:
        steps.append({"phase": "contain" if len(steps) < 3 else "eradicate", "what": f"{name} ({mid})",
                      "who": WHO.get(mid, "isd"), "when_sla": "T+60m" if len(steps) < 3 else "T+24h",
                      "where": "Affected asset / ESP", "how": first_sentence(desc), "tool": "Operator-applied control",
                      "refs": {"attack_mitigation": [mid]}})
    steps.append({"phase": "recover", "what": "Verify the countermeasures are effective and monitor for recurrence",
                  "who": "ot_engineer", "when_sla": "T+72h", "where": "Affected asset", "how": "Re-run detections; compare baselines",
                  "tool": ", ".join(d3_tools[4:8]) or "Karna sentinel", "refs": {"d3fend": [d for d, _, _ in d3[4:8]]}})
    for i, s in enumerate(steps, 1):
        s["step_no"] = i
        s["confirm"] = "operator"
    return {"id": f"PB-TECH-{tid}", "name": f"{tech[1]} ({tid}{' -> ' + ids[-1] if len(ids) > 1 else ''})", "kind": "technique",
            "certin_categories": [], "attack_techniques": ids, "tactics": list(tech[2] or []), "severity_trigger": "high",
            "version": 1, "roles": ROLES, "comm_matrix": COMM, "steps": steps,
            "sources": ["MITRE ATT&CK for ICS mitigations (cyber__attack_ics_relationship)", "MITRE D3FEND (catalog__d3fend_attack_map)"]}


def main() -> int:
    titles = yaml.safe_load((ROOT / "config" / "certin_categories.yaml").read_text(encoding="utf-8"))["categories"]
    cats = [{**c, "title": titles[c["id"]]} for c in yaml.safe_load((OUT / "category_rules.yaml").read_text(encoding="utf-8"))["categories"]]
    (OUT / "category").mkdir(parents=True, exist_ok=True)
    (OUT / "technique").mkdir(parents=True, exist_ok=True)
    for c in cats:
        (OUT / "category" / f"cat_{c['id']:02d}.yaml").write_text(
            "# GENERATED by services/incidents/tools/gen_playbooks.py; reviewed config.\n"
            + yaml.safe_dump(category_playbook(c), sort_keys=False, allow_unicode=True, width=120), encoding="utf-8")
    con = duckdb.connect(str(ROOT / "store" / "karna.duckdb"), read_only=True)
    n = 0
    for t in TECHNIQUES:
        pb = technique_playbook(con, t)
        if pb:
            (OUT / "technique" / f"{t}.yaml").write_text(
                "# GENERATED by services/incidents/tools/gen_playbooks.py from ATT&CK ICS + D3FEND; reviewed config.\n"
                + yaml.safe_dump(pb, sort_keys=False, allow_unicode=True, width=120), encoding="utf-8")
            n += 1
    print(f"categories={len(cats)} techniques={n}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
