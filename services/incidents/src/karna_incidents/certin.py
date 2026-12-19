"""CERT-In incident report: field mapping (checked against the 2023 form) and the ReportLab PDF.

`FORM_FIELDS` is the ordered list of form fields; `build_payload()` maps every one from the incident, its
assets (fleet__device), the C-CMP PoC contact and config/playbooks/certin_form.yaml. A value that Karna does not
hold is stated as such ("Not recorded in Karna asset inventory"), never invented. The PDF is generated with
`invariant=1` so identical payloads give identical bytes (golden test, ledger notarisation).
"""
from __future__ import annotations

import hashlib
import io
from datetime import datetime, timezone
from typing import Any
from zoneinfo import ZoneInfo

import yaml

from .catalog import PLAYBOOK_DIR

IST = ZoneInfo("Asia/Kolkata")
NOT_RECORDED = "Not recorded in Karna asset inventory"

FORM_FIELDS: list[tuple[str, str]] = [
    ("report_id", "Karna report reference"),
    ("reporter_type", "Reporter type"),
    ("poc_name", "Point of Contact: name"),
    ("poc_designation", "Point of Contact: role / designation"),
    ("poc_organisation", "Point of Contact: organisation"),
    ("poc_phone", "Point of Contact: phone / mobile"),
    ("poc_address", "Point of Contact: address"),
    ("poc_email", "Point of Contact: email"),
    ("affected_entity", "Affected entity (owner / control area)"),
    ("incident_type", "Incident type (Annexure I category)"),
    ("critical_to_mission", "Critical to mission (Y/N)"),
    ("critical_details", "Critical to mission: details"),
    ("domain_url", "Affected domain / URL"),
    ("ip_address", "Affected IP address"),
    ("os", "Operating system"),
    ("make_model", "Make / model"),
    ("application", "Application / firmware version"),
    ("location", "Location (city / region / country)"),
    ("network_isp", "Network / ISP (primary communication)"),
    ("description", "Incident description"),
    ("attack_techniques", "MITRE ATT&CK techniques"),
    ("occurrence_time", "Time of occurrence (IST)"),
    ("detection_time", "Time of detection (IST)"),
    ("noticed_time", "Time noticed (IST; 6 h clock start)"),
    ("certin_due", "CERT-In report due (IST)"),
    ("sabotage", "Sabotage on critical/protected system (24 h report)"),
    ("actions_taken", "Actions taken so far"),
    ("evidence", "Evidence preserved (count / Merkle root)"),
]


# The form's sections, in the order of the CERT-In 2023 reporting form: reporter and point of contact, then the
# incident (entity, Annexure I type, criticality), the affected system, what happened and when, and the response.
# The UI shows one tab per section; the PDF numbers the fields in this order.
SECTIONS: list[tuple[str, list[str]]] = [
    ("Reporter and point of contact", ["report_id", "reporter_type", "poc_name", "poc_designation", "poc_organisation",
                                       "poc_phone", "poc_address", "poc_email"]),
    ("Incident", ["affected_entity", "incident_type", "critical_to_mission", "critical_details"]),
    ("Affected system", ["domain_url", "ip_address", "os", "make_model", "application", "location", "network_isp"]),
    ("What happened and when", ["description", "attack_techniques", "occurrence_time", "detection_time", "noticed_time",
                                "certin_due", "sabotage"]),
    ("Response and evidence", ["actions_taken", "evidence"]),
]
# Who filled a field: Karna's own data, nobody yet (the reporting officer must), the officer, or a demo default.
STATUS_KARNA, STATUS_NEEDS, STATUS_ENTERED, STATUS_DEMO = "karna", "needs_input", "entered", "demo"
assert sorted(k for _, ks in SECTIONS for k in ks) == sorted(k for k, _ in FORM_FIELDS), "every field is in one section"


def form_settings() -> dict[str, Any]:
    return yaml.safe_load((PLAYBOOK_DIR / "certin_form.yaml").read_text(encoding="utf-8"))


def ist(ts: float | None) -> str:
    if ts is None:
        return "Not known"
    return datetime.fromtimestamp(ts, timezone.utc).astimezone(IST).strftime("%d/%m/%Y %H:%M")


def build_payload(inc: dict[str, Any], *, category: dict[str, Any], devices: list[dict[str, Any]],
                  locations: list[str], poc: dict[str, Any] | None, steps_done: list[str],
                  evidence: tuple[int, str | None], techniques: list[dict[str, Any]], version: int) -> dict[str, Any]:
    cfg = form_settings()
    crit = max((int(d.get("criticality") or 0) for d in devices), default=0)
    critical = bool(inc["on_critical_system"]) or crit >= 4

    def join(vals: list[Any]) -> str:
        vs = sorted({str(v) for v in vals if v not in (None, "", "nan")})
        return "; ".join(vs) if vs else NOT_RECORDED

    tech_txt = "; ".join(f"{t['id']}{' (' + t['current_id'] + ')' if t['current_id'] != t['id'] else ''}"
                         f"{' ' + t['name'] if t.get('name') else ''}" for t in techniques) or "None identified"
    fields = {
        "report_id": f"{inc['id']}-v{version}",
        "reporter_type": cfg["reporter_type"],
        "poc_name": poc["name"] if poc else NOT_RECORDED,
        "poc_designation": poc["designation"] if poc else NOT_RECORDED,
        "poc_organisation": poc["organisation"] if poc else NOT_RECORDED,
        "poc_phone": poc["phone"] if poc else NOT_RECORDED,
        "poc_address": poc["address"] if poc else NOT_RECORDED,
        "poc_email": poc["email"] if poc else NOT_RECORDED,
        "affected_entity": " / ".join(x for x in (inc.get("owner"), f"SLDC {inc['sldc_code']}" if inc.get("sldc_code") else None,
                                                  f"RLDC {inc['region']}" if inc.get("region") else None) if x) or "NLDC (national)",
        "incident_type": f"({category['roman']}) {category['title']}",
        "critical_to_mission": "Y" if critical else "N",
        "critical_details": (f"Max asset criticality {crit}/5; critical system flag {'set' if inc['on_critical_system'] else 'not set'}; "
                             f"protected system {'yes' if inc['on_protected_system'] else 'no'}"),
        "domain_url": ("Not applicable: none of the affected devices is internet-facing (asset inventory)"
                       if devices and not any(d.get("internet_exposed") for d in devices) else NOT_RECORDED),
        "ip_address": join([d.get("ip") for d in devices]),
        "os": join([d.get("os") for d in devices]),
        "make_model": join([f"{d.get('vendor')} {d.get('model')}" for d in devices if d.get("vendor")]),
        "application": join([f"{d.get('class')} firmware {d.get('firmware_version')}" for d in devices if d.get("firmware_version")]),
        "location": ("; ".join(locations) + "; India") if locations else "India",
        "network_isp": join([f"{d.get('network_zone')} ({d.get('protocols')})" for d in devices if d.get("network_zone")]),
        "description": (inc.get("summary") or inc["title"]).strip()[:1500],
        "attack_techniques": tech_txt,
        "occurrence_time": ist(inc.get("occurred_at")),
        "detection_time": ist(inc.get("detected_at")),
        "noticed_time": ist(inc.get("noticed_at")),
        "certin_due": ist(inc.get("certin_due_at")),
        "sabotage": ("Yes; due " + ist(inc.get("sabotage_due_at"))) if inc["is_sabotage"] else "No",
        "actions_taken": "; ".join(steps_done) if steps_done else "Triage in progress",
        "evidence": f"{evidence[0]} item(s); Merkle root {evidence[1] or 'n/a'}",
    }
    assert [k for k, _ in FORM_FIELDS] == list(fields), "every form field must be mapped"
    return {"form": cfg["form_title"], "basis": cfg["basis"], "incident_id": inc["id"], "version": version,
            "certin_category": inc.get("certin_category"),
            "fields": [{"key": k, "label": label, "value": fields[k],
                        "status": STATUS_NEEDS if fields[k] == NOT_RECORDED else STATUS_KARNA} for k, label in FORM_FIELDS]}


def _categories() -> dict[int, str]:
    from karna_common.settings import ROOT
    raw = yaml.safe_load((ROOT / "config" / "certin_categories.yaml").read_text(encoding="utf-8"))["categories"]
    return {int(k): v for k, v in raw.items()}


ROMAN = ["i", "ii", "iii", "iv", "v", "vi", "vii", "viii", "ix", "x", "xi", "xii", "xiii", "xiv", "xv", "xvi", "xvii",
         "xviii", "xix", "xx"]


def _box(on: bool) -> str:
    return "[X]" if on else "[ ]"   # printed tick boxes: plain text survives copying and parsing


def render_pdf(payload: dict[str, Any]) -> bytes:
    """The report laid out like the CERT-In form: a title block, numbered fields in the form's order, the full
    Annexure I list with the chosen type ticked, Yes/No boxes, and the declaration with signature lines. Cells the
    reporting officer still has to fill are shaded amber; demo defaults are shaded blue and footnoted."""
    from reportlab.lib import colors
    from reportlab.lib.pagesizes import A4
    from reportlab.lib.styles import getSampleStyleSheet
    from reportlab.lib.units import mm
    from reportlab.platypus import Paragraph, SimpleDocTemplate, Spacer, Table, TableStyle
    from xml.sax.saxutils import escape

    cfg = form_settings()
    by_key = {f["key"]: f for f in payload["fields"]}
    ref = str(by_key["report_id"]["value"])
    buf = io.BytesIO()

    def footer(canvas: Any, doc_: Any) -> None:
        canvas.saveState()
        canvas.setFont("Helvetica", 7.5)
        canvas.setFillColor(colors.grey)
        canvas.drawString(15 * mm, 9 * mm, f"CERT-In incident report {ref}")
        canvas.drawRightString(A4[0] - 15 * mm, 9 * mm, f"Page {doc_.page}")
        canvas.restoreState()

    doc = SimpleDocTemplate(buf, pagesize=A4, leftMargin=15 * mm, rightMargin=15 * mm, topMargin=14 * mm,
                            bottomMargin=16 * mm, title=f"CERT-In incident report {payload['incident_id']}",
                            author="Project Karna", subject=payload["form"], creator="Project Karna incidents",
                            invariant=1)
    ss = getSampleStyleSheet()
    cell = ss["BodyText"].clone("cell", fontSize=8.5, leading=10.5)
    head = ss["BodyText"].clone("head", fontSize=8.5, leading=10.5, fontName="Helvetica-Bold")
    num = ss["BodyText"].clone("num", fontSize=8.5, leading=10.5, fontName="Helvetica-Bold", alignment=1)
    small = ss["BodyText"].clone("small", fontSize=7.5, leading=9.5)
    title = ss["Title"].clone("t", fontSize=13.5, leading=16, spaceAfter=2)
    sub = ss["BodyText"].clone("sub", fontSize=8, leading=10, alignment=1)
    note = ss["Italic"].clone("note", fontSize=7.5, leading=9.5)
    sect = ss["BodyText"].clone("sect", fontSize=9.5, leading=12, fontName="Helvetica-Bold", textColor=colors.white)
    amber, blue, head_bg = colors.HexColor("#FFF1C2"), colors.HexColor("#DCEBFF"), colors.HexColor("#1F3A5F")

    story: list[Any] = [
        Paragraph(escape(payload["form"]), title),
        Paragraph(escape(f"To be reported within 6 hours of noticing the incident. {payload['basis']}"), sub),
        Spacer(1, 2 * mm)]
    meta = Table([[Paragraph(f"<b>To:</b> {escape(cfg['certin_email'])}", small),
                   Paragraph(f"<b>Copy:</b> {escape(cfg['csirt_power_email'])}", small),
                   Paragraph(f"<b>Report reference:</b> {escape(ref)}", small)]],
                 colWidths=[60 * mm, 60 * mm, 60 * mm])
    meta.setStyle(TableStyle([("BOX", (0, 0), (-1, -1), 0.5, colors.grey), ("VALIGN", (0, 0), (-1, -1), "MIDDLE")]))
    story += [meta, Spacer(1, 3 * mm)]

    n = 0
    demo_used = needs = False
    for si, (sec_title, keys) in enumerate(SECTIONS):
        bar = Table([[Paragraph(escape(f"{chr(65 + si)}. {sec_title}"), sect)]], colWidths=[180 * mm])
        bar.setStyle(TableStyle([("BACKGROUND", (0, 0), (-1, -1), head_bg), ("TOPPADDING", (0, 0), (-1, -1), 3),
                                 ("BOTTOMPADDING", (0, 0), (-1, -1), 3)]))
        rows: list[list[Any]] = []
        shade: list[tuple[Any, ...]] = []
        for k in keys:
            if k not in by_key or k == "report_id":
                continue
            f = by_key[k]
            n += 1
            st = f.get("status", STATUS_KARNA)
            rows.append([Paragraph(str(n), num), Paragraph(escape(f["label"]), head),
                         Paragraph(escape(str(f["value"])), cell)])
            if st == STATUS_NEEDS:
                shade.append(("BACKGROUND", (2, len(rows) - 1), (2, len(rows) - 1), amber))
                needs = True
            elif st == STATUS_DEMO:
                shade.append(("BACKGROUND", (2, len(rows) - 1), (2, len(rows) - 1), blue))
                demo_used = True
            if k in ("critical_to_mission", "sabotage"):
                yes = str(f["value"]).strip().lower().startswith("y")
                rows.append(["", Paragraph("Tick one", small),
                             Paragraph(f"{_box(yes)} Yes&nbsp;&nbsp;&nbsp; {_box(not yes)} No", cell)])
        t = Table(rows, colWidths=[9 * mm, 55 * mm, 116 * mm])
        t.setStyle(TableStyle([("GRID", (0, 0), (-1, -1), 0.4, colors.grey), ("VALIGN", (0, 0), (-1, -1), "TOP"),
                               ("BACKGROUND", (0, 0), (1, -1), colors.whitesmoke)] + shade))
        story += [bar, t]
        if "incident_type" in keys:
            cats, chosen = _categories(), payload.get("certin_category")
            items: list[Any] = [Paragraph(f"{_box(c == chosen)} ({ROMAN[c - 1]}) {escape(txt)}", small)
                                for c, txt in sorted(cats.items())]
            items.append(Paragraph(f"{_box(chosen is None)} Any other cyber security incident (describe it under "
                                   "'Incident description')", small))
            half = (len(items) + 1) // 2
            grid = [[items[r], items[r + half] if r + half < len(items) else ""] for r in range(half)]
            ann = Table([[Paragraph("<b>Annexure I: type of cyber security incident</b> (the applicable one is ticked)",
                                    small), ""]] + grid, colWidths=[90 * mm, 90 * mm])
            ann.setStyle(TableStyle([("BOX", (0, 0), (-1, -1), 0.4, colors.grey), ("SPAN", (0, 0), (1, 0)),
                                     ("VALIGN", (0, 0), (-1, -1), "TOP"),
                                     ("BACKGROUND", (0, 0), (-1, 0), colors.whitesmoke)]))
            story.append(ann)
        story.append(Spacer(1, 3 * mm))

    sign = Table([[Paragraph("<b>Declaration</b><br/>I confirm that the information above is correct to the best of my "
                             "knowledge as of the time of reporting, and that further details will be shared with CERT-In "
                             "as the investigation progresses.", cell), ""],
                  [Paragraph(f"Name: {escape(str(by_key['poc_name']['value']))}", cell),
                   Paragraph(f"Designation: {escape(str(by_key['poc_designation']['value']))}", cell)],
                  [Paragraph("Signature:<br/><br/><br/>", cell), Paragraph("Date and time (IST):<br/><br/><br/>", cell)],
                  [Paragraph("Place:", cell), Paragraph("Organisation seal:", cell)]],
                 colWidths=[90 * mm, 90 * mm])
    sign.setStyle(TableStyle([("GRID", (0, 0), (-1, -1), 0.4, colors.grey), ("SPAN", (0, 0), (1, 0)),
                              ("VALIGN", (0, 0), (-1, -1), "TOP")]))
    story += [sign, Spacer(1, 3 * mm)]
    notes = []
    if needs:
        notes.append("Amber cells: Karna does not hold this value; the reporting officer fills it in before sending.")
    if demo_used:
        notes.append("Blue cells: demo default values (config/playbooks/certin_form.yaml), not real data; replace "
                     "them before sending a real report.")
    notes.append(f"Send to {cfg['certin_email']} (copy {cfg['csirt_power_email']}). Generated by Project Karna as a "
                 "draft for the CERT-In Point of Contact; Karna never sends it automatically.")
    story += [Paragraph(escape(x), note) for x in notes]
    doc.build(story, onFirstPage=footer, onLaterPages=footer)
    return buf.getvalue()


def sha256(b: bytes) -> str:
    return hashlib.sha256(b).hexdigest()


def email_draft(payload: dict[str, Any], pdf_sha: str, filename: str) -> dict[str, Any]:
    cfg = form_settings()
    f = {x["key"]: x["value"] for x in payload["fields"]}
    return {"to": [cfg["certin_email"]], "cc": [cfg["csirt_power_email"]],
            "subject": f"Cyber security incident report {f['report_id']}: {f['incident_type'][:80]}",
            "body": (f"Dear CERT-In,\n\nPlease find attached the incident report {f['report_id']} under the CERT-In "
                     f"Directions of 28 April 2022.\nIncident type: {f['incident_type']}\nOccurred: {f['occurrence_time']} IST; "
                     f"noticed: {f['noticed_time']} IST.\nAffected entity: {f['affected_entity']}\n\nPoint of Contact: "
                     f"{f['poc_name']}, {f['poc_designation']}, {f['poc_email']}\n"),
            "attachments": [{"filename": filename, "sha256": pdf_sha}],
            "status": "draft_only", "note": "Demo mode and Karna policy: drafts are never sent automatically."}
