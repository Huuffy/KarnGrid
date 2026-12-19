"""Scanner adapters: each tool's native output -> normalised findings -> one SARIF 2.1.0 document.

Finding: tool, category, rule_id, severity (critical|high|medium|low|info|unknown), cwe[], cve[], aliases[], purl,
package, installed_version, fixed_version, file (repo-relative, posix), line, resource, message, fingerprint,
help_uri, secret_sha256 (secrets only; the secret itself is never stored).
"""
from __future__ import annotations

import hashlib
import json
import re
from pathlib import PurePosixPath
from typing import Any, Callable

SEV_ORDER = ["critical", "high", "medium", "low", "info", "unknown"]
CVE = re.compile(r"^CVE-\d{4}-\d+$", re.I)


def sev_from_cvss(score: float | None) -> str:
    if score is None:
        return "unknown"
    return "critical" if score >= 9 else "high" if score >= 7 else "medium" if score >= 4 else "low" if score > 0 else "info"


def _ver(v: str) -> tuple:
    out = []
    for part in re.split(r"[.\-+]", str(v)):
        m = re.match(r"(\d+)(.*)", part)
        out.append((int(m.group(1)), m.group(2)) if m else (-1, part))
    return tuple(out)


def best_fix(installed: str | None, fixes: list[str]) -> str | None:
    """Smallest fixed version above the installed one, preferring the installed major line (e.g. 1.20.x -> 1.20.9
    rather than 2.4.0)."""
    fixes = sorted(set(f for f in fixes if f), key=_ver)
    if not fixes:
        return None
    if not installed:
        return fixes[0]
    above = [f for f in fixes if _ver(f) > _ver(installed)] or fixes
    same = [f for f in above if _ver(f)[:1] == _ver(installed)[:1]]
    return (same or above)[0]


def rel(path: str | None, root: str | None) -> str | None:
    if not path:
        return None
    p = path.replace("\\", "/")
    if root:
        r = root.replace("\\", "/").rstrip("/")
        if r and r != "." and p.lower().startswith(r.lower() + "/"):
            p = p[len(r) + 1:]
    p = re.sub(r"^\./", "", p).lstrip("/")
    return str(PurePosixPath(p))


def fingerprint(*parts: Any) -> str:
    return hashlib.sha256("|".join("" if p is None else str(p) for p in parts).encode()).hexdigest()[:32]


def _f(tool: str, category: str, rule_id: str, severity: str, **kw: Any) -> dict[str, Any]:
    base = {"tool": tool, "category": category, "rule_id": rule_id, "severity": severity, "cwe": [], "cve": [],
            "aliases": [], "purl": None, "package": None, "installed_version": None, "fixed_version": None,
            "file": None, "line": None, "resource": None, "message": "", "help_uri": None, "secret_sha256": None}
    base.update(kw)
    base["fingerprint"] = fingerprint(tool, rule_id, base["file"], base["line"] if category in ("sast", "secrets") else None,
                                      base["resource"], base["package"], base["installed_version"],
                                      ",".join(sorted(base["aliases"] or base["cve"])) if category == "sca" else None)
    return base


# ---------------------------------------------------------------- SAST
def bandit(doc: dict[str, Any], root: str | None = None) -> list[dict[str, Any]]:
    out = []
    for r in doc.get("results", []):
        cwe = r.get("issue_cwe") or {}
        out.append(_f("bandit", "sast", r["test_id"], r["issue_severity"].lower(),
                      cwe=[f"CWE-{cwe['id']}"] if cwe.get("id") else [], file=rel(r["filename"], root),
                      line=r.get("line_number"), message=f"{r['test_name']}: {r['issue_text']}",
                      help_uri=r.get("more_info"), confidence=r.get("issue_confidence", "").lower()))
    return out


_LEVEL = {"error": "high", "warning": "medium", "note": "low", "none": "info"}


def sarif(doc: dict[str, Any], root: str | None = None, tool: str = "opengrep",
          rule_prefix: str | None = None) -> list[dict[str, Any]]:
    """Generic SARIF 2.1.0 reader (opengrep/semgrep, gitleaks --report-format sarif, checkov sarif ...)."""
    out = []
    for run in doc.get("runs", []):
        rules = {r["id"]: r for r in run.get("tool", {}).get("driver", {}).get("rules", [])}
        for res in run.get("results", []):
            rid = res.get("ruleId", "?")
            rule = rules.get(rid, {})
            props = rule.get("properties", {}) or {}
            tags = props.get("tags", []) or []
            cwe = sorted({m.group(0).upper() for t in tags for m in [re.match(r"CWE-\d+", t, re.I)] if m})
            sec = props.get("security-severity")
            sev = sev_from_cvss(float(sec)) if sec not in (None, "") else _LEVEL.get(res.get("level") or
                                                                                   rule.get("defaultConfiguration", {}).get("level", "warning"), "medium")
            loc = (res.get("locations") or [{}])[0].get("physicalLocation", {})
            short = rid[len(rule_prefix):] if rule_prefix and rid.startswith(rule_prefix) else rid
            out.append(_f(tool, "sast", short, sev, cwe=cwe, file=rel(loc.get("artifactLocation", {}).get("uri"), root),
                          line=loc.get("region", {}).get("startLine"),
                          message=(res.get("message") or {}).get("text", "")[:500], help_uri=rule.get("helpUri")))
    return out


def opengrep(doc: dict[str, Any], root: str | None = None) -> list[dict[str, Any]]:
    prefix = None
    for run in doc.get("runs", []):
        for res in run.get("results", []):
            m = re.match(r"^(.*?opengrep-rules\.)", res.get("ruleId", ""))
            if m:
                prefix = m.group(1)
                break
    return sarif(doc, root, "opengrep", prefix)


# ---------------------------------------------------------------- secrets
def gitleaks(doc: list[dict[str, Any]], root: str | None = None) -> list[dict[str, Any]]:
    out = []
    for r in doc or []:
        secret = r.get("Secret") or ""
        out.append(_f("gitleaks", "secrets", r["RuleID"], "high", cwe=["CWE-798"], file=rel(r.get("File"), root),
                      line=r.get("StartLine"), message=r.get("Description", ""), commit=r.get("Commit") or None,
                      secret_sha256=hashlib.sha256(secret.encode()).hexdigest() if secret else None,
                      secret_preview=(secret[:4] + "…" + str(len(secret))) if secret else None))
    return out


# ---------------------------------------------------------------- SCA
def pip_audit(doc: dict[str, Any], root: str | None = None, manifest: str = "requirements.txt") -> list[dict[str, Any]]:
    out = []
    for d in doc.get("dependencies", []):
        for v in d.get("vulns", []):
            aliases = [v["id"], *v.get("aliases", [])]
            fixes = v.get("fix_versions") or []
            out.append(_f("pip-audit", "sca", v["id"], "unknown", cve=[a for a in aliases if CVE.match(a)],
                          aliases=aliases, package=d["name"], installed_version=d["version"],
                          purl=f"pkg:pypi/{d['name'].lower()}@{d['version']}", fixed_version=fixes[0] if fixes else None,
                          file=manifest, message=(v.get("description") or "")[:500],
                          help_uri=f"https://osv.dev/vulnerability/{v['id']}"))
    return out


def osv_scanner(doc: dict[str, Any], root: str | None = None) -> list[dict[str, Any]]:
    out = []
    for res in doc.get("results", []):
        src = rel((res.get("source") or {}).get("path"), root)
        for p in res.get("packages", []):
            pk = p["package"]
            vulns = {v["id"]: v for v in p.get("vulnerabilities", [])}
            for g in p.get("groups", []) or [{"ids": [k], "aliases": [k]} for k in vulns]:
                ids = g.get("ids") or []
                aliases = sorted(set(g.get("aliases") or ids))
                v = vulns.get(ids[0], {}) if ids else {}
                fixed = best_fix(pk.get("version"), [e["fixed"] for a in v.get("affected", [])
                                                     for r in a.get("ranges", []) for e in r.get("events", []) if "fixed" in e])
                ms = g.get("max_severity")
                try:
                    sev = sev_from_cvss(float(ms)) if ms not in (None, "") else "unknown"
                except ValueError:
                    sev = "unknown"
                purl = (pk.get("purl") or f"pkg:{pk.get('ecosystem', '').lower()}/{pk['name']}@{pk.get('version')}").split("?")[0]
                out.append(_f("osv-scanner", "sca", ids[0] if ids else "?", sev,
                              cve=[a for a in aliases if CVE.match(a)], aliases=aliases, package=pk["name"],
                              installed_version=pk.get("version"), purl=purl, fixed_version=fixed, file=src,
                              ecosystem=pk.get("ecosystem"), message=(v.get("summary") or v.get("details") or "")[:500],
                              help_uri=f"https://osv.dev/vulnerability/{ids[0]}" if ids else None,
                              cvss=float(ms) if ms not in (None, "") and re.match(r"^[\d.]+$", str(ms)) else None))
    return out


def trivy(doc: dict[str, Any], root: str | None = None) -> list[dict[str, Any]]:
    out = []
    for r in doc.get("Results", []) or []:
        target = rel(r.get("Target"), root)
        for v in r.get("Vulnerabilities") or []:
            purl = ((v.get("PkgIdentifier") or {}).get("PURL") or "").split("?")[0] or None
            out.append(_f("trivy", "sca", v["VulnerabilityID"], (v.get("Severity") or "unknown").lower(),
                          cve=[v["VulnerabilityID"]] if CVE.match(v["VulnerabilityID"]) else [],
                          aliases=[v["VulnerabilityID"]], cwe=v.get("CweIDs") or [], package=v.get("PkgName"),
                          installed_version=v.get("InstalledVersion"), fixed_version=(v.get("FixedVersion") or "").split(",")[0].strip() or None,
                          purl=purl, file=target, message=(v.get("Title") or v.get("Description") or "")[:500],
                          help_uri=v.get("PrimaryURL")))
        for m in r.get("Misconfigurations") or []:
            cm = m.get("CauseMetadata") or {}
            out.append(_f("trivy", "iac", m.get("AVDID") or m.get("ID"), (m.get("Severity") or "unknown").lower(),
                          file=target, line=cm.get("StartLine"), resource=cm.get("Resource"),
                          message=f"{m.get('Title')}: {m.get('Message')}"[:500], help_uri=m.get("PrimaryURL"),
                          resolution=m.get("Resolution")))
        for s in r.get("Secrets") or []:
            out.append(_f("trivy", "secrets", s.get("RuleID"), (s.get("Severity") or "high").lower(), cwe=["CWE-798"],
                          file=target, line=s.get("StartLine"), message=s.get("Title", ""),
                          secret_sha256=hashlib.sha256((s.get("Match") or "").encode()).hexdigest()))
    return out


# ---------------------------------------------------------------- IaC
CHECKOV_DEFAULT_SEVERITY = "medium"   # checkov OSS without a platform key reports severity null (disclosed per finding)


def checkov(doc: Any, root: str | None = None) -> list[dict[str, Any]]:
    out = []
    for block in doc if isinstance(doc, list) else [doc]:
        ctype = block.get("check_type")
        for f in (block.get("results") or {}).get("failed_checks", []):
            sev = (f.get("severity") or "").lower()
            out.append(_f("checkov", "secrets" if ctype == "secrets" else "iac", f["check_id"], sev or CHECKOV_DEFAULT_SEVERITY,
                          file=rel(f.get("repo_file_path") or f.get("file_path"), root),
                          line=(f.get("file_line_range") or [None])[0], resource=f.get("resource"),
                          message=f.get("check_name", ""), help_uri=f.get("guideline"), check_type=ctype,
                          severity_source="checkov" if sev else "default (checkov OSS reports none)"))
    return out


ADAPTERS: dict[str, Callable[..., list[dict[str, Any]]]] = {
    "bandit": bandit, "opengrep": opengrep, "gitleaks": gitleaks, "pip-audit": pip_audit,
    "osv-scanner": osv_scanner, "trivy": trivy, "checkov": checkov,
}


def parse(tool: str, raw: bytes | str, root: str | None = None) -> list[dict[str, Any]]:
    text = raw.decode("utf-8", "replace") if isinstance(raw, bytes) else raw
    doc = json.loads(text) if text.strip() else ({} if tool != "gitleaks" else [])
    findings = ADAPTERS[tool](doc, root)
    seen, out = set(), []
    for f in findings:  # dedupe by fingerprint within one run
        if f["fingerprint"] not in seen:
            seen.add(f["fingerprint"])
            out.append(f)
    return out


def to_sarif(findings: list[dict[str, Any]], tool: str, version: str) -> dict[str, Any]:
    level = {"critical": "error", "high": "error", "medium": "warning", "low": "note", "info": "note", "unknown": "warning"}
    rules: dict[str, dict[str, Any]] = {}
    results = []
    for f in findings:
        rules.setdefault(f["rule_id"], {"id": f["rule_id"], "helpUri": f.get("help_uri"),
                                        "properties": {"tags": f.get("cwe", []), "category": f["category"]}})
        loc = {"physicalLocation": {"artifactLocation": {"uri": f.get("file") or f.get("resource") or "."}}}
        if f.get("line"):
            loc["physicalLocation"]["region"] = {"startLine": int(f["line"])}
        results.append({"ruleId": f["rule_id"], "level": level.get(f["severity"], "warning"),
                        "message": {"text": f.get("message") or f["rule_id"]}, "locations": [loc],
                        "partialFingerprints": {"karna/v1": f["fingerprint"]},
                        "properties": {k: f.get(k) for k in ("severity", "cwe", "cve", "purl", "package",
                                                             "installed_version", "fixed_version", "resource")}})
    return {"$schema": "https://json.schemastore.org/sarif-2.1.0.json", "version": "2.1.0",
            "runs": [{"tool": {"driver": {"name": tool, "version": version, "rules": list(rules.values())}},
                      "results": results}]}
