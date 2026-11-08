"""Rank findings by what actually reaches this machine, not by CVSS alone."""

from __future__ import annotations

import math

SEV_ORDER = {"critical": 4, "high": 3, "medium": 2, "low": 1, "unknown": 0}
SEV_SCORE = {"critical": 40, "high": 30, "medium": 18, "low": 8, "unknown": 4}
# feeds disagree on words: GitHub says MODERATE, others say MEDIUM
SEV_ALIAS = {"critical": "critical", "high": "high", "important": "high",
             "moderate": "medium", "medium": "medium", "low": "low",
             "trivial": "low", "unknown": "unknown"}


def _roundup(x: float) -> float:
    return math.ceil(x * 10) / 10


_AV = {"N": 0.85, "A": 0.62, "L": 0.55, "P": 0.2}
_AC = {"L": 0.77, "H": 0.44}
_UI = {"N": 0.85, "R": 0.62}
_CIA = {"H": 0.56, "L": 0.22, "N": 0.0}


def cvss3_base(vector: str) -> float:
    """Base score from a CVSS v3.x vector. OSV often ships only the vector."""
    metrics = {}
    for part in str(vector).split("/")[1:]:
        if ":" in part:
            k, v = part.split(":", 1)
            metrics[k] = v
    try:
        s_changed = metrics.get("S") == "C"
        pr = {"N": 0.85, "L": 0.68 if s_changed else 0.62, "H": 0.5 if s_changed else 0.27}[metrics["PR"]]
        iss = 1 - (1 - _CIA[metrics["C"]]) * (1 - _CIA[metrics["I"]]) * (1 - _CIA[metrics["A"]])
        if s_changed:
            impact = 7.52 * (iss - 0.029) - 3.25 * (iss - 0.02) ** 15
        else:
            impact = 6.42 * iss
        exploit = 8.22 * _AV[metrics["AV"]] * _AC[metrics["AC"]] * pr * _UI[metrics["UI"]]
        if impact <= 0:
            return 0.0
        return _roundup(min(impact + exploit, 10.0))
    except Exception:
        return 0.0


def severity_of(vuln: dict) -> str:
    db = vuln.get("database_specific") or {}
    for key in ("severity", "cvss_severity"):
        value = db.get(key) or (vuln.get("ecosystem_specific") or {}).get(key)
        if isinstance(value, str) and value.lower() in SEV_ALIAS:
            return SEV_ALIAS[value.lower()]
    for row in vuln.get("severity") or []:
        score = row.get("score") or ""
        base = cvss3_base(score) if str(score).startswith("CVSS:") else None
        if base is None:
            try:
                base = float(str(score).split("/")[0])
            except Exception:
                continue
        if base >= 9:
            return "critical"
        if base >= 7:
            return "high"
        if base >= 4:
            return "medium"
        if base > 0:
            return "low"
    return "unknown"


def fixed_versions(vuln: dict, ecosystem: str, name: str) -> list[str]:
    out: list[str] = []
    for affected in vuln.get("affected") or []:
        pkg = affected.get("package") or {}
        if pkg.get("ecosystem") and pkg["ecosystem"] != ecosystem:
            continue
        if pkg.get("name") and pkg["name"].lower() != name.lower():
            continue
        for rng in affected.get("ranges") or []:
            for event in rng.get("events") or []:
                fixed = event.get("fixed")
                if fixed and fixed not in out:
                    out.append(str(fixed))
    return out


def exposure_of(asset: dict, services: list[dict]) -> str:
    """reachable > container > local. The reason is stored, not just the label."""
    if asset.get("kind") == "container":
        return "container"
    name = (asset.get("name") or "").lower()
    for svc in services or []:
        proc = (svc.get("process") or "").lower()
        if proc and (name in proc or proc in name):
            return "reachable"
    return "local"


def priority(severity: str, kev: bool, epss: float, exposure: str) -> int:
    score = SEV_SCORE.get(severity, 4)
    if kev:
        score += 30
    score += int(min(1.0, max(0.0, epss)) * 25)
    score += {"reachable": 20, "container": 10}.get(exposure, 0)
    return max(0, min(100, score))


def build_findings(assets: list[dict], osv_results: list[list[dict]], kev: set[str],
                   epss: dict[str, float], services: list[dict]) -> list[dict]:
    findings: list[dict] = []
    for asset, vulns in zip(assets, osv_results):
        for vuln in vulns:
            vid = vuln.get("id") or ""
            aliases = vuln.get("aliases") or []
            cves = [vid] + [a for a in aliases if a.startswith("CVE-")]
            sev = severity_of(vuln)
            is_kev = any(c in kev for c in cves)
            score = max([epss.get(c, 0.0) for c in cves] + [0.0])
            exp = exposure_of(asset, services)
            findings.append({
                "id": vid,
                "aliases": aliases,
                "package": asset.get("name"),
                "version": asset.get("version"),
                "ecosystem": asset.get("ecosystem"),
                "source": asset.get("source"),
                "severity": sev,
                "kev": is_kev,
                "epss": round(score, 4),
                "exposure": exp,
                "fixed": fixed_versions(vuln, asset.get("ecosystem", ""), asset.get("name", "")),
                "priority": priority(sev, is_kev, score, exp),
                "summary": (vuln.get("summary") or "")[:240],
            })
    findings.sort(key=lambda f: (-f["priority"], f["package"] or ""))
    return findings
