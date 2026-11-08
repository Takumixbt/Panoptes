"""Turn a scan into something a human reads in ten seconds."""

from __future__ import annotations


def summary(inventory: dict, findings: list[dict], coverage: str,
            stacks: dict | None = None) -> dict:
    by_sev = {}
    for f in findings:
        by_sev[f["severity"]] = by_sev.get(f["severity"], 0) + 1
    top = findings[:10]
    return {
        "host": inventory.get("host"),
        "assets": len(inventory.get("assets", [])),
        "services": len(inventory.get("services", [])),
        "findings": len(findings),
        "by_severity": by_sev,
        "kev": sum(1 for f in findings if f["kev"]),
        "reachable": sum(1 for f in findings if f["exposure"] == "reachable"),
        "top": top,
        "coverage": coverage,
        "cvenow": stacks or {},
    }


def text(report: dict) -> str:
    lines = [
        f"Panoptes: {report['host']} — {report['assets']} packages, "
        f"{report['services']} listening services",
        f"{report['findings']} findings "
        f"({report.get('by_severity', {})}); KEV {report.get('kev', 0)}, "
        f"reachable {report.get('reachable', 0)}",
    ]
    for f in report.get("top", [])[:5]:
        lines.append(
            f"  [{f['priority']:>2}] {f['package']} {f['version']} — {f['id']} "
            f"{f['severity']} ({f['exposure']}), fixed {', '.join(f['fixed'][:2]) or 'unknown'}")
    lines.append(f"coverage: {report.get('coverage', '')}")
    return "\n".join(lines)
