"""Hermes plugin entry: local vulnerability surveillance with exposure triage."""

from __future__ import annotations

import json
import os

from .core import feeds, inventory, report, store, triage

TOOL_NAMES = ("panoptes_scan", "panoptes_findings", "panoptes_delta", "panoptes_fix_plan")
FIX_COMMANDS = {
    "PyPI": 'python -m pip install --upgrade "{name}>={fixed}"',
    "npm": "npm install -g {name}@{fixed}",
    "Debian": "sudo apt-get install --only-upgrade {name}",
    "Homebrew": "brew upgrade {name}",
    "crates.io": "cargo update -p {name} --precise {fixed}",
    "docker": "docker pull {name}",
}


def data_dir() -> str:
    home = os.environ.get("HERMES_HOME") or os.path.join(os.path.expanduser("~"), ".hermes")
    return os.path.join(home, "plugin-data", "panoptes")


def db_path() -> str:
    return os.path.join(data_dir(), "panoptes.db")


def run_scan(deep: bool = False) -> dict:
    """One full pass: inventory, match, enrich, rank, store."""
    inv = inventory.collect(deep=deep)
    assets = inv["assets"]
    osv_lists, osv_note = feeds.query_osv(assets)
    # zip() is safe only for the assets OSV actually classified; pad the rest
    classified = [a for a in assets if a.get("version") and a.get("ecosystem")
                  in feeds.OSV_ECO.values()]
    rows = []
    for asset, vulns in zip(classified, osv_lists):
        rows.append((asset, vulns))
    kev, kev_note = feeds.kev_set(data_dir())
    cves = sorted({v.get("id", "") for _, vulns in rows for v in vulns
                   if str(v.get("id", "")).startswith("CVE-")})
    epss, epss_note = feeds.epss_map(cves[:400])
    findings = triage.build_findings([a for a, _ in rows], [v for _, v in rows],
                                     kev, epss, inv.get("services", []))
    # keep unclassified assets in the inventory count honestly
    coverage = "; ".join(x for x in (osv_note, kev_note, epss_note) if x)
    stacks = feeds.cvenow_stacks(assets)
    conn = store.connect(db_path())
    scan_id = store.save_scan(conn, inv, findings, coverage)
    rep = report.summary(inv, findings, coverage, stacks)
    rep["scan_id"] = scan_id
    rep["coverage"] = coverage
    return rep


def fix_plan(ecosystem: str, name: str, version: str, fixed: str) -> dict:
    template = FIX_COMMANDS.get(ecosystem)
    if not template:
        return {"error": f"no fix template for ecosystem {ecosystem!r}"}
    target = fixed or "latest"
    command = template.format(name=name, fixed=target)
    return {
        "package": f"{name} {version}",
        "ecosystem": ecosystem,
        "target": target,
        "command": command,
        "dry_run": command + " --dry-run" if ecosystem == "PyPI" else "",
        "verify": "re-scan after the change; Panoptes only calls it fixed when the "
                  "new version no longer matches the advisory",
        "safety": "snapshot or commit first; apply only with a human approval, and "
                  "keep the old version pin for rollback",
    }


def register(ctx) -> None:
    """Wire the four tools. Nothing here touches the network until a tool is called."""

    ctx.register_tool(
        name="panoptes_scan",
        toolset="panoptes",
        schema={
            "name": "panoptes_scan",
            "description": (
                "Inventory this machine's packages, containers and listening ports, "
                "match exact versions through OSV, enrich with CISA KEV and EPSS, "
                "rank findings by real exposure, and store the scan."
            ),
            "parameters": {
                "type": "object",
                "properties": {
                    "deep": {"type": "boolean",
                             "description": "also look at slower sources (containers). Default false."},
                },
            },
        },
        handler=lambda args, **kw: json.dumps(run_scan(bool(args.get("deep")))),
    )

    ctx.register_tool(
        name="panoptes_findings",
        toolset="panoptes",
        schema={
            "name": "panoptes_findings",
            "description": "The findings from the most recent Panoptes scan, highest priority first.",
            "parameters": {
                "type": "object",
                "properties": {
                    "limit": {"type": "integer", "description": "How many to return (default 20)."},
                    "min_priority": {"type": "integer", "description": "Only findings at or above this score."},
                },
            },
        },
        handler=lambda args, **kw: json.dumps(_findings(int(args.get("limit", 20)),
                                                        int(args.get("min_priority", 0)))),
    )

    ctx.register_tool(
        name="panoptes_delta",
        toolset="panoptes",
        schema={
            "name": "panoptes_delta",
            "description": "What changed since the previous scan: new or removed packages and new findings.",
            "parameters": {"type": "object", "properties": {}},
        },
        handler=lambda args, **kw: json.dumps(_delta()),
    )

    ctx.register_tool(
        name="panoptes_fix_plan",
        toolset="panoptes",
        schema={
            "name": "panoptes_fix_plan",
            "description": "A concrete upgrade command for one finding, with a dry run and a verification step.",
            "parameters": {
                "type": "object",
                "properties": {
                    "ecosystem": {"type": "string", "description": "PyPI, npm, Debian, Homebrew, crates.io or docker"},
                    "name": {"type": "string"},
                    "version": {"type": "string", "description": "Currently installed version."},
                    "fixed": {"type": "string", "description": "Minimum fixed version from the advisory."},
                },
                "required": ["ecosystem", "name"],
            },
        },
        handler=lambda args, **kw: json.dumps(fix_plan(
            str(args.get("ecosystem", "")), str(args.get("name", "")),
            str(args.get("version", "")), str(args.get("fixed", "")))),
    )


def _findings(limit: int, min_priority: int) -> dict:
    conn = store.connect(db_path())
    row = store.latest(conn)
    if not row:
        return {"error": "no scan yet; run panoptes_scan first"}
    rows = conn.execute(
        "SELECT vuln_id, package, version, severity, kev, epss, exposure, priority, fixed "
        "FROM findings WHERE scan_id = ? AND priority >= ? ORDER BY priority DESC LIMIT ?",
        (row["id"], min_priority, max(1, min(200, limit)))).fetchall()
    return {"scan_id": row["id"], "findings": [
        {"id": r[0], "package": r[1], "version": r[2], "severity": r[3],
         "kev": bool(r[4]), "epss": r[5], "exposure": r[6], "priority": r[7],
         "fixed": json.loads(r[8] or "[]")} for r in rows]}


def _delta() -> dict:
    conn = store.connect(db_path())
    return store.delta(conn)
