"""SQLite history: what was on the machine, what matched, and what changed."""

from __future__ import annotations

import json
import os
import sqlite3
import time

SCHEMA = """
CREATE TABLE IF NOT EXISTS scans (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  ts REAL NOT NULL,
  host TEXT,
  coverage TEXT,
  summary TEXT
);
CREATE TABLE IF NOT EXISTS assets (
  scan_id INTEGER NOT NULL,
  ecosystem TEXT,
  name TEXT,
  version TEXT,
  source TEXT,
  kind TEXT,
  PRIMARY KEY (scan_id, ecosystem, name, version)
);
CREATE TABLE IF NOT EXISTS findings (
  scan_id INTEGER NOT NULL,
  vuln_id TEXT,
  package TEXT,
  version TEXT,
  severity TEXT,
  kev INTEGER,
  epss REAL,
  exposure TEXT,
  priority INTEGER,
  fixed TEXT,
  PRIMARY KEY (scan_id, vuln_id, package, version)
);
"""


def connect(path: str) -> sqlite3.Connection:
    os.makedirs(os.path.dirname(path) or ".", exist_ok=True)
    conn = sqlite3.connect(path)
    conn.executescript(SCHEMA)
    return conn


def save_scan(conn: sqlite3.Connection, inventory: dict, findings: list[dict],
              coverage: str) -> int:
    cur = conn.execute(
        "INSERT INTO scans (ts, host, coverage, summary) VALUES (?, ?, ?, ?)",
        (time.time(), inventory.get("host", ""), coverage,
         json.dumps({"assets": len(inventory.get("assets", [])), "findings": len(findings)})))
    scan_id = int(cur.lastrowid)
    conn.executemany(
        "INSERT OR IGNORE INTO assets (scan_id, ecosystem, name, version, source, kind) "
        "VALUES (?, ?, ?, ?, ?, ?)",
        [(scan_id, a.get("ecosystem"), a.get("name"), a.get("version"),
          a.get("source"), a.get("kind")) for a in inventory.get("assets", [])])
    conn.executemany(
        "INSERT OR IGNORE INTO findings "
        "(scan_id, vuln_id, package, version, severity, kev, epss, exposure, priority, fixed) "
        "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
        [(scan_id, f.get("id"), f.get("package"), f.get("version"), f.get("severity"),
          int(bool(f.get("kev"))), float(f.get("epss") or 0), f.get("exposure"),
          int(f.get("priority") or 0), json.dumps(f.get("fixed") or [])) for f in findings])
    conn.commit()
    return scan_id


def _scan_ids(conn: sqlite3.Connection) -> list[int]:
    rows = conn.execute("SELECT id FROM scans ORDER BY id DESC LIMIT 2").fetchall()
    return [r[0] for r in rows]


def delta(conn: sqlite3.Connection) -> dict:
    """What changed between the last two scans: new assets, gone assets, new findings."""
    ids = _scan_ids(conn)
    if len(ids) < 2:
        return {"message": "need two scans before a delta is meaningful", "scans": len(ids)}
    cur, prev = ids[0], ids[1]

    def assets_of(scan_id: int) -> set[tuple]:
        return set(conn.execute(
            "SELECT ecosystem, name, version FROM assets WHERE scan_id = ?", (scan_id,)))

    def findings_of(scan_id: int) -> set[tuple]:
        return set(conn.execute(
            "SELECT vuln_id, package, version FROM findings WHERE scan_id = ?", (scan_id,)))

    a_now, a_before = assets_of(cur), assets_of(prev)
    f_now, f_before = findings_of(cur), findings_of(prev)
    return {
        "scans": 2,
        "current_scan": cur,
        "previous_scan": prev,
        "new_assets": sorted(["|".join(x) for x in a_now - a_before])[:100],
        "removed_assets": sorted(["|".join(x) for x in a_before - a_now])[:100],
        "new_findings": sorted(["|".join(x) for x in f_now - f_before])[:100],
        "fixed_findings": sorted(["|".join(x) for x in f_before - f_now])[:100],
    }


def latest(conn: sqlite3.Connection) -> dict | None:
    row = conn.execute("SELECT id, ts, host, coverage, summary FROM scans "
                       "ORDER BY id DESC LIMIT 1").fetchone()
    if not row:
        return None
    return {"id": row[0], "ts": row[1], "host": row[2], "coverage": row[3],
            "summary": json.loads(row[4] or "{}")}
