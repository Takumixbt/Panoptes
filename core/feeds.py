"""Feeds: OSV for range matching, CISA KEV for exploitation, EPSS for probability."""

from __future__ import annotations

import json
import os
import time
import urllib.request

OSV_BATCH = "https://api.osv.dev/v1/querybatch"
KEV_URL = ("https://www.cisa.gov/sites/default/files/feeds/"
           "known_exploited_vulnerabilities.json")
EPSS_URL = "https://api.first.org/data/v1/epss"
CVENOW_STACKS = "https://cve.now/api/v1/stacks"

OSV_ECO = {"pypi": "PyPI", "npm": "npm", "debian": "Debian", "homebrew": "Homebrew",
           "crates.io": "crates.io", "go": "Go", "maven": "Maven", "nuget": "NuGet",
           "rubygems": "RubyGems", "packagist": "Packagist"}
KEV_TTL = 12 * 3600


def _post_json(url: str, payload: dict, timeout: float = 30.0,
               headers: dict | None = None) -> dict:
    data = json.dumps(payload).encode("utf-8")
    req = urllib.request.Request(url, data=data, method="POST",
                                 headers={"Content-Type": "application/json", **(headers or {})})
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        return json.loads(resp.read().decode("utf-8"))


def _get_json(url: str, timeout: float = 30.0) -> dict:
    req = urllib.request.Request(url, headers={"Accept": "application/json"})
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        return json.loads(resp.read().decode("utf-8"))


_VULN_CACHE: dict[str, dict] = {}


def _hydrate(vuln_id: str, timeout: float = 20.0) -> dict:
    """querybatch returns only {id, modified}; fetch the full record once."""
    hit = _VULN_CACHE.get(vuln_id)
    if hit is not None:
        return hit
    try:
        data = _get_json(f"https://api.osv.dev/v1/vulns/{vuln_id}", timeout=timeout)
        if isinstance(data, dict) and data.get("id"):
            _VULN_CACHE[vuln_id] = data
            return data
    except Exception:
        pass
    return {"id": vuln_id}


def query_osv(assets: list[dict], chunk: int = 500, hydrate_limit: int = 400) -> tuple[list[list[dict]], str]:
    """Match exact versions through OSV. Returns (per-asset full vulns, coverage note)."""
    results: list[list[dict]] = []
    note = "OSV: matched"
    usable = [a for a in assets if a.get("ecosystem") in OSV_ECO.values() and a.get("version")]
    for start in range(0, len(usable), chunk):
        part = usable[start:start + chunk]
        payload = {"queries": [
            {"package": {"ecosystem": a["ecosystem"], "name": a["name"]},
             "version": a["version"]} for a in part
        ]}
        try:
            data = _post_json(OSV_BATCH, payload)
        except Exception as exc:
            note = f"OSV: unavailable ({type(exc).__name__})"
            results.extend([[] for _ in part])
            continue
        for row in data.get("results", []):
            ids = [v.get("id") for v in (row.get("vulns") or []) if v.get("id")]
            full = []
            for vid in ids[:hydrate_limit]:
                full.append(_hydrate(vid))
            results.append(full)
    return results, note


def _cache_path(data_dir: str, name: str) -> str:
    os.makedirs(data_dir, exist_ok=True)
    return os.path.join(data_dir, name)


def kev_set(data_dir: str) -> tuple[set[str], str]:
    """The CISA Known Exploited Vulnerabilities catalogue, cached for 12 hours."""
    path = _cache_path(data_dir, "kev.json")
    try:
        if os.path.exists(path) and time.time() - os.path.getmtime(path) < KEV_TTL:
            with open(path, encoding="utf-8") as fh:
                return set(json.load(fh)), "KEV: cached"
    except Exception:
        pass
    try:
        data = _get_json(KEV_URL, timeout=40)
        ids = {v.get("cveID") for v in data.get("vulnerabilities", []) if v.get("cveID")}
        with open(path, "w", encoding="utf-8") as fh:
            json.dump(sorted(ids), fh)
        return ids, "KEV: fetched"
    except Exception as exc:
        return set(), f"KEV: unavailable ({type(exc).__name__})"


def epss_map(cves: list[str], chunk: int = 100) -> tuple[dict[str, float], str]:
    """EPSS probability per CVE, in batches."""
    out: dict[str, float] = {}
    note = "EPSS: matched"
    for start in range(0, len(cves), chunk):
        part = cves[start:start + chunk]
        url = EPSS_URL + "?cve=" + ",".join(part)
        try:
            data = _get_json(url, timeout=30)
        except Exception as exc:
            note = f"EPSS: unavailable ({type(exc).__name__})"
            continue
        for row in data.get("data", []):
            try:
                out[row["cve"]] = float(row["epss"])
            except Exception:
                continue
    return out, note


def _lockfile_for(ecosystem: str, assets: list[dict]) -> tuple[str, str]:
    if ecosystem == "PyPI":
        return "requirements.txt", "".join(f"{a['name']}=={a['version']}\n" for a in assets)
    if ecosystem == "npm":
        packages = {"": {"name": "panoptes-stack", "version": "0.0.0"},
                    **{f"node_modules/{a['name']}": {"version": a["version"]} for a in assets}}
        return "package-lock.json", json.dumps(
            {"name": "panoptes-stack", "lockfileVersion": 3, "packages": packages})
    if ecosystem == "crates.io":
        body = "".join(f'[[package]]\nname = "{a["name"]}"\nversion = "{a["version"]}"\n\n'
                       for a in assets)
        return "Cargo.lock", f'version = 3\n\n{body}'
    return "", ""


def cvenow_stacks(assets: list[dict], timeout: float = 40.0) -> dict:
    """Optional enrichment: cve.now accepts a lockfile and returns a stack id and count.

    A failure here is not a scan failure: OSV is the primary matcher.
    """
    by_eco: dict[str, list[dict]] = {}
    for a in assets:
        if a.get("ecosystem") in ("PyPI", "npm", "crates.io") and a.get("version"):
            by_eco.setdefault(a["ecosystem"], []).append(a)
    stacks = {}
    for eco, group in by_eco.items():
        name, content = _lockfile_for(eco, group)
        if not name:
            continue
        try:
            req = urllib.request.Request(
                CVENOW_STACKS, data=content.encode("utf-8"), method="POST",
                headers={"Content-Type": "text/plain", "X-Lockfile-Name": name})
            with urllib.request.urlopen(req, timeout=timeout) as resp:
                data = json.loads(resp.read().decode("utf-8"))
            stacks[eco] = {"id": data.get("id"), "count": data.get("count"),
                           "report": "https://cve.now" + str(data.get("reportHref", ""))}
        except Exception as exc:
            stacks[eco] = {"error": f"{type(exc).__name__}: {exc}"}
    return stacks
