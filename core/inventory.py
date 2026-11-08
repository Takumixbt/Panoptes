"""What is actually on this machine: packages per ecosystem, containers, listeners."""

from __future__ import annotations

import json
import os
import platform
import re
import shutil
import subprocess
import sys

TIMEOUT = 12

#: ecosystem names as OSV spells them
PYPI, NPM, DEB, BREW, CRATES, GO = "PyPI", "npm", "Debian", "Homebrew", "crates.io", "Go"


def _run(cmd: list[str], timeout: float = TIMEOUT) -> str:
    try:
        proc = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)
        return proc.stdout or ""
    except Exception:
        return ""


def _python_assets() -> list[dict]:
    out = _run([sys.executable, "-m", "pip", "list", "--format=json", "--disable-pip-version-check"])
    if not out.strip():
        out = _run(["pip", "list", "--format=json"])
    try:
        rows = json.loads(out or "[]")
    except Exception:
        return []
    return [
        {"ecosystem": PYPI, "name": r["name"], "version": r["version"],
         "source": "pip", "kind": "python"}
        for r in rows if isinstance(r, dict) and r.get("name") and r.get("version")
        # editable/local installs report 0.0.0; matching it invents findings
        # against every advisory that ever named the package
        and r["version"] not in ("0.0.0", "0.0.0.dev0")
    ]


def _npm_assets() -> list[dict]:
    if not shutil.which("npm"):
        return []
    out = _run(["npm", "ls", "-g", "--json", "--depth=0"], timeout=20)
    try:
        data = json.loads(out or "{}")
    except Exception:
        return []
    deps = data.get("dependencies") or {}
    return [
        {"ecosystem": NPM, "name": name, "version": (meta or {}).get("version", ""),
         "source": "npm -g", "kind": "node"}
        for name, meta in deps.items() if isinstance(meta, dict) and meta.get("version")
    ]


def _dpkg_assets() -> list[dict]:
    if not shutil.which("dpkg-query"):
        return []
    out = _run(["dpkg-query", "-W", "-f=${Package}\t${Version}\n"])
    assets = []
    for line in out.splitlines():
        if "\t" not in line:
            continue
        name, version = line.split("\t", 1)
        assets.append({"ecosystem": DEB, "name": name, "version": version.split("-")[0],
                       "source": "dpkg", "kind": "system"})
    return assets


def _brew_assets() -> list[dict]:
    if not shutil.which("brew"):
        return []
    assets = []
    for line in _run(["brew", "list", "--versions"], timeout=25).splitlines():
        parts = line.split()
        if len(parts) >= 2:
            assets.append({"ecosystem": BREW, "name": parts[0], "version": parts[-1],
                           "source": "brew", "kind": "system"})
    return assets


def _container_assets() -> list[dict]:
    if not shutil.which("docker"):
        return []
    images = []
    for line in _run(["docker", "images", "--format", "{{.Repository}}:{{.Tag}}"]).splitlines():
        tag = line.strip()
        if tag and not tag.endswith(":<none>"):
            images.append(tag)
    return [{"ecosystem": "docker", "name": tag, "version": "", "source": "docker images",
             "kind": "container"} for tag in images]


def _listeners() -> list[dict]:
    """Listening TCP sockets with the owning process, from ss or netstat."""
    services: list[dict] = []
    if shutil.which("ss"):
        for line in _run(["ss", "-ltnH"]).splitlines():
            parts = line.split()
            if len(parts) < 4:
                continue
            local = parts[3]
            port = local.rsplit(":", 1)[-1]
            proc = ""
            match = re.search(r'users:\(\("([^"]+)"', line)
            if match:
                proc = match.group(1)
            services.append({"address": local, "port": port, "process": proc, "pid": ""})
    elif shutil.which("netstat"):
        for line in _run(["netstat", "-ano"]).splitlines():
            parts = line.split()
            if len(parts) >= 5 and parts[0].upper() == "TCP" and "LISTEN" in parts[3].upper():
                local = parts[1]
                services.append({"address": local, "port": local.rsplit(":", 1)[-1],
                                 "process": "", "pid": parts[4]})
    return services


def collect(deep: bool = False) -> dict:
    """Inventory this machine. Every collector fails soft: a missing tool is normal."""
    assets = (_python_assets() + _npm_assets() + _dpkg_assets() + _brew_assets()
              + _container_assets())
    seen = set()
    unique = []
    for a in assets:
        key = (a["ecosystem"], a["name"].lower(), a["version"])
        if key in seen:
            continue
        seen.add(key)
        unique.append(a)
    services = _listeners()
    return {
        "host": platform.node(),
        "os": {
            "system": platform.system(),
            "release": platform.release(),
            "machine": platform.machine(),
            "python": platform.python_version(),
        },
        "assets": unique[:3000],
        "services": services[:300],
    }
