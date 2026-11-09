# Panoptes

Continuous, local vulnerability surveillance for the machine you are actually
sitting at. Panoptes builds an inventory of what is installed and listening,
matches exact versions against OSV, enriches with CISA KEV and EPSS, ranks the
result by **real exposure** rather than CVSS alone, and keeps a history so it can
tell you what changed since yesterday.

Named for Argus Panoptes, the hundred-eyed watchman.

## What it does

- **Inventory** — pip, npm (global), dpkg, Homebrew, Docker images, listening TCP
  sockets with their owning process, OS and Python version.
- **Match** — exact `package@version` through OSV's querybatch, so ecosystem
  version ranges are evaluated by the feed, never by hand.
- **Enrich** — CISA KEV (exploited in the wild, cached 12 hours), EPSS
  probability, fixed versions per advisory, and optional cve.now stack checks
  when that service is reachable.
- **Triage** — a finding is `reachable` when a listening process matches it,
  `container` when it comes from an image, `local` otherwise. Priority combines
  severity, KEV, EPSS and exposure, and the reason is stored with the number.
- **Delta** — compares the two most recent scans: new packages, removed
  packages, new findings, fixed findings. Alerting on deltas is what keeps a
  24/7 watch readable.
- **Fix plan** — the exact upgrade command for the affected ecosystem, a dry-run
  where the tool supports one, and an explicit re-scan as the only proof that it
  worked.

## How a scan runs

```
collect()            pip, npm -g, dpkg, brew, docker images,
                     listening TCP + owning process, OS, python
   ↓
query_osv(assets)    batches of 500 package@version → OSV, then hydrate
                     up to 400 advisories for summaries and fixed versions
   ↓
enrich               CISA KEV set (cached 12 h) + EPSS probabilities
   ↓
triage               reachable | container | local, then
                     priority = severity + KEV + EPSS + exposure,
                     and the reason string for that number is stored
   ↓
save_scan()          one SQLite row per scan; assets and findings keyed
                     by scan_id
   ↓
delta()              compares the two newest scans: new/removed packages,
                     new/fixed findings
```

Everything lands in one file: `<plugin-data>/panoptes/panoptes.db`
(`%LOCALAPPDATA%\hermes\plugin-data\panoptes\panoptes.db` on Windows), tables
`scans`, `assets`, `findings`. That is what makes `panoptes_delta` and the fix
plan possible across sessions — nothing lives in memory, and nothing runs unless
you call a tool.

Exposure is the honest weak point: `reachable` means a listening process's name
matches the package name, not that the package is actually imported into that
process. It over-reports a little and under-reports when a name differs; treat it
as a strong hint, not proof.

## Install

```bash
hermes plugins install Takumixbt/Panoptes --enable
```

No API keys. OSV, KEV and EPSS are public. Network calls happen only when you run
a scan.

## Tools

```text
panoptes_scan        inventory + match + enrich + rank, stored
panoptes_findings    the latest findings, highest priority first
panoptes_delta       what changed since the previous scan
panoptes_fix_plan    a concrete upgrade command + dry run + verification step
```

## Schedule it

Point a Hermes cron job at a scan every few hours and deliver only the delta:

```text
hermes cron create "every 6h" --prompt "Run panoptes_scan, then panoptes_delta. Report only new assets, new findings and fixed findings. If nothing changed, reply with one line."
```

## What it touches

- HTTPS to `api.osv.dev`, `www.cisa.gov` and `api.first.org`, and optionally
  cve.now when it accepts a synthesized lockfile. No telemetry, no account.
- Reads package managers' own listings, `docker images`, and the listening-socket
  table. It does not read credentials, browser data or your files.
- Writes a SQLite database under the profile's `plugin-data/panoptes/`.

## Limits, stated plainly

- It is not an EDR and not antivirus: no kernel hooks, no memory scanning. It
  watches what is installed and what is listening.
- An empty result means "no match in these feeds at this time", never "safe".
- Fixes are proposals. Panoptes never patches without a human approval, and a
  version is only called fixed after a re-scan.
- Debian and Homebrew version strings do not always line up with OSV's ranges;
  findings from those ecosystems are marked with their source so you can check.

## Layout

```text
panoptes/inventory.py   assets, containers, listeners
panoptes/feeds.py       OSV, KEV, EPSS, cve.now
panoptes/triage.py      severity, fixed versions, exposure, priority
panoptes/store.py       SQLite history and delta
panoptes/report.py      the ten-second summary
__init__.py             tools and registration
```
