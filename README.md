# GLPI-Killer

![Python](https://img.shields.io/badge/Python-3.x-3776AB?style=for-the-badge&logo=python&logoColor=white)
![Target](https://img.shields.io/badge/Target-GLPI-red?style=for-the-badge)
![Mode](https://img.shields.io/badge/Mode-Aggressive%20Recon-black?style=for-the-badge)
![Evidence](https://img.shields.io/badge/Output-Confidence%20Ranked-orange?style=for-the-badge)

```text
     ____ _     ____ ___   _  _____ _     _     _____ ____
    / ___| |   |  _ \_ _| | |/ /_ _| |   | |   | ____|  _ \
   | |  _| |   | |_) | |  | ' / | || |   | |   |  _| | |_) |
   | |_| | |___|  __/| |  | . \ | || |___| |___| |___|  _ <
    \____|_____|_|  |___| |_|\_\___|_____|_____|_____|_| \_\

              hostile recon for GLPI exposure, versioning, and CVE pressure
```

**GLPI-Killer** is a confidence-ranked attack-surface intelligence engine for
GLPI. It does not just ask "is this URL alive?" It builds a target dossier:
version signals, exposed files, plugin traces, server paths, reachable CVE
surfaces, release-based CVE windows, and credential posture.

It is designed for operators who want a fast answer to three questions:

```text
What is this GLPI exposing?
Which version window does the evidence support?
Which risks are real, version-derived, or only surface-level leads?
```

GLPI-Killer is aggressive by default. Give it a target URL and it arms the full
pipeline.

> Authorized security testing only. Do not run this against systems you do not
> own or do not have explicit permission to assess.

## The Pitch

Most scanners drown GLPI assessments in weak 200/302 noise. GLPI-Killer takes a
different approach: every signal gets classified.

- A public file with the expected body is **confirmed**.
- A CVE matching a locked version is **version risk**.
- A safe marker that suggests exposure is an **indicator**.
- A route that exists but is blocked by auth or `403` is only **surface**.

That means the final report is not just a dump. It is a prioritized map of what
matters.

## Recon Pipeline

```text
          +--------------------+
          |  target normalize  |
          +---------+----------+
                    |
          +---------v----------+
          |   version trace    |  HTML, telemetry, status, source maps,
          +---------+----------+  metadata, asset hashes, release tags
                    |
          +---------v----------+
          |   exposure hunt    |  logs, storage, server tools, build files
          +---------+----------+
                    |
          +---------v----------+
          |    plugin hunt     |  real plugin evidence, not login redirects
          +---------+----------+
                    |
          +---------v----------+
          |    CVE arsenal     |  release windows + safe active blades
          +---------+----------+
                    |
          +---------v----------+
          | credential matrix  |  default creds or custom user:pass list
          +---------+----------+
                    |
          +---------v----------+
          |    kill report     |  confidence-ranked operator summary
          +--------------------+
```

## What Makes It Different

| Layer | What GLPI-Killer Does |
| --- | --- |
| Version intelligence | Hunts for hard version evidence and explains the basis when it can only infer. |
| CVE pressure | Maps GLPI release CVEs to detected version windows instead of relying on stale static lists only. |
| Active blades | Uses safe GET probes to identify reachable CVE-related surfaces without destructive payloads. |
| False-positive control | Rejects login pages, auth redirects, generic HTML, and body mismatches as proof. |
| Operator report | Separates confirmed findings from risk windows, indicators, surfaces, warnings, and errors. |
| Default behavior | `-u` alone runs the aggressive full pass. No extra "all" flag required. |

## Signal Classes

```text
[CONFIRMED]     Direct evidence. Exposed file, real plugin, valid credential, or strong active indicator.
[VERSION-RISK]  CVE matches the locked GLPI version window. Strong when version confidence is strong.
[INDICATOR]     Medium-confidence technical signal. Useful lead, not full exploit proof.
[SURFACE]       Low-confidence reachable route. Often auth-gated, blocked, or only feature-level evidence.
[MISS]          Checked and not exposed by the current safe method.
```

The point is simple: **evidence beats noise**.

## Capabilities

### Version Locking

GLPI often hides the version from the login page. GLPI-Killer keeps digging:

- explicit HTML markers;
- `ajax/telemetry.php`;
- `status.php`;
- source maps such as `public/lib/*.js.map`;
- package and composer metadata;
- build manifests and entrypoints;
- changelog headings;
- version-like asset URLs;
- official GLPI tag hash comparison.

If public assets match more than one official release, GLPI-Killer reports a
candidate range instead of pretending certainty.

### Exposure Intelligence

Checks include:

- `CHANGELOG.md`;
- `package.json`;
- `composer.lock`;
- `vendor/composer/installed.json`;
- `files/_log/*.log`;
- `files/_uploads`, `files/_dumps`, `files/_inventories`;
- `phpmyadmin`, `adminer`, `ocsreport`;
- document, inventory, API, planning, RSS, search, forms, webhook, template,
  knowledge base, and storage routes.

### CVE Arsenal

The CVE module combines:

- legacy CVEs from the local database;
- newer CVEs mined from official GLPI release notes;
- branch-aware affected windows such as `10.0.x` and `11.0.x`;
- active blades for GLPI surfaces related to SQLi, XSS, SSRF, document access,
  inventory, API, forms, templates, webhooks, authentication, and storage.

### Credential Matrix

The built-in matrix checks common GLPI defaults. A custom file can be supplied
with one credential per line:

```text
admin:admin
glpi:glpi
tech:Password123
```

## Install

```bash
git clone https://github.com/enriqueun/GLPI-Killer.git
cd GLPI-Killer
python3 -m venv .venv
. .venv/bin/activate
pip install -r requirements.txt
```

If `.venv` exists, `GLPI-Killer.py` automatically re-executes itself inside it.

## Run

Full aggressive pass:

```bash
./GLPI-Killer.py -u https://glpi.target.local
```

CVE arsenal only:

```bash
./GLPI-Killer.py -u https://glpi.target.local -e
```

Force a known version:

```bash
./GLPI-Killer.py -u https://glpi.target.local -e --version 10.0.18
```

Exposure hunt only:

```bash
./GLPI-Killer.py -u https://glpi.target.local -f
```

Plugin hunt only:

```bash
./GLPI-Killer.py -u https://glpi.target.local -p
```

Credential matrix with a custom file:

```bash
./GLPI-Killer.py -u https://glpi.target.local -C creds.txt
```

## Command Line

```text
usage: GLPI-Killer.py [-h] -u url [-e] [-c] [-C credsfile] [-f] [-p] [-d]
                      [--version version] [--offline-cves]

GLPI-Killer - GLPI offensive recon. Default mode is aggressive.

optional arguments:
  -h, --help         show this help message and exit
  -u url             Target GLPI URL
  -e                 Run only the CVE arsenal after recon
  -c                 Run only the built-in credential matrix after recon
  -C credsfile       Run credential matrix using a user:password file
  -f                 Run only exposure hunt after recon
  -p                 Run only plugin hunt after recon
  -d                 Enable debug output
  --version version  Force GLPI version when automatic detection fails
  --offline-cves     Disable GitHub release CVE refresh and online asset fingerprinting
```

## Report Shape

A finished run ends with a kill report built for triage:

```text
:: KILL REPORT

-- Target and Version
  GLPI version              10.0.18  confidence=HIGH
  Detection method          /public/lib/photoswipe.js.map

-- Risk Confidence
  Version CVE matches       21 matched by version range; not actively exploited
  Confirmed findings        0 direct evidence item(s)
  CVE indicators            0 medium-confidence indicator(s)
  CVE surfaces              16 low-confidence reachable surface(s)

-- Module Totals
  Files exposed             0/12
  Plugins found             0/76
  CVE blades                0 strong, 0 indicators, 16 surfaces / 21
```

## Configuration Hooks

Proxy:

```python
PROXY = {
    "http": "http://127.0.0.1:8080",
    "https": "http://127.0.0.1:8080",
}
```

Custom headers:

```python
HEADERS = {
    "X-FORWARDED-FOR": "127.0.0.1",
}
```

Forced version:

```python
VERSION = "10.0.18"
```

## Operator Notes

- CVE matches are strongest when the GLPI version is locked with high confidence.
- A `403` can prove that a route exists, but it is still low-confidence surface
  evidence unless the body or behavior confirms more.
- Active blades are intentionally non-destructive. They identify surfaces and
  safe indicators, not blind exploitation results.
- If GLPI hides its version, use the version evidence and candidate range in the
  report before making a claim.

## Legal Notice

GLPI-Killer is an offensive security auditing tool. Use it only with permission,
log your actions, and treat every finding as sensitive information.
