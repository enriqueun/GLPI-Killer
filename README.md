# GLPI-Killer

```text
     ____ _     ____ ___   _  _____ _     _     _____ ____
    / ___| |   |  _ \_ _| | |/ /_ _| |   | |   | ____|  _ \
   | |  _| |   | |_) | |  | ' / | || |   | |   |  _| | |_) |
   | |_| | |___|  __/| |  | . \ | || |___| |___| |___|  _ <
    \____|_____|_|  |___| |_|\_\___|_____|_____|_____|_| \_\

                GLPI offensive recon. Version lock. CVE arsenal.
```

**GLPI-Killer** is an offensive reconnaissance console for GLPI targets. It is
built to turn noisy exposure checks into structured evidence: lock the GLPI
version, map exposed surfaces, correlate official release CVEs, and run safe
active blades that show where the target is weak.

This is not a lazy HTTP-200 scanner. GLPI-Killer separates confirmed evidence,
version-based risk, medium-confidence indicators, and low-confidence surfaces.
Every result is tagged with confidence so you know what is proven, what is
version-derived, and what still needs controlled validation.

> Use only on systems you own or are explicitly authorized to assess.

## Why It Hits Hard

- **Aggressive by default**: pass `-u` and the full arsenal runs.
- **Smart version tracing**: telemetry, status endpoints, public assets, source
  maps, exposed metadata, changelog hints, asset URLs, and official release
  hash comparisons.
- **Release-aware CVE arsenal**: local historical CVEs plus security issues
  extracted from official GLPI releases.
- **Safe active CVE blades**: non-destructive GET probes for exposed surfaces
  related to inventory, API, documents, search, planning, webhooks, forms,
  templates, auth, and storage.
- **False-positive control**: login redirects, generic GLPI login pages, `403`,
  fake HTML, and mismatched response bodies are not treated as confirmed proof.
- **Exposure hunting**: logs, metadata, build files, storage paths, server tools,
  telemetry, status endpoints, and sensitive default locations.
- **Plugin hunting**: plugin detection without accepting redirects or login pages
  as evidence.
- **Credential matrix**: built-in default credential checks or a custom
  `user:password` file.
- **Kill report**: colored final report with evidence, CVE windows, confidence
  levels, module totals, warnings, and errors.

## Confidence Levels

GLPI-Killer labels findings so the report can be read fast and defended later:

```text
[CONFIRMED]     Direct evidence: exposed file, real plugin, valid credential, or strong active indicator.
[VERSION-RISK]  CVE matched by the locked GLPI version. Not active exploitation proof.
[INDICATOR]     Medium-confidence safe indicator. Useful, but still not exploit proof.
[SURFACE]       Low-confidence reachable route or surface, often auth-gated or blocked by 403.
[MISS]          Checked and not exposed by the current safe test.
```

Read order: **CONFIRMED first, VERSION-RISK second, INDICATOR third**. SURFACE
is a lead for investigation, not a vulnerability claim by itself.

## Attack Flow

The default aggressive mode runs in this order:

1. **Target recon**: normalize the URL, validate the target, collect headers.
2. **Version trace**: lock or infer the GLPI version from multiple fingerprints.
3. **Exposure hunt**: check files, logs, storage, status, telemetry, and server paths.
4. **Plugin hunt**: identify exposed plugins and attempt version extraction.
5. **CVE arsenal**: correlate the locked version, then run active CVE blades.
6. **Credential matrix**: login attempts run last.

The order is deliberate. GLPI-Killer understands the target first, maps the
surface second, correlates CVEs third, and only then touches authentication.

## Installation

```bash
git clone https://github.com/enriqueun/GLPI-Killer.git
cd GLPI-Killer
python3 -m venv .venv
. .venv/bin/activate
pip install -r requirements.txt
```

When `.venv` exists, the main script re-executes itself inside the virtual
environment automatically.

## Quick Start

Full aggressive mode:

```bash
./GLPI-Killer.py -u https://glpi.target.local
```

CVE arsenal only:

```bash
./GLPI-Killer.py -u https://glpi.target.local -e
```

Force a known GLPI version:

```bash
./GLPI-Killer.py -u https://glpi.target.local -e --version 10.0.18
```

Credential matrix with a custom file:

```bash
./GLPI-Killer.py -u https://glpi.target.local -C creds.txt
```

Credential file format:

```text
admin:admin
glpi:glpi
tech:Password123
```

## Help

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

## What It Looks For

**Version and fingerprinting**

- GLPI version markers in HTML.
- `ajax/telemetry.php`.
- `status.php`.
- `public/lib/*.js.map`.
- `build/manifest.json` and `entrypoints.json`.
- `composer.lock`, `package.json`, `vendor/composer/installed.json`.
- Public asset hashes compared against official GLPI tags.

**Exposure**

- Logs in `files/_log`.
- `CHANGELOG.md`.
- Build and dependency metadata.
- Storage paths such as `files`, `_uploads`, `_dumps`, `_inventories`.
- `phpmyadmin`, `adminer`, `ocsreport`.
- Document, inventory, API, planning, search, and knowledge base surfaces.

**CVE coverage**

- Historical CVEs from the local database.
- Newer CVEs extracted from official GLPI releases.
- Branch risk windows such as `10.0.x` and `11.0.x`.
- Active blades for surfaces related to SQLi, XSS, SSRF, documents, inventory,
  API, forms, webhooks, templates, and authentication.

## Version Detection Strategy

Modern GLPI deployments often hide the version from the login page. GLPI-Killer
does not stop there. It tries:

- explicit page markers;
- telemetry/status endpoints;
- exposed package and composer metadata;
- public source maps and static assets;
- version-looking asset URLs as candidates;
- official GLPI release asset hash comparison.

If multiple official versions share the same public asset hashes, GLPI-Killer
reports candidates instead of pretending certainty. If a route only proves that
a feature family exists, it is reported as a surface or hint, not as a locked
version.

## Report Philosophy

GLPI-Killer is built for operators who need evidence, not noise. The final
report answers:

- what was tested;
- what responded;
- why the version was locked or only inferred;
- which CVEs match the detected version window;
- which items are proven and which are only reachable surfaces.

If the target is outdated, misconfigured, or leaking files, the report makes it
obvious. If there is not enough evidence, it says so instead of inventing a
finding.

## Configuration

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

## Legal Notice

GLPI-Killer is an offensive security auditing tool. Use it with authorization,
log your tests, and treat all findings as sensitive data.
