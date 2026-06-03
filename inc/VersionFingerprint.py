import hashlib
import json
import re
from collections import defaultdict
from urllib.parse import urlparse

import requests
from packaging.version import InvalidVersion, parse

import inc.Config as Config
from inc.Reporter import Reporter


class VersionFingerprint:
    version_value = r"((?:9\.5|10\.0|11\.0)\.\d+)"
    strong_patterns = [
        re.compile(r"GLPI version\s+" + version_value, re.IGNORECASE),
        re.compile(r">\s*GLPI\s+" + version_value + r"\s+Copyright", re.IGNORECASE),
        re.compile(r"glpi-" + version_value + r"/glpi/node_modules", re.IGNORECASE),
        re.compile(r"glpi-" + version_value + r"/node_modules", re.IGNORECASE),
        re.compile(r'"glpi"\s*:\s*{[^}]*"version"\s*:\s*"' + version_value + r'"', re.IGNORECASE | re.DOTALL),
        re.compile(r'"version"\s*:\s*"' + version_value + r'"\s*,\s*"php"', re.IGNORECASE),
    ]
    query_version_pattern = re.compile(r"[?&]v=((?:9\.5|10\.0|11\.0)\.\d+)(?:[&\"']|$)", re.IGNORECASE)
    asset_pattern = re.compile(r"""(?:href|src)=["']([^"']+\.(?:css|js|map|json|ico|svg)(?:\?[^"']*)?)["']""", re.IGNORECASE)
    release_pattern = re.compile(r"^\d+\.\d+\.\d+$")

    known_paths = [
        "/status.php",
        "/CHANGELOG.md",
        "/package.json",
        "/composer.lock",
        "/vendor/composer/installed.json",
        "/public/lib/photoswipe.js.map",
        "/public/lib/photoswipe/photoswipe.esm.min.js.map",
        "/public/build/manifest.json",
        "/public/build/entrypoints.json",
        "/build/manifest.json",
        "/build/entrypoints.json",
        "/public/pics/favicon.ico",
        "/pics/favicon.ico",
        "/public/js/common.js",
        "/js/common.js",
        "/public/css/styles.css",
        "/css/styles.css",
    ]

    def __init__(self):
        self.session = requests.Session()
        self.session.headers.update({"User-Agent": "GLPI-Killer"})

    def mark(self, version, confidence, method):
        Config.VERSION_CONFIDENCE = confidence
        Config.VERSION_METHOD = method
        self.addEvidence(version + " [" + confidence + " via " + method + "]")
        return version

    def addEvidence(self, message):
        if message not in Config.VERSION_EVIDENCE:
            Config.VERSION_EVIDENCE.append(message)

    def addReasoning(self, message):
        if message not in Config.VERSION_REASONING:
            Config.VERSION_REASONING.append(message)

    def addCandidate(self, version, method):
        try:
            parse(version)
        except InvalidVersion:
            return False
        if version not in Config.VERSION_CANDIDATES:
            Config.VERSION_CANDIDATES.append(version)
        self.addEvidence(version + " [candidate via " + method + "]")
        self.addReasoning("Candidate " + version + " added from " + method + ". This is supporting evidence, not an exact version lock.")
        return True

    def get(self, url, accept=None):
        headers = {}
        if accept:
            headers["Accept"] = accept
        if Config.DEBUG:
            print("[DEBUG] GET : " + url)
        return self.session.get(url, timeout=8, verify=False, proxies=Config.PROXY, headers={**Config.HEADERS, **headers})

    def normalizeAsset(self, asset):
        asset = asset.split("#", 1)[0]
        parsed = urlparse(asset)
        path = parsed.path if parsed.scheme else asset.split("?", 1)[0]
        if not path.startswith("/"):
            path = "/" + path
        return path

    def extractVersion(self, content):
        if isinstance(content, bytes):
            content = content.decode("utf-8", errors="ignore")
        for pattern in self.strong_patterns:
            match = pattern.search(content)
            if not match:
                continue
            version = match.group(1)
            try:
                parse(version)
                return version
            except InvalidVersion:
                pass
        return False

    def extractAssetQueryVersion(self, html):
        versions = self.query_version_pattern.findall(html)
        if not versions:
            return False
        counts = defaultdict(int)
        for version in versions:
            counts[version] += 1
        version, count = sorted(counts.items(), key=lambda item: (item[1], parse(item[0])), reverse=True)[0]
        self.addCandidate(version, "asset query string")
        Reporter.warn("Asset query version marker found but not trusted as exact GLPI version: " + version + " (" + str(count) + " occurrence)")
        self.addReasoning("Asset query parameter v=" + version + " appeared " + str(count) + " time(s). GLPI may reuse/cache asset versions, so this is treated only as a weak candidate.")
        return False

    def extractChangelogVersion(self, content):
        if isinstance(content, bytes):
            content = content.decode("utf-8", errors="ignore")
        match = re.search(r"^##\s+\[(" + self.version_value[1:-1] + r")\]", content, re.MULTILINE)
        if match:
            version = match.group(1)
            self.addCandidate(version, "CHANGELOG.md first release heading")
            return version
        return False

    def iterJsonObjects(self, value):
        if isinstance(value, dict):
            yield value
            for child in value.values():
                yield from self.iterJsonObjects(child)
        elif isinstance(value, list):
            for child in value:
                yield from self.iterJsonObjects(child)

    def extractJsonVersion(self, content, path):
        try:
            if isinstance(content, bytes):
                content = content.decode("utf-8", errors="ignore")
            data = json.loads(content)
        except Exception:
            return False

        for item in self.iterJsonObjects(data):
            name = str(item.get("name", "")).lower()
            version = str(item.get("version", ""))
            if version and self.version_patternMatch(version) and ("glpi" in name or path.endswith("package.json")):
                if "glpi" in name:
                    return self.mark(version, "high", path + " package metadata")
                self.addCandidate(version, path + " package metadata")
        return False

    def version_patternMatch(self, version):
        try:
            parse(version)
            return re.match(r"^(?:9\.5|10\.0|11\.0)\.\d+$", version) is not None
        except InvalidVersion:
            return False

    def extractPathVersion(self, path, content):
        version = self.extractVersion(content)
        if version:
            return self.mark(version, "high", path)
        if path.endswith("CHANGELOG.md"):
            self.extractChangelogVersion(content)
        if path.endswith(".json") or path.endswith("composer.lock"):
            version = self.extractJsonVersion(content, path)
            if version:
                return version
        return False

    def fromKnownEndpoints(self):
        Reporter.section("Tracing version fingerprints")
        total = len(self.known_paths)
        for index, path in enumerate(self.known_paths, 1):
            url = Config.GLPI_URL + path
            Reporter.progress("Fingerprint", index, total, path)
            try:
                accept = "application/json" if path == "/status.php" else None
                r = self.get(url, accept=accept)
            except requests.RequestException as e:
                if Config.DEBUG:
                    print("[DEBUG] Fingerprint request failed : " + str(e))
                continue
            if r.status_code != 200:
                Reporter.miss("Fingerprint path not exposed : " + path + " (HTTP " + str(r.status_code) + ")")
                continue
            version = self.extractPathVersion(path, r.content)
            if version:
                Reporter.ok("Version fingerprint found in " + path + " : " + version)
                return version
            Reporter.miss("No version marker in " + path)
        return False

    def assetsFromHtml(self, html):
        paths = []
        for asset in self.asset_pattern.findall(html):
            path = self.normalizeAsset(asset)
            if path not in paths:
                paths.append(path)
        return paths[:8]

    def targetAssets(self, html):
        paths = self.assetsFromHtml(html)
        self.extractAssetQueryVersion(html)
        for path in self.known_paths:
            if path not in paths and path != "/status.php":
                paths.append(path)
        assets = []
        for path in paths:
            if len(assets) >= Config.FINGERPRINT_MAX_ASSETS:
                break
            try:
                r = self.get(Config.GLPI_URL + path)
            except requests.RequestException:
                continue
            if r.status_code != 200:
                continue
            if len(r.content) < 64 or len(r.content) > 2 * 1024 * 1024:
                continue
            version = self.extractPathVersion(path, r.content)
            if version:
                Reporter.ok("Version fingerprint found in asset " + path + " : " + version)
                return version, []
            assets.append((path, hashlib.sha256(r.content).hexdigest()))
        return False, assets

    def releaseTags(self):
        Reporter.progress("Fingerprint", 1, 1, "GitHub GLPI releases")
        r = self.session.get(
            Config.GLPI_RELEASES_API,
            timeout=8,
            headers={"Accept": "application/vnd.github+json", "User-Agent": "GLPI-Killer"},
        )
        r.raise_for_status()
        tags = []
        for release in r.json():
            if release.get("draft") or release.get("prerelease"):
                continue
            tag = release.get("tag_name", "").lstrip("v")
            if self.release_pattern.match(tag) and (tag.startswith("9.5.") or tag.startswith("10.0.") or tag.startswith("11.0.")):
                tags.append(tag)
        return sorted(set(tags), key=parse, reverse=True)[:Config.FINGERPRINT_MAX_TAGS]

    def rawCandidates(self, target_path):
        candidates = [target_path]
        if not target_path.startswith("/public/"):
            candidates.append("/public" + target_path)
        if target_path.startswith("/public/"):
            candidates.append(target_path[len("/public"):])
        return list(dict.fromkeys(candidates))

    def githubRaw(self, tag, path):
        return "https://raw.githubusercontent.com/glpi-project/glpi/" + tag + path

    def fromGithubHashes(self, assets):
        if not Config.ONLINE_FINGERPRINT or not Config.ONLINE_CVES:
            Reporter.warn("Online fingerprint disabled; cannot compare hidden version against official tags")
            return False
        if not assets:
            Reporter.warn("No public static assets available for hash fingerprinting")
            self.addReasoning("No usable public static assets were available for hash comparison against official GLPI releases.")
            return False

        try:
            tags = self.releaseTags()
        except requests.RequestException as e:
            Reporter.warn("Could not load GLPI release tags for fingerprinting")
            if Config.DEBUG:
                print("[DEBUG] Release tag loading failed : " + str(e))
            return False

        asset_names = [asset[0] for asset in assets]
        Reporter.info("Comparing " + str(len(assets)) + " public asset hashes against " + str(len(tags)) + " official GLPI tags")
        self.addReasoning("Hash fingerprint used public assets: " + ", ".join(asset_names) + ". Each asset SHA-256 is compared against official GLPI release tags.")
        scores = defaultdict(int)
        match_details = defaultdict(list)
        total = len(assets) * len(tags)
        current = 0
        for target_path, target_hash in assets:
            for tag in tags:
                current += 1
                if Config.DEBUG:
                    Reporter.progress("Hash", current, total, tag + " " + target_path)
                for raw_path in self.rawCandidates(target_path):
                    try:
                        r = self.session.get(self.githubRaw(tag, raw_path), timeout=6)
                    except requests.RequestException:
                        continue
                    if r.status_code != 200:
                        continue
                    if hashlib.sha256(r.content).hexdigest() == target_hash:
                        scores[tag] += 1
                        match_details[tag].append(target_path + " matches " + raw_path)
                        break

        if not scores:
            Reporter.warn("No official GLPI tag matched the public asset hashes")
            self.addReasoning("None of the public asset hashes matched the official GLPI tags that were tested.")
            return False

        max_score = max(scores.values())
        top = sorted([tag for tag, score in scores.items() if score == max_score], key=parse, reverse=True)
        Config.VERSION_CANDIDATES = top
        for tag in top[:8]:
            details = match_details.get(tag, [])
            detail_text = "; ".join(details[:3]) if details else "asset hash match"
            self.addEvidence(tag + " [asset hash score " + str(scores[tag]) + "/" + str(len(assets)) + ": " + detail_text + "]")
        if len(top) == 1:
            Reporter.ok("Version inferred by official asset hash match : " + top[0] + " (" + str(max_score) + " asset match)")
            self.addReasoning("Only one official GLPI tag matched the strongest public asset hash score: " + top[0] + ".")
            return self.mark(top[0], "high", "official asset hash")

        preview = ", ".join(top[:8])
        Reporter.warn("Asset hashes matched multiple GLPI versions; candidates: " + preview)
        if top:
            oldest = sorted(top, key=parse)[0]
            newest = sorted(top, key=parse, reverse=True)[0]
            self.addReasoning("Multiple official tags tied with the same asset hash score. Plausible range from asset evidence: " + oldest + " to " + newest + ". This usually means those releases shipped identical public assets.")
            self.addReasoning("For conservative CVE correlation, use --version " + oldest + " if operational context confirms the target is in this candidate set.")
            Reporter.info("Version hypothesis is based on matching public asset hashes, not on an exposed GLPI version string")
            Reporter.info("Plausible asset-hash range: " + oldest + " to " + newest + " with " + str(max_score) + "/" + str(len(assets)) + " matching public asset(s)")
        Reporter.info("Use --version with the oldest plausible candidate for conservative CVE reporting")
        return False

    def detect(self, html=""):
        version = self.fromKnownEndpoints()
        if version:
            return version

        version, assets = self.targetAssets(html)
        if version:
            return version

        return self.fromGithubHashes(assets)
