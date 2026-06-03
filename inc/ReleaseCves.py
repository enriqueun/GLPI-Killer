import re

import requests
from packaging.version import InvalidVersion, parse

import inc.Config as Config
from inc.Reporter import Reporter


class ReleaseCves:
    def __init__(self):
        self.cve_pattern = re.compile(r"CVE-\d{4}-\d{4,7}", re.IGNORECASE)
        self.release_pattern = re.compile(r"^\d+\.\d+\.\d+$")

    def releaseBranch(self, version):
        parts = version.split(".")
        return ".".join(parts[:2])

    def releaseBase(self, version):
        parts = version.split(".")
        return parts[0] + "." + parts[1] + ".0"

    def isNewer(self, version, current):
        try:
            return parse(version) > parse(current)
        except InvalidVersion:
            return False

    def isReleaseTag(self, tag):
        return self.release_pattern.match(tag) is not None

    def sortedReleases(self, releases):
        clean = []
        for release in releases:
            if release.get("draft") or release.get("prerelease"):
                continue
            tag = release.get("tag_name", "").lstrip("v")
            if not self.isReleaseTag(tag):
                continue
            clean.append(release)
        return sorted(clean, key=lambda release: parse(release.get("tag_name", "").lstrip("v")))

    def updateLatestReleases(self, releases):
        latest = {}
        for release in releases:
            if release.get("draft") or release.get("prerelease"):
                continue
            tag = release.get("tag_name", "").lstrip("v")
            if not self.isReleaseTag(tag):
                continue
            branch = self.releaseBranch(tag)
            if branch not in latest or self.isNewer(tag, latest[branch]):
                latest[branch] = tag
        Config.GLPI_LATEST_RELEASES.update(latest)

    def cleanDescription(self, line):
        line = re.sub(r"^\s*[-*]\s*", "", line)
        line = re.sub(r"\[SECURITY\s*-\s*([^\]]+)\]\s*", r"\1: ", line, flags=re.IGNORECASE)
        line = re.sub(r"\s+", " ", line).strip()
        return line.rstrip(".")

    def knownKeys(self):
        keys = set()
        for cve in Config.CVE:
            keys.add((cve[0], cve[4], str(cve[1])))
        return keys

    def versionMatchesRules(self, version, rules):
        try:
            parsed_version = parse(version)
        except InvalidVersion:
            return False
        for rule in rules:
            operator = rule[0].strip()
            try:
                cve_version = parse(str(rule[1]).strip())
            except InvalidVersion:
                return False
            if operator == "<" and parsed_version >= cve_version:
                return False
            if operator == "<=" and parsed_version > cve_version:
                return False
            if operator == ">" and parsed_version <= cve_version:
                return False
            if operator == ">=" and parsed_version < cve_version:
                return False
            if operator == "=" and parsed_version != cve_version:
                return False
            if operator not in ["<", "<=", ">", ">=", "="]:
                return False
        return True

    def releaseEntryCovered(self, tag, cve_id, generated_entries):
        base = self.releaseBase(tag)
        for cve in Config.CVE + generated_entries:
            if cve[0] != "GLPI" or cve[4] != cve_id:
                continue
            if self.versionMatchesRules(base, cve[1]) and not self.versionMatchesRules(tag, cve[1]):
                return True
        return False

    def buildEntries(self, releases):
        entries = []
        known = self.knownKeys()
        for release in self.sortedReleases(releases):
            tag = release.get("tag_name", "").lstrip("v")
            body = release.get("body") or ""
            if "CVE-" not in body.upper():
                continue
            release_url = release.get("html_url") or ("https://github.com/glpi-project/glpi/releases/tag/" + tag)
            for line in body.splitlines():
                cves = sorted(set(self.cve_pattern.findall(line.upper())))
                if not cves:
                    continue
                desc = self.cleanDescription(line)
                if not desc:
                    desc = "Security issue fixed in GLPI " + tag
                rules = [[">=", self.releaseBase(tag)], ["<", tag]]
                for cve_id in cves:
                    if self.releaseEntryCovered(tag, cve_id, entries):
                        continue
                    key = ("GLPI", cve_id, str(rules))
                    if key in known:
                        continue
                    entries.append(["GLPI", rules, desc, release_url, cve_id])
                    known.add(key)
        return entries

    def sync(self):
        if Config.DEBUG:
            print("[DEBUG] GET : " + Config.GLPI_RELEASES_API)
        r = requests.get(
            Config.GLPI_RELEASES_API,
            timeout=5,
            headers={"Accept": "application/vnd.github+json", "User-Agent": "GLPI-Killer"},
        )
        r.raise_for_status()
        releases = r.json()
        self.updateLatestReleases(releases)
        entries = self.buildEntries(releases)
        Config.CVE.extend(entries)
        if entries:
            Reporter.ok("GLPI release CVE database refreshed : " + str(len(entries)) + " entries")
        else:
            Reporter.ok("GLPI release CVE database already covers official release CVEs")
        return len(entries)
