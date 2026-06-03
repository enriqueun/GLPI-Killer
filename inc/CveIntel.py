from packaging.version import InvalidVersion, parse

import inc.Config as Config


class CveIntel:
    @staticmethod
    def parseVersion(version):
        try:
            return parse(str(version).strip())
        except InvalidVersion:
            return None

    @staticmethod
    def allGlpiCves():
        return sorted(set(cve[4] for cve in Config.CVE if cve[0] == "GLPI" and cve[4]))

    @staticmethod
    def activeBladeCves():
        try:
            from inc.CveBlades import CveBlades
        except Exception:
            return []
        return sorted(set(cve for blade in CveBlades.blades for cve in blade.get("cves", [])))

    @staticmethod
    def formatRules(rules):
        return " ".join(rule[0].strip() + " " + str(rule[1]).strip() for rule in rules)

    @staticmethod
    def rulesMatchVersion(rules, version):
        parsed_version = CveIntel.parseVersion(version)
        if not parsed_version:
            return False
        for rule in rules:
            operator = rule[0].strip()
            parsed_rule_version = CveIntel.parseVersion(rule[1])
            if not parsed_rule_version:
                return False
            if operator == "<" and parsed_version >= parsed_rule_version:
                return False
            if operator == "<=" and parsed_version > parsed_rule_version:
                return False
            if operator == ">" and parsed_version <= parsed_rule_version:
                return False
            if operator == ">=" and parsed_version < parsed_rule_version:
                return False
            if operator == "=" and parsed_version != parsed_rule_version:
                return False
            if operator not in ["<", "<=", ">", ">=", "="]:
                return False
        return True

    @staticmethod
    def cveRanges(cve_id, only_matching_locked_version=False):
        ranges = []
        for cve in Config.CVE:
            if cve[0] != "GLPI" or cve[4] != cve_id:
                continue
            if only_matching_locked_version and Config.VERSION and not CveIntel.rulesMatchVersion(cve[1], Config.VERSION):
                continue
            rule = CveIntel.formatRules(cve[1])
            if rule not in ranges:
                ranges.append(rule)
        return ranges

    @staticmethod
    def surfaceWindowLines(limit=6):
        lines = []
        seen = set()
        for evidence in Config.CVE_SURFACE_EVIDENCE:
            for cve_id in evidence.get("cves", []):
                if cve_id in seen:
                    continue
                ranges = CveIntel.cveRanges(cve_id, only_matching_locked_version=bool(Config.VERSION))
                if not ranges:
                    continue
                line = cve_id + " => " + " OR ".join(ranges[:2])
                lines.append(line)
                seen.add(cve_id)
                if len(lines) >= limit:
                    return lines
        return lines

    @staticmethod
    def surfaceEvidenceLines(limit=6):
        lines = []
        for evidence in Config.CVE_SURFACE_EVIDENCE:
            cves = ", ".join(evidence.get("cves", [])[:4])
            if len(evidence.get("cves", [])) > 4:
                cves += ", ..."
            line = evidence.get("title", "surface") + " at " + evidence.get("url", "?") + " HTTP " + str(evidence.get("status", "?")) + " [" + evidence.get("confidence", "unknown") + "; " + cves + "]"
            if line not in lines:
                lines.append(line)
            if len(lines) >= limit:
                break
        return lines

    @staticmethod
    def coverageSummary():
        all_cves = CveIntel.allGlpiCves()
        active_cves = CveIntel.activeBladeCves()
        return len(active_cves), len(all_cves)
