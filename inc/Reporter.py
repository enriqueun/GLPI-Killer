import time
import shutil
import textwrap

import chalk


class Reporter:
    start_time = time.time()
    stats = {}
    width = 120

    @staticmethod
    def reset():
        Reporter.start_time = time.time()
        Reporter.width = max(88, min(shutil.get_terminal_size((120, 20)).columns, 140))
        Reporter.stats = {
            "requests": 0,
            "findings": 0,
            "version_risks": 0,
            "indicators": 0,
            "surfaces": 0,
            "warnings": 0,
            "errors": 0,
            "credentials_tested": 0,
            "credentials_valid": 0,
            "files_total": 0,
            "files_found": 0,
            "folders_total": 0,
            "folders_found": 0,
            "server_urls_total": 0,
            "server_urls_found": 0,
            "plugins_total": 0,
            "plugins_found": 0,
            "cves_found": 0,
            "cve_blades_total": 0,
            "cve_blades_positive": 0,
            "cve_blades_potential": 0,
            "cve_blades_surface": 0,
        }

    @staticmethod
    def inc(key, amount=1):
        Reporter.stats[key] = Reporter.stats.get(key, 0) + amount

    @staticmethod
    def gray(text, bold=False):
        start = "\033[90;1m" if bold else "\033[90m"
        return start + str(text) + "\033[0m"

    @staticmethod
    def color(text, color, bold=True):
        fn = getattr(chalk, color)
        return fn(str(text), bold=bold)

    @staticmethod
    def confidenceLabel(confidence):
        confidence = (confidence or "unknown").lower()
        labels = {
            "strong": "HIGH",
            "high": "HIGH",
            "medium": "MEDIUM",
            "indicator": "MEDIUM",
            "surface": "LOW",
            "low": "LOW",
            "weak": "LOW",
            "very_low": "VERY LOW",
            "user": "USER",
            "unknown": "UNKNOWN",
        }
        return labels.get(confidence, confidence.upper())

    @staticmethod
    def confidenceColor(confidence):
        label = Reporter.confidenceLabel(confidence)
        if label in ["HIGH", "USER"]:
            return "green"
        if label == "MEDIUM":
            return "yellow"
        if label in ["LOW", "VERY LOW"]:
            return "cyan"
        return "white"

    @staticmethod
    def confidenceText(confidence):
        label = Reporter.confidenceLabel(confidence)
        return Reporter.color(label, Reporter.confidenceColor(confidence), bold=True)

    @staticmethod
    def section(title):
        line = "=" * min(Reporter.width, max(len(title) + 8, 44))
        print("")
        print(chalk.green(line, bold=True))
        print(chalk.green(":: " + title.upper(), bold=True))
        print(chalk.green(line, bold=True))

    @staticmethod
    def subsection(title):
        print("")
        print(chalk.cyan("-- " + title, bold=True))

    @staticmethod
    def progress(kind, current, total, target):
        Reporter.inc("requests")
        digits = len(str(total))
        index = str(current).rjust(digits, "0") + "/" + str(total)
        prefix = chalk.blue("[STEP]", bold=True) + " " + chalk.white(kind.ljust(12), bold=True) + " " + chalk.white(index, bold=True) + "  "
        print(prefix + str(target), flush=True)

    @staticmethod
    def info(message):
        Reporter.line("INFO", message, "cyan")

    @staticmethod
    def ok(message):
        Reporter.line("OK", message, "green")

    @staticmethod
    def miss(message):
        print(Reporter.gray("[MISS] " + str(message), bold=True))

    @staticmethod
    def found(message, confidence="high"):
        Reporter.inc("findings")
        Reporter.line("CONFIRMED", message + "  confidence=" + Reporter.confidenceLabel(confidence), "red")

    @staticmethod
    def versionRisk(message, confidence="medium"):
        Reporter.inc("version_risks")
        Reporter.line("VERSION-RISK", message + "  confidence=" + Reporter.confidenceLabel(confidence), "magenta")

    @staticmethod
    def potential(message, confidence="indicator"):
        Reporter.inc("indicators")
        Reporter.inc("cve_blades_potential")
        Reporter.line("INDICATOR", message + "  confidence=" + Reporter.confidenceLabel(confidence), "yellow")

    @staticmethod
    def surface(message, confidence="surface"):
        Reporter.inc("surfaces")
        Reporter.inc("cve_blades_surface")
        Reporter.line("SURFACE", message + "  confidence=" + Reporter.confidenceLabel(confidence), "cyan")

    @staticmethod
    def warn(message):
        Reporter.inc("warnings")
        Reporter.line("WARN", message, "yellow")

    @staticmethod
    def error(message):
        Reporter.inc("errors")
        Reporter.line("ERROR", message, "red")

    @staticmethod
    def line(label, message, color):
        plain_label = ("[" + label + "]").ljust(15)
        width = max(72, Reporter.width - len(plain_label))
        lines = textwrap.wrap(str(message), width=width, break_long_words=False, break_on_hyphens=False)
        if not lines:
            lines = [""]
        print(Reporter.color(plain_label, color, bold=True) + lines[0])
        for line in lines[1:]:
            print(" " * len(plain_label) + line)

    @staticmethod
    def detail(label, value, confidence=None, color="white"):
        left = ("  " + label).ljust(28)
        output = chalk.white(left, bold=True) + str(value)
        if confidence:
            output += "  " + chalk.white("confidence=", bold=True) + Reporter.confidenceText(confidence)
        print(output)

    @staticmethod
    def wrapped(label, text, color="white", bullet=False):
        prefix = "  - " if bullet else "  "
        label_text = (prefix + label + ": ") if label else prefix
        indent = " " * len(label_text)
        width = max(72, Reporter.width)
        first = True
        for line in textwrap.wrap(str(text), width=width - len(label_text), break_long_words=False, break_on_hyphens=False):
            if first:
                print(chalk.white(label_text, bold=True) + line)
                first = False
            else:
                print(indent + line)
        if first:
            print(chalk.white(label_text, bold=True))

    @staticmethod
    def bullet(text, confidence=None):
        suffix = ""
        if confidence:
            suffix = "  confidence=" + Reporter.confidenceLabel(confidence)
        Reporter.wrapped("", str(text) + suffix, bullet=True)

    @staticmethod
    def legend():
        Reporter.subsection("Legend")
        print("  " + chalk.red("[CONFIRMED]", bold=True) + " direct evidence, active safe proof, exposed file/plugin, or valid credential")
        print("  " + chalk.magenta("[VERSION-RISK]", bold=True) + " CVE matched by locked GLPI version; confidence depends on version detection")
        print("  " + chalk.yellow("[INDICATOR]", bold=True) + " medium-confidence safe indicator; still not exploit proof")
        print("  " + chalk.cyan("[SURFACE]", bold=True) + " low-confidence reachable route/surface, often blocked by auth or 403")
        print("  " + Reporter.gray("[MISS]", bold=True) + " checked and not exposed by the current safe test")

    @staticmethod
    def summary():
        elapsed = time.time() - Reporter.start_time
        try:
            import inc.Config as Config
        except Exception:
            Config = None
        Reporter.section("Kill report")
        Reporter.legend()

        Reporter.subsection("Target and Version")
        if Config and Config.VERSION:
            confidence = Config.VERSION_CONFIDENCE if Config.VERSION_CONFIDENCE else "unknown"
            Reporter.detail("GLPI version", Config.VERSION, confidence)
            if Config.VERSION_METHOD:
                Reporter.detail("Detection method", Config.VERSION_METHOD)
        elif Config and Config.VERSION_CANDIDATES:
            Reporter.detail("GLPI version", "not locked", "unknown")
            Reporter.wrapped("Candidates", ", ".join(Config.VERSION_CANDIDATES[:8]))
        else:
            Reporter.detail("GLPI version", "unknown", "unknown")
        if Config and Config.VERSION_EVIDENCE:
            Reporter.subsection("Version Evidence")
            for item in Config.VERSION_EVIDENCE[:8]:
                Reporter.bullet(item, Config.VERSION_CONFIDENCE if Config.VERSION else "medium")
        if Config and Config.VERSION_HINTS and not Config.VERSION:
            Reporter.subsection("Version Inference")
            for item in Config.VERSION_HINTS[:5]:
                Reporter.bullet(item, "low")
        if Config and Config.VERSION_REASONING:
            Reporter.subsection("Version Reasoning")
            for item in Config.VERSION_REASONING[:8]:
                Reporter.bullet(item, Config.VERSION_CONFIDENCE if Config.VERSION else "low")

        Reporter.subsection("Risk Confidence")
        version_confidence = Config.VERSION_CONFIDENCE if Config and Config.VERSION else "unknown"
        if Reporter.stats.get("cves_found", 0):
            Reporter.detail(
                "Version CVE matches",
                str(Reporter.stats.get("cves_found", 0)) + " matched by version range; not actively exploited",
                version_confidence,
            )
        Reporter.detail("Confirmed findings", str(Reporter.stats.get("findings", 0)) + " direct evidence item(s)", "high" if Reporter.stats.get("findings", 0) else "unknown")
        Reporter.detail("CVE indicators", str(Reporter.stats.get("indicators", 0)) + " medium-confidence indicator(s)", "medium" if Reporter.stats.get("indicators", 0) else "unknown")
        Reporter.detail("CVE surfaces", str(Reporter.stats.get("surfaces", 0)) + " low-confidence reachable surface(s)", "low" if Reporter.stats.get("surfaces", 0) else "unknown")

        if Config and Config.CVE_SURFACE_EVIDENCE:
            try:
                from inc.CveIntel import CveIntel
                surfaces = CveIntel.surfaceEvidenceLines()
                if surfaces:
                    Reporter.subsection("Surface Evidence")
                    for line in surfaces:
                        Reporter.bullet(line, "low")
                cve_windows = CveIntel.surfaceWindowLines()
                if cve_windows:
                    Reporter.subsection("CVE Risk Windows")
                    for line in cve_windows:
                        Reporter.bullet(line, Config.VERSION_CONFIDENCE if Config.VERSION else "low")
                active_cves, known_cves = CveIntel.coverageSummary()
                Reporter.detail("CVE blade coverage", str(active_cves) + "/" + str(known_cves) + " GLPI CVEs have safe active blades")
            except Exception:
                pass

        Reporter.subsection("Module Totals")
        Reporter.detail("Target hits/modules", Reporter.stats.get("requests", 0))
        Reporter.detail("Warnings", Reporter.stats.get("warnings", 0))
        Reporter.detail("Errors", Reporter.stats.get("errors", 0))
        Reporter.detail("Credentials tested", Reporter.stats.get("credentials_tested", 0))
        Reporter.detail("Valid credentials", Reporter.stats.get("credentials_valid", 0), "high" if Reporter.stats.get("credentials_valid", 0) else "unknown")
        Reporter.detail("Files exposed", str(Reporter.stats.get("files_found", 0)) + "/" + str(Reporter.stats.get("files_total", 0)), "high" if Reporter.stats.get("files_found", 0) else "unknown")
        Reporter.detail("Folders exposed", str(Reporter.stats.get("folders_found", 0)) + "/" + str(Reporter.stats.get("folders_total", 0)), "high" if Reporter.stats.get("folders_found", 0) else "unknown")
        Reporter.detail("Server URLs found", str(Reporter.stats.get("server_urls_found", 0)) + "/" + str(Reporter.stats.get("server_urls_total", 0)), "high" if Reporter.stats.get("server_urls_found", 0) else "unknown")
        Reporter.detail("Plugins found", str(Reporter.stats.get("plugins_found", 0)) + "/" + str(Reporter.stats.get("plugins_total", 0)), "high" if Reporter.stats.get("plugins_found", 0) else "unknown")
        Reporter.detail("Version CVEs matched", Reporter.stats.get("cves_found", 0), version_confidence if Reporter.stats.get("cves_found", 0) else "unknown")
        Reporter.detail(
            "CVE blades",
            str(Reporter.stats.get("cve_blades_positive", 0)) + " strong, "
            + str(Reporter.stats.get("cve_blades_potential", 0)) + " indicators, "
            + str(Reporter.stats.get("cve_blades_surface", 0)) + " surfaces / "
            + str(Reporter.stats.get("cve_blades_total", 0))
        )
        Reporter.detail("Elapsed time", "%.1fs" % elapsed)
        has_risk = any(Reporter.stats.get(key, 0) for key in ["findings", "version_risks", "indicators", "surfaces", "warnings", "errors"])
        if not has_risk:
            Reporter.ok("Run finished without findings in the armed modules")
        else:
            Reporter.info("Run finished; review CONFIRMED, VERSION-RISK, INDICATOR, SURFACE, WARN and ERROR lines above")
