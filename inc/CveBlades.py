import re

import requests

import inc.Config as Config
from inc.HttpEvidence import HttpEvidence
from inc.Reporter import Reporter


class CveBlades:
    blades = [
        {
            "cves": ["CVE-2022-35914"],
            "title": "htmLawed test endpoint exposure",
            "paths": ["/vendor/htmlawed/htmlawed/htmLawedTest.php", "/public/vendor/htmlawed/htmlawed/htmLawedTest.php"],
            "positive_status": [200],
            "body_any": ["htmLawed", "hhook", "textarea"],
            "confidence": "strong",
            "note": "Endpoint exposure is a strong indicator for the htmLawed command injection issue.",
        },
        {
            "cves": ["CVE-2020-15177"],
            "title": "GLPI install wizard exposed",
            "paths": ["/install/install.php", "/public/install/install.php"],
            "positive_status": [200],
            "body_any": ["GLPI", "install"],
            "confidence": "strong",
            "note": "Installer reachable after deployment is a strong exposure indicator.",
        },
        {
            "cves": ["CVE-2021-39211"],
            "title": "Telemetry endpoint information disclosure",
            "paths": ["/ajax/telemetry.php", "/public/ajax/telemetry.php"],
            "positive_status": [200],
            "body_any": ["glpi", "plugins", "version", "telemetry", "system"],
            "confidence": "indicator",
            "note": "Telemetry reachable without authentication may disclose GLPI/server information.",
        },
        {
            "cves": ["CVE-2025-21626"],
            "title": "Status endpoint information exposure",
            "paths": ["/status.php", "/public/status.php"],
            "positive_status": [200],
            "body_any": ["database", "main", "replica", "cache", "status", "ok"],
            "confidence": "indicator",
            "note": "Status endpoint reachable without authentication may expose operational details.",
        },
        {
            "cves": ["CVE-2025-24799", "CVE-2025-59935", "CVE-2026-26027", "CVE-2023-28849", "CVE-2023-35924", "CVE-2023-46727"],
            "title": "Inventory endpoint reachable",
            "paths": ["/front/inventory.php", "/public/front/inventory.php"],
            "positive_status": [200, 302, 400, 401, 403, 405],
            "body_any": [],
            "confidence": "surface",
            "note": "Inventory endpoint exists; related SQLi CVEs still require version or controlled validation.",
            "version_hint": "GLPI 10.0+ likely if this is native inventory; the same URL can also work with the GLPI Inventory plugin.",
            "version_reason": "The native inventory endpoint is part of GLPI 10+ installations. However, older GLPI deployments may expose a similar route through the GLPI Inventory plugin, so this narrows the family but does not lock an exact version.",
        },
        {
            "cves": ["CVE-2022-31061", "CVE-2022-35947", "CVE-2026-23624", "CVE-2026-25937"],
            "title": "Login endpoint reachable",
            "paths": ["/", "/index.php", "/front/login.php", "/public/index.php", "/public/front/login.php"],
            "positive_status": [200, 400, 401, 403, 405],
            "body_any": ["GLPI", "login", "csrf_token"],
            "confidence": "surface",
            "note": "Login/authentication surface exists; SQLi/session/MFA CVEs require version or controlled validation.",
        },
        {
            "cves": ["CVE-2022-39323"],
            "title": "Legacy REST API endpoint reachable",
            "paths": ["/apirest.php", "/public/apirest.php"],
            "positive_status": [200, 400, 401, 403, 405],
            "body_any": [],
            "confidence": "surface",
            "note": "REST API exists; related SQLi CVEs require version or controlled validation.",
        },
        {
            "cves": ["CVE-2025-64520", "CVE-2026-5385"],
            "title": "Knowledge Base API/web surface reachable",
            "paths": ["/apirest.php/KnowbaseItem", "/front/knowbaseitem.php", "/public/apirest.php/KnowbaseItem", "/public/front/knowbaseitem.php"],
            "positive_status": [200, 400, 401, 403, 405],
            "body_any": [],
            "confidence": "surface",
            "note": "Knowledge Base surface exists; access-control and stored-XSS CVEs require version/authenticated validation.",
        },
        {
            "cves": ["CVE-2025-64516", "CVE-2026-42320", "CVE-2026-42317", "CVE-2026-22248"],
            "title": "Document access surface reachable",
            "paths": ["/front/document.send.php", "/front/document.php", "/front/document.form.php", "/front/ticket.form.php", "/public/front/document.send.php", "/public/front/document.php", "/public/front/document.form.php", "/public/front/ticket.form.php"],
            "positive_status": [200, 302, 400, 401, 403, 405],
            "body_any": [],
            "confidence": "surface",
            "note": "Document/upload routes exist; file access/deletion/RCE CVEs require object IDs, permissions, upload payloads, or controlled validation.",
        },
        {
            "cves": ["CVE-2025-52567", "CVE-2025-52897", "CVE-2026-42318"],
            "title": "Planning/RSS related surface reachable",
            "paths": ["/front/planning.php", "/front/rssfeed.php", "/public/front/planning.php", "/public/front/rssfeed.php"],
            "positive_status": [200, 302, 400, 401, 403, 405],
            "body_any": [],
            "confidence": "surface",
            "note": "Planning/RSS routes exist; SSRF/XSS/deletion CVEs require authenticated or configured validation.",
        },
        {
            "cves": ["CVE-2026-25932"],
            "title": "Supplier surface reachable",
            "paths": ["/front/supplier.php", "/front/supplier.form.php", "/public/front/supplier.php", "/public/front/supplier.form.php"],
            "positive_status": [200, 302, 400, 401, 403, 405],
            "body_any": [],
            "confidence": "surface",
            "note": "Supplier routes exist; stored-XSS validation requires authentication and a controlled test value.",
        },
        {
            "cves": ["CVE-2026-40108"],
            "title": "ITIL costs surface reachable",
            "paths": ["/front/itilcost.form.php", "/public/front/itilcost.form.php"],
            "positive_status": [200, 302, 400, 401, 403, 405],
            "body_any": [],
            "confidence": "surface",
            "note": "ITIL cost route exists; stored-XSS validation requires authentication and a controlled test value.",
        },
        {
            "cves": ["CVE-2026-26263", "CVE-2025-21627"],
            "title": "Search surface reachable",
            "paths": ["/front/search.php", "/ajax/search.php", "/public/front/search.php", "/public/ajax/search.php"],
            "positive_status": [200, 302, 400, 401, 403, 405],
            "body_any": [],
            "confidence": "surface",
            "note": "Search routes exist; SQLi/XSS validation requires version context or controlled payload testing.",
        },
        {
            "cves": ["CVE-2026-22044", "CVE-2026-25936", "CVE-2026-29047", "CVE-2025-21619"],
            "title": "Authenticated administration/search SQLi surfaces reachable",
            "paths": ["/front/rule.php", "/front/rule.common.php", "/front/savedsearch.php", "/front/displaypreference.form.php", "/front/config.form.php", "/public/front/rule.php", "/public/front/savedsearch.php", "/public/front/config.form.php"],
            "positive_status": [200, 302, 400, 401, 403, 405],
            "body_any": [],
            "confidence": "surface",
            "note": "Authenticated admin/search routes exist; related SQLi CVEs require authenticated controlled validation.",
        },
        {
            "cves": ["CVE-2026-22247"],
            "title": "Webhook/queued webhook surface reachable",
            "paths": ["/front/queuedwebhook.form.php", "/public/front/queuedwebhook.form.php"],
            "positive_status": [200, 302, 400, 401, 403, 405],
            "body_any": [],
            "confidence": "surface",
            "note": "Webhook route exists; SSRF validation requires authenticated/configured controlled testing.",
        },
        {
            "cves": ["CVE-2026-26026"],
            "title": "Template rendering surface reachable",
            "paths": ["/front/notificationtemplate.form.php", "/front/notificationtemplatetranslation.form.php", "/front/form/form.form.php", "/public/front/notificationtemplate.form.php", "/public/front/form/form.form.php"],
            "positive_status": [200, 302, 400, 401, 403, 405],
            "body_any": [],
            "confidence": "surface",
            "note": "Template/form routes exist; SSTI validation requires authenticated controlled payload testing.",
        },
        {
            "cves": ["CVE-2026-32312"],
            "title": "Forms export/access-control surface reachable",
            "paths": ["/front/form/form.form.php", "/front/form/access_control.form.php", "/front/form/answersset.form.php", "/public/front/form/form.form.php", "/public/front/form/access_control.form.php", "/public/front/form/answersset.form.php"],
            "positive_status": [200, 302, 400, 401, 403, 405],
            "body_any": [],
            "confidence": "surface",
            "note": "Forms routes exist; export/access-control CVEs require version or authenticated controlled validation.",
        },
        {
            "cves": ["CVE-2026-42321"],
            "title": "Asset lock surface reachable",
            "paths": ["/front/lock.form.php", "/public/front/lock.form.php"],
            "positive_status": [200, 302, 400, 401, 403, 405],
            "body_any": [],
            "confidence": "surface",
            "note": "Asset lock route exists; stored-XSS validation requires authentication and a controlled test value.",
        },
        {
            "cves": ["CVE-2022-36112", "CVE-2022-39276", "CVE-2025-52567"],
            "title": "RSS feed surface reachable",
            "paths": ["/front/rssfeed.php", "/public/front/rssfeed.php"],
            "positive_status": [200, 400, 401, 403, 405],
            "body_any": [],
            "confidence": "surface",
            "note": "RSS feed surface exists; SSRF CVEs require authenticated/configured validation.",
        },
        {
            "cves": ["CVE-2023-22500", "CVE-2022-31068"],
            "title": "Inventory/refused files directories exposed",
            "paths": ["/files/_inventories", "/files/_inventories/", "/files/_inventory", "/files/_inventory/", "/files/_tmp"],
            "positive_status": [200, 301, 302, 307, 308, 403],
            "body_any": [],
            "confidence": "indicator",
            "note": "Inventory-related file directory is reachable; review web server exposure.",
        },
        {
            "cves": ["CVE-2020-15175", "CVE-2023-23610", "CVE-2025-64516"],
            "title": "Documents/files storage exposure",
            "paths": ["/files", "/files/", "/files/_uploads", "/files/_uploads/", "/files/_dumps", "/files/_dumps/"],
            "positive_status": [200, 301, 302, 307, 308, 403],
            "body_any": [],
            "confidence": "indicator",
            "note": "Files storage path is reachable; directory listing or direct access can indicate exposure.",
        },
    ]

    def __init__(self):
        self.session = requests.Session()
        self.session.headers.update({"User-Agent": "GLPI-Killer"})

    def get(self, path):
        url = Config.GLPI_URL + path
        if Config.DEBUG:
            print("[DEBUG] GET : " + url)
        return url, self.session.get(url, timeout=10, verify=False, proxies=Config.PROXY, headers=Config.HEADERS, allow_redirects=False)

    def bodyMatches(self, response, needles):
        if not needles:
            return True
        body = response.content.decode("utf-8", errors="ignore")
        for needle in needles:
            if re.search(re.escape(needle), body, re.IGNORECASE):
                return True
        return False

    def evidenceConfidence(self, blade, response):
        confidence = blade["confidence"]
        if confidence != "strong" and response.status_code in [401, 403]:
            return "surface"
        return confidence

    def recordEvidence(self, blade, url, status, confidence):
        evidence = {
            "title": blade["title"],
            "cves": blade["cves"],
            "confidence": confidence,
            "url": url,
            "status": status,
        }
        key = (evidence["title"], tuple(evidence["cves"]), evidence["url"], evidence["status"])
        existing = set((item["title"], tuple(item["cves"]), item["url"], item["status"]) for item in Config.CVE_SURFACE_EVIDENCE)
        if key not in existing:
            Config.CVE_SURFACE_EVIDENCE.append(evidence)
        hint = blade.get("version_hint")
        if hint and hint not in Config.VERSION_HINTS:
            Config.VERSION_HINTS.append(hint)
        reason = blade.get("version_reason")
        if reason and reason not in Config.VERSION_REASONING:
            Config.VERSION_REASONING.append(reason)

    def reportPositive(self, blade, url, response):
        confidence = self.evidenceConfidence(blade, response)
        status = response.status_code
        self.recordEvidence(blade, url, status, confidence)
        cves = ", ".join(blade["cves"])
        message = blade["title"] + " [" + cves + "] at " + url + " (HTTP " + HttpEvidence.responseSummary(response) + ")"
        if confidence == "strong":
            Reporter.inc("cve_blades_positive")
            Reporter.found(message + " - " + blade["note"])
        elif confidence == "indicator":
            Reporter.potential(message + " - " + blade["note"], confidence)
        else:
            Reporter.surface(message + " - " + blade["note"], confidence)

    def runBlade(self, blade, index, total):
        Reporter.inc("cve_blades_total")
        Reporter.progress("CVE blade", index, total, blade["title"] + " [" + ", ".join(blade["cves"]) + "]")
        statuses = []
        for path in blade["paths"]:
            try:
                url, response = self.get(path)
            except requests.RequestException as e:
                if Config.DEBUG:
                    print("[DEBUG] CVE blade failed : " + str(e))
                continue
            statuses.append(path + "=" + HttpEvidence.responseSummary(response))
            if HttpEvidence.isRedirect(response) or HttpEvidence.isLoginOrGenericGlpiPage(response):
                continue
            if response.status_code not in blade["positive_status"]:
                continue
            if not self.bodyMatches(response, blade["body_any"]):
                continue
            self.reportPositive(blade, url, response)
            return True
        if not statuses:
            Reporter.miss("CVE blade inconclusive/no response : " + blade["title"])
        else:
            Reporter.miss("No active indicator for " + blade["title"] + " (" + ", ".join(statuses[-4:]) + ")")
        return False

    def run(self):
        Reporter.section("Running CVE blades")
        Reporter.info("CVE blades use non-destructive GET validation. SQLi/RCE/account-takeover CVEs stay potential unless a safe exposure indicator is present.")
        for index, blade in enumerate(self.blades, 1):
            self.runBlade(blade, index, len(self.blades))
