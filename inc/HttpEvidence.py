import json
import re
from urllib.parse import urlparse


class HttpEvidence:
    redirect_statuses = [301, 302, 303, 307, 308]

    @staticmethod
    def text(response):
        return response.content.decode("utf-8", errors="ignore")

    @staticmethod
    def location(response):
        return response.headers.get("Location", "")

    @staticmethod
    def isRedirect(response):
        return response.status_code in HttpEvidence.redirect_statuses

    @staticmethod
    def isAuthRedirect(response):
        if not HttpEvidence.isRedirect(response):
            return False
        location = HttpEvidence.location(response).lower()
        if not location:
            return True
        return (
            "redirect=" in location
            or "/front/login.php" in location
            or "/index.php" in location
            or location.endswith("/")
        )

    @staticmethod
    def isHtml(response):
        content_type = response.headers.get("Content-Type", "").lower()
        body = HttpEvidence.text(response).lstrip().lower()
        return "text/html" in content_type or body.startswith("<!doctype html") or body.startswith("<html")

    @staticmethod
    def isLoginOrGenericGlpiPage(response):
        body = HttpEvidence.text(response).lower()
        if not HttpEvidence.isHtml(response):
            return False
        markers = [
            "name=\"_glpi_csrf_token\"",
            "csrf_token",
            "front/login.php",
            "glpi-form",
            "display_login",
            "login_name",
            "login_password",
        ]
        return any(marker in body for marker in markers)

    @staticmethod
    def hasAny(response, needles):
        if not needles:
            return True
        body = HttpEvidence.text(response)
        return any(re.search(re.escape(needle), body, re.IGNORECASE) for needle in needles)

    @staticmethod
    def jsonBody(response):
        try:
            return json.loads(HttpEvidence.text(response))
        except Exception:
            return None

    @staticmethod
    def isExpectedFile(path, response):
        if response.status_code != 200:
            return False
        if HttpEvidence.isLoginOrGenericGlpiPage(response):
            return False
        body = HttpEvidence.text(response)
        path_lower = path.lower()

        if path_lower.endswith(".json") or path_lower.endswith("composer.lock"):
            data = HttpEvidence.jsonBody(response)
            if data is None:
                return False
            if path_lower.endswith("package.json"):
                return isinstance(data, dict) and ("name" in data or "version" in data or "dependencies" in data)
            if path_lower.endswith("installed.json"):
                return isinstance(data, (dict, list))
            return isinstance(data, dict) and "packages" in data

        if path_lower.endswith(".log"):
            if HttpEvidence.isHtml(response) or len(body.strip()) == 0:
                return False
            return bool(re.search(r"\d{4}[-/]\d{2}[-/]\d{2}|error|warning|cron|sql|mail", body, re.IGNORECASE))

        if path_lower.endswith("changelog.md"):
            return "glpi" in body.lower() and bool(re.search(r"^#+\s+|\n#+\s+", body))

        if path_lower.endswith("telemetry.php"):
            data = HttpEvidence.jsonBody(response)
            return isinstance(data, dict) and any(key in data for key in ["glpi", "plugins", "system", "db"])

        if path_lower.endswith("status.php"):
            data = HttpEvidence.jsonBody(response)
            if isinstance(data, dict):
                return True
            return bool(re.search(r"\b(database|cache|main|replica|ok)\b", body, re.IGNORECASE))

        if path_lower.endswith("htmLawedTest.php".lower()):
            return HttpEvidence.hasAny(response, ["htmLawed", "hhook", "textarea"])

        return not HttpEvidence.isHtml(response) or len(body.strip()) > 0

    @staticmethod
    def isDirectoryListing(response):
        if response.status_code != 200 or HttpEvidence.isLoginOrGenericGlpiPage(response):
            return False
        body = HttpEvidence.text(response)
        return "Index of" in body or bool(re.search(r'<a href=["\']\.\./["\']', body, re.IGNORECASE))

    @staticmethod
    def isExpectedServerApp(path, response):
        if response.status_code != 200 or HttpEvidence.isLoginOrGenericGlpiPage(response):
            return False
        body = HttpEvidence.text(response).lower()
        path = path.lower()
        markers = {
            "/phpmyadmin": ["phpmyadmin", "pma_username"],
            "/adminer": ["adminer", "server", "username"],
            "/ocsreport": ["ocs inventory", "ocsreports", "ocsreport"],
        }
        return any(marker in body for marker in markers.get(path, []))

    @staticmethod
    def responseSummary(response):
        if HttpEvidence.isAuthRedirect(response):
            return str(response.status_code) + " auth-redirect"
        if HttpEvidence.isLoginOrGenericGlpiPage(response):
            return str(response.status_code) + " login-page"
        return str(response.status_code)
