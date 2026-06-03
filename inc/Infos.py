from inc import Config, Exploits, AjaxTelemetry
from inc.HttpEvidence import HttpEvidence
from inc.Reporter import Reporter
from inc.VersionFingerprint import VersionFingerprint

from packaging.version import Version
import requests, json, re

class TargetRecon:

    def tryTelemetry(self):
        if Config.DEBUG:
            print("[DEBUG] GET : " + Config.GLPI_URL + "/ajax/telemetry.php")
        try:
            Reporter.progress("Info", 2, 3, Config.GLPI_URL + "/ajax/telemetry.php")
            r = requests.get(Config.GLPI_URL + "/ajax/telemetry.php", timeout=10, verify=False, proxies=Config.PROXY, headers=Config.HEADERS, allow_redirects=False)
        except requests.RequestException:
            Reporter.miss("Telemetry endpoint not reachable")
            return False

        if HttpEvidence.isAuthRedirect(r) or HttpEvidence.isLoginOrGenericGlpiPage(r):
            Reporter.miss("Telemetry endpoint not exposed (" + HttpEvidence.responseSummary(r) + ")")
            return False
        if (r.status_code == 200):
            try:
                content = r.content.decode('utf-8')
                start = content.find('{')
                end = content.find('</code></pre>')
                if start != -1:
                    Config.AJAX_TELEMETRY = json.loads(content[start:end if end != -1 else len(content)])
                    Reporter.ok("Telemetry endpoint reachable and parsed")
                    return True
            except:
                Reporter.warn("Telemetry endpoint reachable but response could not be parsed")
                return False
        Reporter.miss("Telemetry endpoint returned " + HttpEvidence.responseSummary(r))


    def tryGetVersion(self):
        if Config.DEBUG:
            print("[DEBUG] GET : " + Config.GLPI_URL + "/ajax/telemetry.php")
        r = requests.get(Config.GLPI_URL + "/ajax/telemetry.php", timeout=10, verify=False, proxies=Config.PROXY, headers=Config.HEADERS, allow_redirects=False)
        if (r.status_code == 200):
            content = r.content.decode('utf-8')
            Config.AJAX_TELEMETRY = json.loads(content[content.find('{'):content.find('</code></pre>')])

    def getVersion(self, content):
        for pattern in [
            r"GLPI version\s+([0-9]+(?:\.[0-9]+){1,3})",
            r'">\s*GLPI\s+([0-9]+(?:\.[0-9]+){1,3})\s+Copyright',
            r"GLPI_VERSION['\"]?\s*[:=]\s*['\"]([0-9]+(?:\.[0-9]+){1,3})",
        ]:
            match = re.search(pattern, content, re.IGNORECASE)
            if match:
                try:
                    Version(match.group(1))
                    return match.group(1)
                except:
                    pass
        try:
            # Find GLPI version V10+ from source map when the login page hides it.
            r = requests.get(Config.GLPI_URL + "/public/lib/photoswipe.js.map", timeout=10, verify=False, proxies=Config.PROXY, headers=Config.HEADERS)
            if (r.status_code == 200):
                content = r.content.decode('utf-8')
                match = re.search(r"glpi-([0-9]+(?:\.[0-9]+){1,3})/glpi/node_modules/", content)
                if match:
                    Config.VERSION_CONFIDENCE = "high"
                    Config.VERSION_METHOD = "/public/lib/photoswipe.js.map"
                    return match.group(1)
        except requests.RequestException:
            pass
        return False

    def lockVersion(self):
        if Config.DEBUG:
            print("[DEBUG] GET : " + Config.GLPI_URL)
        if not Config.VERSION:
            if not AjaxTelemetry().getGLPIVersion():
                Reporter.progress("Info", 3, 3, Config.GLPI_URL + " version fingerprint")
                r = requests.get(Config.GLPI_URL, timeout=10, verify=False, proxies=Config.PROXY, headers=Config.HEADERS)
                content = r.content.decode('utf-8', errors='ignore')
                version = self.getVersion(content)
                if not version:
                    version = VersionFingerprint().detect(content)
                if version:
                    Config.VERSION = version.strip()
                    if not Config.VERSION_CONFIDENCE:
                        Config.VERSION_CONFIDENCE = "high"
                        Config.VERSION_METHOD = "explicit page marker"
            if not Config.VERSION:
                Reporter.warn("Cannot lock GLPI version; CVE module will rely on active blades if armed")
                return True
        confidence = Config.VERSION_CONFIDENCE if Config.VERSION_CONFIDENCE else "unknown"
        method = (" via " + Config.VERSION_METHOD) if Config.VERSION_METHOD else ""
        Reporter.ok("Version of GLPI : " + Config.VERSION + " (confidence: " + confidence + method + ")")
        return True
    
    def openTarget(self):
        try:
            if Config.DEBUG:
                print("[DEBUG] GET : " + Config.GLPI_URL)
            Reporter.progress("Info", 1, 3, Config.GLPI_URL)
            r = requests.get(Config.GLPI_URL, timeout=10, verify=False, proxies=Config.PROXY, headers=Config.HEADERS)
            Reporter.ok("Target responded with HTTP " + str(r.status_code))
            Reporter.info("Server Header : " + r.headers.get('Server', 'Unknown'))
            Config.SERVER_ROOT = "/".join(Config.GLPI_URL.split("/", 3)[:3])
            self.tryTelemetry()
            return self.lockVersion()
        except Exception as e:
            if Config.DEBUG:
                print(e)
            Reporter.error(Config.GLPI_URL + ' seems not accessible')
            return False

    def getInfo(self):
        Reporter.section('Opening target recon')
        if (self.openTarget()):
            return True
        return False
