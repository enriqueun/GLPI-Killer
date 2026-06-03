from inc import Config, ImportPlugin
from inc.HttpEvidence import HttpEvidence
from inc.Reporter import Reporter

import requests

class PluginHunt:

    def getPlugin(self, plugin):
        if Config.DEBUG:
            print("[DEBUG] GET : " + Config.GLPI_URL + plugin[0])
        pluginfolder = "/".join(plugin[0].split("/", 3)[:3]) 
        try:
            r = requests.get(Config.GLPI_URL + plugin[0], timeout=10, verify=False, proxies=Config.PROXY, headers=Config.HEADERS, allow_redirects=False)
            found = r.status_code == 200 and not HttpEvidence.isLoginOrGenericGlpiPage(r)
            if not found and r.status_code == 404:
                r = requests.get(Config.GLPI_URL + pluginfolder, timeout=10, verify=False, proxies=Config.PROXY, headers=Config.HEADERS, allow_redirects=False)
                found = HttpEvidence.isDirectoryListing(r)
            if found:
                Reporter.inc("plugins_found")
                Reporter.found('Plugin found : ' + plugin[1] + ' (HTTP ' + str(r.status_code) + ')')
                obj = ImportPlugin().importModule(plugin[3])
                if obj:
                    try:
                        obj.initPlugin(plugin)
                    except Exception as e:
                        Reporter.warn("Plugin found but version trace failed : " + plugin[1])
                        if Config.DEBUG:
                            print("[DEBUG] Plugin version trace failed : " + str(e))
            else:
                Reporter.miss('Plugin not found : ' + plugin[1] + ' (' + HttpEvidence.responseSummary(r) + ')')
        except requests.RequestException as e:
            Reporter.error('Plugin hunt failed : ' + plugin[1])
            if Config.DEBUG:
                print("[DEBUG] Plugin hunt failed : " + str(e))

    def plugins(self):
        plugins = Config.PLUGINS
        Reporter.section('Hunting plugins')
        for index, plugin in enumerate(plugins, 1):
            Reporter.inc("plugins_total")
            Reporter.progress("Plugin", index, len(plugins), plugin[1])
            self.getPlugin(plugin)
