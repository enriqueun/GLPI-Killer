from inc import Config
from inc.HttpEvidence import HttpEvidence
from inc.Reporter import Reporter

import requests, re

class ExposureHunt:

    def listFolder(self, folder):
        if Config.DEBUG:
            print("[DEBUG] GET : " + folder)
        try:
            r = requests.get(folder, timeout=10, verify=False, proxies=Config.PROXY, headers=Config.HEADERS)
            contents = re.findall(r'<td><a href=\".*?\"', r.content.decode('utf-8', errors='ignore'))
            for content in contents[1:]:
                content = content[content.find('"')+len('"'):]
                content = content[:content.find("\"")]
                Reporter.found('Folder listing item : ' + folder + "/" + content)
        except requests.RequestException as e:
            if Config.DEBUG:
                print("[DEBUG] Folder listing failed : " + str(e))

    def getFile(self, file):
        if Config.DEBUG:
            print("[DEBUG] GET : " + Config.GLPI_URL + file)
        try:
            r = requests.get(Config.GLPI_URL + file, timeout=10, verify=False, proxies=Config.PROXY, headers=Config.HEADERS, allow_redirects=False)
            if HttpEvidence.isExpectedFile(file, r):
                Reporter.inc("files_found")
                Reporter.found('Interesting file found : ' + Config.GLPI_URL + file + ' (HTTP ' + str(r.status_code) + ')')
            else:
                Reporter.miss('File not exposed : ' + file + ' (' + HttpEvidence.responseSummary(r) + ')')
        except requests.RequestException as e:
            Reporter.error('File hunt failed : ' + file)
            if Config.DEBUG:
                print("[DEBUG] File hunt failed : " + str(e))

    def getFolder(self, folder):
        if Config.DEBUG:
            print("[DEBUG] GET : " + Config.GLPI_URL + folder)
        try:
            r = requests.get(Config.GLPI_URL + folder, timeout=10, verify=False, proxies=Config.PROXY, headers=Config.HEADERS, allow_redirects=False)
            if HttpEvidence.isDirectoryListing(r):
                Reporter.inc("folders_found")
                Reporter.found('Interesting folder found : ' + Config.GLPI_URL + folder + ' (HTTP ' + str(r.status_code) + ')')
                self.listFolder(Config.GLPI_URL + folder)
            else:
                Reporter.miss('Folder not exposed : ' + folder + ' (' + HttpEvidence.responseSummary(r) + ')')
        except requests.RequestException as e:
            Reporter.error('Folder hunt failed : ' + folder)
            if Config.DEBUG:
                print("[DEBUG] Folder hunt failed : " + str(e))

    def getServer(self, url):
        if Config.DEBUG:
            print("[DEBUG] GET : " + Config.SERVER_ROOT + url)
        try:
            r = requests.get(Config.SERVER_ROOT + url, timeout=10, verify=False, proxies=Config.PROXY, headers=Config.HEADERS, allow_redirects=False)
            if HttpEvidence.isExpectedServerApp(url, r):
                Reporter.inc("server_urls_found")
                Reporter.found('Interesting URL found : ' + Config.SERVER_ROOT + url + ' (HTTP ' + str(r.status_code) + ')')
            else:
                Reporter.miss('Server URL not exposed : ' + url + ' (' + HttpEvidence.responseSummary(r) + ')')
        except requests.RequestException as e:
            Reporter.error('Server path hunt failed : ' + url)
            if Config.DEBUG:
                print("[DEBUG] Server path hunt failed : " + str(e))


    def files(self):
        Reporter.section('Hunting exposed files')
        for index, file in enumerate(Config.FILES, 1):
            Reporter.inc("files_total")
            Reporter.progress("File", index, len(Config.FILES), file)
            self.getFile(file)
        Reporter.section('Hunting exposed folders')
        for index, folder in enumerate(Config.FOLDERS, 1):
            Reporter.inc("folders_total")
            Reporter.progress("Folder", index, len(Config.FOLDERS), folder)
            self.getFolder(folder)
        Reporter.section('Hunting server paths')
        for index, url in enumerate(Config.SERVER, 1):
            Reporter.inc("server_urls_total")
            Reporter.progress("Server URL", index, len(Config.SERVER), url)
            self.getServer(url)
