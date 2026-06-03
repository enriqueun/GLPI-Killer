from inc import Config
from inc.HttpEvidence import HttpEvidence
from inc.Reporter import Reporter

import requests, re
from urllib.parse import urljoin

class CredentialMatrix:

    def validateAuth(self, session, request, user):
        location = request.headers.get("Location", "")
        if request.status_code in [301, 302, 303, 307, 308] and location and not HttpEvidence.isAuthRedirect(request):
            Reporter.inc("credentials_valid")
            Reporter.found('Valid user account found : ' + user[0] + ':' + user[1])
            return True
        if request.status_code in [301, 302, 303, 307, 308] and location:
            try:
                follow = session.get(urljoin(Config.GLPI_URL + "/", location), timeout=10, verify=False, proxies=Config.PROXY, headers=Config.HEADERS)
                if not HttpEvidence.isLoginOrGenericGlpiPage(follow) and self.hasAuthenticatedMarkers(follow):
                    Reporter.inc("credentials_valid")
                    Reporter.found('Valid user account found : ' + user[0] + ':' + user[1])
                    return True
            except requests.RequestException:
                pass
        elif request.status_code == 200 and not HttpEvidence.isLoginOrGenericGlpiPage(request) and self.hasAuthenticatedMarkers(request):
            Reporter.inc("credentials_valid")
            Reporter.found('Valid user account found : ' + user[0] + ':' + user[1])
            return True
        Reporter.miss('Invalid credentials : ' + user[0] + ':' + user[1] + ' (HTTP ' + str(request.status_code) + ')')
        return False

    def hasAuthenticatedMarkers(self, response):
        body = response.content.decode('utf-8', errors='ignore').lower()
        markers = ["/front/logout.php", "logout", "central.php", "helpdesk.public.php", "glpiname"]
        return any(marker in body for marker in markers)

    def getLoginField(self, content):
        if Config.VERSION.startswith("0."):
            login = "login_name"
        else:
            fields = re.findall(r'name="(field[a-z0-9]{14})', content)
            login = fields[0] if fields else "login_name"
        return login


    def getPasswordField(self, content):
        if Config.VERSION.startswith("0."):
            password = "login_password"
        else:
            fields = re.findall(r'name="(field[a-z0-9]{14})', content)
            password = fields[1] if len(fields) > 1 else "login_password"
        return password

    def getCSRFField(self, content):
        match = re.search(r'name="_glpi_csrf_token"\s+value="([^"]+)"', content)
        if match:
            return match.group(1)
        return ""

    def Authenticate(self, session, user, loginField, passwordField, CSRFField):
        payload = {'_glpi_csrf_token': CSRFField, passwordField: user[1], loginField: user[0], 'submit': 'Submit'}
        cookie = {}
        if Config.COOKIE and "=" in Config.COOKIE:
            cookie = {Config.COOKIE.split('=')[0]:Config.COOKIE.split('=', 1)[1]}
        if Config.DEBUG:
            print("[DEBUG] POST : " + Config.GLPI_URL + "/front/login.php")
        Config.HEADERS['Referer'] = Config.GLPI_URL + "/"
        r = session.post(Config.GLPI_URL + "/front/login.php", data=payload, cookies=cookie, timeout=10, allow_redirects=False, verify=False, proxies=Config.PROXY, headers=Config.HEADERS)
        return self.validateAuth(session, r, user)

    def getAuthForm(self, user):
        if Config.DEBUG:
            print("[DEBUG] GET : " + Config.GLPI_URL)
        session = requests.Session()
        r = session.get(Config.GLPI_URL, timeout=10, verify=False, proxies=Config.PROXY, headers=Config.HEADERS)
        set_cookie = r.headers.get('Set-Cookie')
        Config.COOKIE = set_cookie.split(';')[0] if set_cookie else ""
        content = r.content.decode('utf-8', errors='ignore')
        loginField = self.getLoginField(content)
        passwordField = self.getPasswordField(content)
        CSRFField = self.getCSRFField(content)
        if not CSRFField:
            Reporter.warn("Login CSRF token not found; skipping credential test for " + user[0] + ":" + user[1])
            return False
        return self.Authenticate(session, user, loginField, passwordField, CSRFField)

    def credentials(self):
        Reporter.section('Running credential matrix')
        if Config.CREDSFILE:
            try:
                with open(Config.CREDSFILE,"r") as users_file:
                    users = [line.rstrip('\n').split(':', 1) for line in users_file if ':' in line]
            except Exception as e:
                Reporter.error(Config.CREDSFILE + ' file not found')
                return False
        else:
            users = Config.USERS

        if not users:
            Reporter.warn("No credentials loaded for the matrix")
            return False

        for index, user in enumerate(users, 1):
            if len(user) != 2:
                continue
            Reporter.inc("credentials_tested")
            Reporter.progress("Credential", index, len(users), user[0] + ":" + user[1])
            if Config.DEBUG:
                print("[DEBUG] Trying " + user[0] + ":" + user[1])
            try:
                self.getAuthForm(user)
            except Exception as e:
                Reporter.error("Credential matrix failed for " + user[0] + ":" + user[1])
                if Config.DEBUG:
                    print("[DEBUG] Credential matrix failed : " + str(e))
