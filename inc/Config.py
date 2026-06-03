import requests
requests.packages.urllib3.disable_warnings() 

# Debug mode is disable by default
DEBUG = False

# Base URL of the target GLPI
GLPI_URL = ""

# Root folder of the target GLPI
SERVER_ROOT = ""

# Version of the target GLPI
VERSION = ""
VERSION_CONFIDENCE = ""
VERSION_METHOD = ""
VERSION_EVIDENCE = []
VERSION_HINTS = []
VERSION_REASONING = []
CVE_SURFACE_EVIDENCE = []

# Default value of JSON Telemetry page
AJAX_TELEMETRY = {}

# Internal flag: true when no module selector was passed, so the default run is aggressive.
FULLHUNT = False

# By default do not run CVE correlation on GLPI
EXPLOIT = False

# By default do not run the credential matrix on GLPI
CREDSMATRIX = False

# By default do not use a credential matrix file
CREDSFILE = False

# By default do not run exposure modules on GLPI
EXPOSUREHUNT = False

# By default do not run plugin hunt modules on GLPI
PLUGINHUNT = False

# Proxy configuration
PROXY = {"http"  : "", "https" : ""}

# Custom header configuration {"header" : "value"}
HEADERS = {}

# Try to refresh GLPI release CVEs from GitHub at runtime.
ONLINE_CVES = True
GLPI_RELEASES_API = "https://api.github.com/repos/glpi-project/glpi/releases?per_page=100"
GLPI_LATEST_RELEASES = {"10.0": "10.0.25", "11.0": "11.0.7"}
ONLINE_FINGERPRINT = True
VERSION_CANDIDATES = []
FINGERPRINT_MAX_ASSETS = 3
FINGERPRINT_MAX_TAGS = 80

COOKIE = ""

SERVER = ['/phpmyadmin',
        '/adminer',
        '/ocsreport',
        ]

FILES = ['/ajax/telemetry.php',
        '/CHANGELOG.md',
        '/status.php',
        '/package.json',
        '/composer.lock',
        '/vendor/composer/installed.json',
        '/files/_log/cron.log',
        '/files/_log/event.log',
        '/files/_log/php-errors.log',
        '/files/_log/mail.log',
        '/files/_log/sql-errors.log',
        '/vendor/htmlawed/htmlawed/htmLawedTest.php'

        ]

FOLDERS = ['/files',
           '/files/_dumps',
           '/files/_uploads',
           '/plugins',
           '/plugins_old',
           ]

# ['USER', 'PASSWORD']
USERS = [['glpi','glpi'],
         ['post-only','postonly'],
         ['tech','tech'],
         ['normal', 'normal'],
         ['admin', 'admin']
         ]

# ['URL_VERIFY', 'PLUGIN_NAME', 'PLUGIN_URL', 'PLUGIN_CLASS']
PLUGINS = [['/plugins/addressing/LICENSE', 'IP Report', 'https://plugins.glpi-project.org/#/plugin/addressing', 'PluginAddressing'],
           ['/plugins/fusioninventory/js/footer.js', 'FusionInventory', 'https://plugins.glpi-project.org/#/plugin/fusioninventory', 'PluginFusionInventory'],
           ['/plugins/dashboard/changelog.txt', 'Dashboard', 'https://plugins.glpi-project.org/#/plugin/dashboard', 'PluginDashboard'],
           ['/plugins/datainjection/datainjection.xml', 'Data Injection', 'https://plugins.glpi-project.org/#/plugin/datainjection', 'PluginDataInjection'],
           ['/plugins/fields/plugin.xml', 'Fields', 'https://plugins.glpi-project.org/#/plugin/field', 'PluginFields'],
           ['/plugins/formcreator/package.json', 'FormCreator', 'https://plugins.glpi-project.org/#/plugin/formcreator', 'PluginFormCreator'],
           ['/plugins/genericobject/genericobject.xml', 'Generic Objects Management', 'https://plugins.glpi-project.org/#/plugin/genericobject', 'PluginGenericObjectsManagement'],
           ['/plugins/mreporting/mreporting.xml', 'More Reporting', 'https://plugins.glpi-project.org/#/plugin/mreporting', 'PluginMoreReporting'],
           ['/plugins/ocsinventoryng/docs/CHANGELOG.txt', 'OCS Inventory NG', 'https://plugins.glpi-project.org/#/plugin/ocsinventoryng', 'PluginOCSInventoryng'],
           ['/plugins/reports/LICENSE', 'Reports', 'https://plugins.glpi-project.org/#/plugin/reports', 'PluginReports'],
           ['/plugins/pdf/LICENSE', 'PDF', 'https://plugins.glpi-project.org/#/plugin/pdf', 'PluginPdf'],
           ['/plugins/archires/LICENSE', 'Network Architecture', 'https://plugins.glpi-project.org/#/plugin/archires', 'PluginArchires'],
           ['/plugins/room/room.xml', 'Room Management', 'https://plugins.glpi-project.org/#/plugin/room', 'PluginRoom'],
           ['/plugins/racks/locales/glpi.pot', 'Racks / Bays Management', 'https://plugins.glpi-project.org/#/plugin/racks', 'PluginRacks'],
           ['/plugins/manageentities/LICENSE', 'Entities Management', 'https://plugins.glpi-project.org/#/plugin/manageentities', 'PluginManageEntities'],
           ['/plugins/accounts/LICENSE', 'Accounts Inventory', 'https://plugins.glpi-project.org/#/plugin/accounts', 'PluginAccounts'],
           ['/plugins/appliances/LICENSE', 'Appliances Inventory', 'https://plugins.glpi-project.org/#/plugin/appliances', 'PluginAppliances'],
           ['/plugins/badges/locales/glpi.pot', 'Badges Inventory', 'https://plugins.glpi-project.org/#/plugin/badges', 'PluginBadgesInventory'],
           ['/plugins/certificates/LICENSE', 'Certificates Inventory', 'https://plugins.glpi-project.org/#/plugin/certificates', 'PluginCertificates'],
           ['/plugins/databases/LICENSE', 'Databases Inventory', 'https://plugins.glpi-project.org/#/plugin/databases', 'PluginDatabases'],
           ['/plugins/domains/locales/glpi.pot', 'Domains Inventory', 'https://plugins.glpi-project.org/#/plugin/domains', 'PluginDomainsInventory'],
           ['/plugins/financialreports/LICENSE', 'Financial Reports', 'https://plugins.glpi-project.org/#/plugin/financialreports', 'PluginFinancialReports'],
           ['/plugins/environment/LICENSE', 'Meta-Plugin Environment', 'https://plugins.glpi-project.org/#/plugin/environment',  'PluginEnvironment'],
           ['/plugins/shellcommands/locales/glpi.pot', 'Launch Shell Commands', 'https://plugins.glpi-project.org/#/plugin/shellcommands', 'PluginLaunchShellCommands'],
           ['/plugins/webapplications/LICENSE', 'Web Applications Inventory', 'https://plugins.glpi-project.org/#/plugin/webapplications', 'PluginWebApplications'],
           ['/plugins/order/plugin.xml', 'Order Management', 'https://plugins.glpi-project.org/#/plugin/order', 'PluginOrderManagement'],
           ['/plugins/uninstall/uninstall.xml', 'Uninstall', 'https://plugins.glpi-project.org/#/plugin/uninstall', 'PluginUninstall'],
           ['/plugins/geninventorynumber/plugin.xml', 'Inventory Number Generation', 'https://plugins.glpi-project.org/#/plugin/geninventorynumber', 'PluginInventoryNumberGeneration'],
           ['/plugins/behaviors/LICENSE', 'Behaviors', 'https://plugins.glpi-project.org/#/plugin/behaviors', 'PluginBehaviors'],
           ['/plugins/barcode/barcode.xml', 'Barcode', 'https://plugins.glpi-project.org/#/plugin/barcode', 'PluginBarcode'],
           ['/plugins/positions/locales/glpi.pot', 'Cartography', 'https://plugins.glpi-project.org/#/plugin/positions', 'PluginCartography'],
           ['/plugins/typology/locales/glpi.pot', 'Typology', 'https://plugins.glpi-project.org/#/plugin/typology', 'PluginTypology'],
           ['/plugins/mask/mask.xml', 'Mask', 'https://plugins.glpi-project.org/#/plugin/mask', 'PluginMask'],
           ['/plugins/surveyticket/LICENSE', 'SurveyTicket', 'https://plugins.glpi-project.org/#/plugin/surveyticket', 'PluginSurveyTicket'],
           ['/plugins/mantis/mantis.xml', 'MantisBT synchronization', 'https://plugins.glpi-project.org/#/plugin/mantis', 'PluginMantis'],
           ['/plugins/reservation/LICENCE', 'Reservation', 'https://plugins.glpi-project.org/#/plugin/reservation', 'PluginReservation'],
           ['/plugins/timezones/timezones.xml', 'Timezones', 'https://plugins.glpi-project.org/#/plugin/timezones', 'PluginTimezones'],
           ['/plugins/sccm/sccm.xml', 'SCCM', 'https://plugins.glpi-project.org/#/plugin/sccm', 'PluginSCCM'],
           ['/plugins/tag/plugin.xml', 'Tag', 'https://plugins.glpi-project.org/#/plugin/tag', 'PluginTag'],
           ['/plugins/news/plugin.xml', 'News', 'https://plugins.glpi-project.org/#/plugin/news', 'PluginNews'],
           ['/plugins/purgelogs/plugin.xml', 'Historical purge', 'https://plugins.glpi-project.org/#/plugin/purgelogs', 'PluginHistoricalPurge'],
           ['/plugins/escalade/escalade.xml', 'Escalade', 'https://plugins.glpi-project.org/#/plugin/escalade', 'PluginEscalade'],
           ['/plugins/moreticket/LICENSE', 'Moreticket', 'https://plugins.glpi-project.org/#/plugin/moreticket', 'PluginMoreTicket'],
           ['/plugins/itilcategorygroups/itilcategorygroups.xml', 'ItilCategory Groups', 'https://plugins.glpi-project.org/#/plugin/itilcategorygroups', 'PluginItilCategoryGroups'],
           ['/plugins/consumables/LICENSE', 'Consumables', 'https://plugins.glpi-project.org/#/plugin/consumables', 'PluginConsumables'],
           ['/plugins/printercounters/LICENSE', 'PrinterCounters', 'https://plugins.glpi-project.org/#/plugin/printercounters', 'PluginPrinterCounters'],
           ['/plugins/processmaker/processmaker.xml', 'Processmaker', 'https://plugins.glpi-project.org/#/plugin/processmaker', 'PluginProcessmaker'],
           ['/plugins/seasonality/README.md', 'Seasonality', 'https://plugins.glpi-project.org/#/plugin/seasonality', 'PluginSeasonality'],
           ['/plugins/tasklists/locales/glpi.pot', 'Tasks List (Kanban)', 'https://plugins.glpi-project.org/#/plugin/tasklists', 'PluginTasksList'],
           ['/plugins/mailanalyzer/mailanalyzer.xml', 'Mail Analyzer', 'https://plugins.glpi-project.org/#/plugin/mailanalyzer', 'PluginMailAnalyzer'],
           ['/plugins/mydashboard/locales/glpi.pot', 'My Dashboard', 'https://plugins.glpi-project.org/#/plugin/mydashboard', 'PluginMyDashboard'],
           ['/plugins/timelineticket/locales/glpi.pot', 'Timelineticket', 'https://plugins.glpi-project.org/#/plugin/timelineticket', 'PluginTimelineticket'],
           ['/plugins/airwatch/airwatch.xml', 'Airwatch connector', 'https://plugins.glpi-project.org/#/plugin/airwatch', 'PluginAirwatchConnector'],
           ['/plugins/archifun/funcarea.xml', 'Functional Areas', 'https://plugins.glpi-project.org/#/plugin/archifun', 'PluginFunctionalAreas'],
           ['/plugins/useditemsexport/plugin.xml', 'Used items export', 'https://plugins.glpi-project.org/#/plugin/useditemsexport', 'PluginUsedItemsExport'],
           ['/plugins/nebackup/nebackup.xml', 'Network Equipment Backup', 'https://plugins.glpi-project.org/#/plugin/nebackup', 'PluginNetworkEquipmentBackup'],
           ['/plugins/openvas/openvas.xml', 'OpenVAS', 'https://plugins.glpi-project.org/#/plugin/openvas', 'PluginOpenVAS'],
           ['/plugins/browsernotification/browsernotification.xml', 'Browser Notification', 'https://plugins.glpi-project.org/#/plugin/browsernotification', 'PluginBrowserNotification'],
           ['/plugins/credit/plugin.xml', 'Credit', 'https://plugins.glpi-project.org/#/plugin/credit', 'PluginCredit'],
           ['/plugins/xivo/xivo.xml', 'xivo', 'https://plugins.glpi-project.org/#/plugin/xivo', 'PluginXivo'],
           ['/plugins/glpi2mdt/glpi2mdt.xml', 'GLPI to MDT connector', 'https://plugins.glpi-project.org/#/plugin/glpi2mdt', 'PluginMDTConnector'],
           ['/plugins/telegrambot/telegrambot.xml', 'TelegramBot', 'https://plugins.glpi-project.org/#/plugin/telegrambot', 'PluginTelegramBot'],
           ['/plugins/cleanarchivedemails/cleanarchivedemails.xml', 'Clean Archived Emails', 'https://plugins.glpi-project.org/#/plugin/cleanarchivedemails', 'PluginCleanArchivedEmails'],
           ['/plugins/officeonline/js/officeonline.js', 'Office Online', 'https://plugins.glpi-project.org/#/plugin/officeonline', 'PluginOfficeOnline'],
           ['/plugins/satisfaction/satisfaction.js', 'More satisfaction', 'https://plugins.glpi-project.org/#/plugin/satisfaction', 'PluginMoreSatisfaction'],
           ['/plugins/gdrive/README.md', 'GDrive', 'https://plugins.glpi-project.org/#/plugin/GDrive', 'PluginGDrive'],
           ['/plugins/archisw/archisw.xml', 'Apps structure inventory', 'https://plugins.glpi-project.org/#/plugin/archisw', 'PluginAppsStructureInventory'],
           ['/plugins/dataflows/dataflows.xml', 'Dataflows inventory', 'https://plugins.glpi-project.org/#/plugin/dataflows', 'PluginDataflowsInventory'],
           ['/plugins/statecheck/statecheck.xml', 'Statecheck', 'https://plugins.glpi-project.org/#/plugin/statecheck', 'PluginStatecheck'],
           ['/plugins/archimap/archimap.xml', 'Diagrams', 'https://plugins.glpi-project.org/#/plugin/archimap', 'PluginDiagrams'],
           ['/plugins/metabase/metabase.xml', 'Metabase', 'https://plugins.glpi-project.org/#/plugin/metabase', 'PluginMetabase'],
           ['/plugins/orderservice/orderservice.xml', 'Order Service', 'https://plugins.glpi-project.org/#/plugin/orderservice', 'PluginOrderService'],
           ['/plugins/glpicheckingversion/glpicheckingversion.xml', 'GLPI Checking Version', 'https://plugins.glpi-project.org/#/plugin/glpicheckingversion', 'PluginGLPICheckingVersion'],
           ['/plugins/taskdrop/LICENSE', 'Task n Drop', 'https://plugins.glpi-project.org/#/plugin/TaskDrop', 'PluginTaskDrop'],
           ['/plugins/impacts/impacts.xml', 'Impacts', 'https://plugins.glpi-project.org/#/plugin/impacts', 'PluginImpacts'],
           ['/plugins/manufacturersimports/LICENSE', 'Manufacturers Web Imports', 'https://plugins.glpi-project.org/#/plugin/manufacturersimports', 'PluginManufacturersImports'],
           ]

# ['VENDOR', ['OPERANDE', 'VERSION'], 'DESC' ,'LINK', 'CVE']
CVE = [
       ['GLPI', [['<', '0.80.2']], 'Sensitive information disclosure' ,'https://nvd.nist.gov/vuln/detail/CVE-2011-2720', 'CVE-2011-2720'],
       ['GLPI', [['>=', '0.78'], ['<=', '0.80.61']], 'Remote file inclusion vulnerability in front/popup.php' ,'https://seclists.org/fulldisclosure/2012/Feb/157', 'CVE-2012-1037'],
       ['GLPI', [['<', '0.83.3']], 'Cross-site request forgery (CSRF)' ,'http://www.prajalkulkarni.com/2012/10/multiple-csrf-and-xss-vulnerabilities.html', 'CVE-2012-4002'],
       ['GLPI', [['<', '0.83.3']],'Multiple cross-site scripting', 'http://www.prajalkulkarni.com/2012/10/multiple-csrf-and-xss-vulnerabilities.html', 'CVE-2012-4003'],
       ['GLPI', [['=', '0.83.9']], 'Unserialize() Remote Code Execution' ,'https://www.exploit-db.com/exploits/26530', 'CVE-2013-2225'],
       ['GLPI', [['>=', '0.83'], ['<=', '0.83.8']], 'Multiple Error-based SQL Injection' ,'https://downloads.securityfocus.com/vulnerabilities/exploits/60693.txt', 'CVE-2013-2226'],
       ['GLPI', [['<', '0.84.2']], 'GLPI install.php Remote Command Execution' ,'https://www.exploit-db.com/exploits/28483', 'CVE-2013-5696'],
       ['GLPI', [['<', '0.84.7']], 'Access control defecting on cost criteria' ,'https://nvd.nist.gov/vuln/detail/CVE-2014-5032', 'CVE-2014-5032'],
       ['GLPI', [['<', '0.84.8']], 'Directory traversal vulnerability in inc/autoload.function.php' ,'http://tlk.tuxfamily.org/doku.php?id=writeup:cve-2014-8360', 'CVE-2014-8360'],
       ['GLPI', [['<', '0.85.1']], 'Blind SQL Injection in ajax/getDropdownValue.php' ,'https://www.exploit-db.com/exploits/35528', 'CVE-2014-9258'],
       ['GLPI', [['<=', '0.85.2']], 'Privilege escalation' ,'https://seclists.org/fulldisclosure/2015/Feb/71', 'CVE-2015-7685'],
       ['GLPI', [['>=', '0.85.0'], ['<=', '0.85.2']], 'Remote Code Execution' ,'https://seclists.org/fulldisclosure/2015/Feb/71', 'CVE-2015-7684'],
       ['GLPI', [['=', '0.90.4']], 'Cross-Site Request Forgery' ,'https://nvd.nist.gov/vuln/detail/CVE-2016-7507', 'CVE-2016-7507'],
       ['GLPI', [['=', '0.90.4']], 'Multiple SQL injection' ,'https://www.exploit-db.com/exploits/42262', 'CVE-2016-7508'],
       ['GLPI', [['=', '0.90.4']], 'Store XSS in Ticket' ,'https://nvd.nist.gov/vuln/detail/CVE-2016-7509', 'CVE-2016-7509'],
       ['GLPI', [['<=', '9.1.5']], 'front/backup.php file denial of service' ,'https://nvd.nist.gov/vuln/detail/CVE-2017-11183', 'CVE-2017-11183'],
       ['GLPI', [['<', '9.1.5']], 'SQL injection in front/devicesoundcard.php' ,'https://github.com/glpi-project/glpi/issues/2450', 'CVE-2017-11183'],
       ['GLPI', [['<=', '9.2.1']], 'Cross Site Scripting in /front/preference.php' ,'https://members.backbox.org/glpi-9-2-1-multiple-vulnerabilities/', 'CVE-2018-7563'],
       ['GLPI', [['<', '9.1.5']], 'SQL injection in front/devicesoundcard.php' ,'https://github.com/glpi-project/glpi/issues/2449', 'CVE-2017-11184'],
       ['GLPI', [['<', '9.1.5']], 'SQL injection in ajax/getDropdownValue.php' ,'https://github.com/glpi-project/glpi/issues/2456', 'CVE-2017-11329'],
       ['GLPI', [['<', '9.1.5.1']], 'SQL injection in ajax/common.tabs.php' ,'https://github.com/glpi-project/glpi/issues/2475', 'CVE-2017-11474'],
       ['GLPI', [['<', '9.1.5.1']], 'SQL injection in front/rulesengine.test.php' ,'https://github.com/glpi-project/glpi/issues/2476', 'CVE-2017-11475'],
       ['GLPI', [['>=', '9.2.0'], ['<', '9.3.0']], 'SQL injection in front/computer.php', 'https://github.com/glpi-project/glpi/issues/4270', 'CVE-2018-13049'],
       ['GLPI', [['<=', '9.2.1']], 'Remote code execution' ,'https://github.com/bowline90/RemoteCodeUploadGLPI', 'CVE-2018-7562'],
       ['GLPI', [['=', '9.3.1']], 'Cross Site Scripting (XSS) in /glpi/ajax/getDropDownValue.php' ,'https://nvd.nist.gov/vuln/detail/CVE-2019-1010307', 'CVE-2019-1010307'],
       ['GLPI', [['=', '9.3.1']], 'Frame and Form tags Injection' ,'https://nvd.nist.gov/vuln/detail/CVE-2019-1010310', 'CVE-2019-1010310'],
       ['GLPI', [['<=', '9.3.3']], 'Pre-authenticated SQL injection' ,'https://www.synacktiv.com/ressources/advisories/GLPI_9.3.3_SQL_Injection.pdf', 'CVE-2019-10232'],
       ['GLPI', [['>=', '9.3'], ['<', '9.3.4']], 'Type juggling authentication bypass', 'https://www.synacktiv.com/ressources/GLPI_9.4.0_Type_juggling_auth_bypass.pdf', 'CVE-2019-10231'],
       ['GLPI', [['>=', '9.4'], ['<', '9.4.1.1']], 'Type juggling authentication bypass', 'https://www.synacktiv.com/ressources/GLPI_9.4.0_Type_juggling_auth_bypass.pdf', 'CVE-2019-10231'],
       ['GLPI', [['>=', '9.3'], ['<', '9.3.4']], 'Timing attack user enumeration', 'https://www.synacktiv.com/ressources/GLPI_9.4.0_Timing_attack_user_enumeration.pdf', 'CVE-2019-10233'],
       ['GLPI', [['>=', '9.4'], ['<', '9.4.1.1']], 'Timing attack user enumeration', 'https://www.synacktiv.com/ressources/GLPI_9.4.0_Timing_attack_user_enumeration.pdf', 'CVE-2019-10233'],
       ['GLPI', [['>=', '9'], ['<', '9.4.1']], 'Unsafe password reset' ,'https://www.synacktiv.com/ressources/advisories/GLPI_9.4.0_unsafe_reset.pdf', 'CVE-2019-13240'],
       ['GLPI', [['>=', '9'], ['<', '9.4.3']], 'Cross Site Scripting in inc/user.class.php via a user picture' ,'https://www.synacktiv.com/ressources/advisories/GLPI_9.4.0_stored_XSS.pdf', 'CVE-2019-13239'],
       ['FusionInventory', [['>=', '9.3'], ['<', '9.3+1.4']], 'Arbitrary PHP function call', 'https://www.synacktiv.com/ressources/GLPI_FusionInventory_9.4.0_Arbitrary_call_user_func_array.pdf', 'CVE-2019-10477'],
       ['FusionInventory', [['>=', '9.4'], ['<', '9.4+1.1']], 'Arbitrary PHP function call', 'https://www.synacktiv.com/ressources/GLPI_FusionInventory_9.4.0_Arbitrary_call_user_func_array.pdf', 'CVE-2019-10477'],
       ['Fields', [['<=', '1.9.2']], 'Unauthenticated SQL Injection ajax/reorder.php via container_id and old_order parameters', 'https://github.com/pluginsGLPI/fields/pull/317', 'CVE-2019-12723'],
       ['News', [['<=', '1.5.2']], 'Stored Cross Site Scripting in /front/alert.form.php via $_POST[\'name\'] parameter', 'https://github.com/pluginsGLPI/news/pull/69', 'CVE-2019-12724'],
       ['Dashboard', [['<=', '0.9.7']], 'Incorrect access control /front/sh/df.php, /front/sh/issue.php, /front/sh/load.php, /front/sh/mem.php, /front/sh/traf.php, and /front/sh/uptime.php', 'https://github.com/stdonato/glpi-dashboard/commit/3a89f0085a221d7ad76d1104df6df6c634bd7f14', 'CVE-2019-12530'],
       ['GLPI', [['<', '9.4.3']], 'Account takeover', 'https://www.tarlogic.com/advisories/Tarlogic-2019-GPLI-Account-Takeover.txt', 'CVE-2019-14666'],
       ['GLPI', [['>=', '0.78'], ['<=', '9.4.5']], 'GZIP RCE', 'https://github.com/AlmondOffSec/PoCs/blob/master/glpi_rce_gzip/poc.txt', 'CVE-2020-11060'],
       ['GLPI', [['>=', '0.80'], ['<=', '9.4.5']], 'GLPI static encryption key', 'https://offsec.almond.consulting/multiple-vulnerabilities-in-glpi.html', 'CVE-2020-5248'],
       ['GLPI', [['>=', '0.90.1'], ['<=', '9.4.5']], 'Open Redirect', 'https://offsec.almond.consulting/multiple-vulnerabilities-in-glpi.html', 'CVE-2020-11034'],
       ['GLPI', [['<', '9.4.6']], 'Multiple XSS', 'https://offsec.almond.consulting/multiple-vulnerabilities-in-glpi.html', 'CVE-2020-11036'],
       ['GLPI', [['>=', '0.83.3'], ['<=', '9.4.5']], 'Weak CSRF tokens', 'https://offsec.almond.consulting/multiple-vulnerabilities-in-glpi.html', 'CVE-2020-11035'],
       ['GLPI', [['>', '0.68.1'], ['<=', '9.4.5']], 'Reflected XSS in Dropdown endpoints', 'https://offsec.almond.consulting/multiple-vulnerabilities-in-glpi.html', 'CVE-2020-11062'],
       ['GLPI', [['=', '9.4.5']], 'SQL injection on addme_observer and addme_assign', 'https://github.com/glpi-project/glpi/security/advisories/GHSA-344w-34h9-wwhh', 'CVE-2020-11032'],
       ['GLPI', [['>', '9.1'], ['<', '9.4.6']], 'Able to read any token through API user endpoint', 'https://github.com/glpi-project/glpi/security/advisories/GHSA-rf54-3r4w-4h55', 'CVE-2020-11033'],
       ['GLPI', [['>=', '0.68'], ['<', '9.5.2']], 'Multiple SQL Injections Stemming From isNameQuoted()', 'https://cve.mitre.org/cgi-bin/cvename.cgi?name=CVE-2020-15176', 'CVE-2020-15176'],
       ['GLPI', [['>=', '0.70'],['<', '9.5.2']], 'Unauthenticated File Deletion', 'https://cve.mitre.org/cgi-bin/cvename.cgi?name=CVE-2020-15175', 'CVE-2020-15175'],
       ['GLPI', [['>=', '9.5.0'], ['<', '9.5.2']], 'User information leakage in Public FAQ', 'https://cve.mitre.org/cgi-bin/cvename.cgi?name=CVE-2020-15217', 'CVE-2020-15217'],
       ['GLPI', [['>=', '0.65'], ['<', '9.5.2']], 'Unauthenticated Cross Site Scripting (XSS) in install/install.php', 'https://cve.mitre.org/cgi-bin/cvename.cgi?name=CVE-2020-15177', 'CVE-2020-15177'],
       ['GLPI', [['>', '9.1'],['<', '9.5.2']], 'SQL Injection in the APIs search function', 'https://cve.mitre.org/cgi-bin/cvename.cgi?name=CVE-2020-15226', 'CVE-2020-15226'],
       ['GLPI', [['<', '9.5.3']], 'Authenticated insecure direct object reference on ajax/getDropdownValue.php', 'https://cve.mitre.org/cgi-bin/cvename.cgi?name=2020-27663', 'CVE-2020-27663'],
       ['GLPI', [['<', '9.5.3']], 'Authenticated insecure direct object reference on ajax/comments.php', 'https://cve.mitre.org/cgi-bin/cvename.cgi?name=2020-27662', 'CVE-2020-27662'],
       ['GLPI', [['=', '9.5.0']], 'Authenticated read of any CalDAV calendars', 'https://cve.mitre.org/cgi-bin/cvename.cgi?name=2020-26212', 'CVE-2020-26212'],
       ['GLPI', [['=', '9.5.0']], 'SQL injection for all usage of "Clone" feature.', 'https://cve.mitre.org/cgi-bin/cvename.cgi?name=CVE-2020-15108', 'CVE-2020-15108'],
       ['GLPI', [['<', '9.5.4']], 'Unsafe Reflection in getItemForItemtype()', 'https://github.com/glpi-project/glpi/security/advisories/GHSA-qmw7-w2m4-rjwp', 'CVE-2021-21327'],
       ['GLPI', [['<=', '9.5.3']], 'Horizontal Privilege Escalation', 'https://github.com/glpi-project/glpi/security/advisories/GHSA-vmj9-cg56-p7wh', 'CVE-2021-21326'],
       ['GLPI', [['<', '9.5.4']], 'Stored XSS in budget type', 'https://github.com/glpi-project/glpi/security/advisories/GHSA-m574-f3jw-pwrf', 'CVE-2021-21325'],
       ['GLPI', [['<', '9.5.4']], 'Insecure Direct Object Reference', 'https://github.com/glpi-project/glpi/security/advisories/GHSA-jvwm-gq36-3v7v', 'CVE-2021-21324'],
       ['GLPI', [['<', '9.5.4']], 'XSS injection on ticket update', 'https://github.com/glpi-project/glpi/security/advisories/GHSA-2w7j-xgj7-3xgg', 'CVE-2021-21314'],
       ['GLPI', [['<', '9.5.4']], 'XSS on tabs', 'https://github.com/glpi-project/glpi/security/advisories/GHSA-h4hj-mrpg-xfgx', 'CVE-2021-21313'],
       ['GLPI', [['<', '9.5.4']], 'Stored XSS on documents', 'https://github.com/glpi-project/glpi/security/advisories/GHSA-c7f6-3mr7-3rq2', 'CVE-2021-21312'],
       ['GLPI', [['>=', '9.5.0'], ['<', '9.5.4']], 'XSS injection in ajax/kanban', 'https://github.com/glpi-project/glpi/security/advisories/GHSA-j4xj-4qmc-mmmx', 'CVE-2021-21258'],
       ['GLPI', [['=', '9.5.3']], 'Entities switch IDOR', 'https://github.com/glpi-project/glpi/security/advisories/GHSA-v3m5-r3mx-ff9j', 'CVE-2021-21255'],
       ['GLPI', [['<', '9.5.5']], 'Stored Cross-Site Scripting (XSS)', 'https://n3k00n3.github.io/blog/09042021/glpi_xss.html', 'CVE-2021-3486'],
       ['GLPI', [['<', '9.5.6']], 'CSRF Bypass', 'https://github.com/glpi-project/glpi/releases/tag/9.5.6', 'CVE-2021-39209'],
       ['GLPI', [['<', '9.5.6']], 'Autologin cookie accessible by scripts', 'https://github.com/glpi-project/glpi/releases/tag/9.5.6', 'CVE-2021-39210'],
       ['GLPI', [['>=', '9.2'], ['<', '9.5.6']], 'Disclosure of GLPI and server informations in telemetry endpoint', 'https://github.com/glpi-project/glpi/releases/tag/9.5.6', 'CVE-2021-39211'],
       ['GLPI', [['>=', '9.1'],['<', '9.5.6']], 'Bypassable IP restriction on GLPI API using custom header injection', 'https://github.com/glpi-project/glpi/releases/tag/9.5.6', 'CVE-2021-39213'],
       ['Ramo', [['=', '9.4.6']], 'SQL Injection in Ramo Plugin', 'https://packetstormsecurity.com/files/166285/Baixar-GLPI-Project-9.4.6-SQL-Injection.html', 'CVE-2021-44617'],
       ['GLPI', [['<', '9.5.7']], 'SQL injection using custom CSS administration form', 'https://github.com/glpi-project/glpi/commit/5c3eee696b503fdf502f506b00d15cf5b324b326', 'CVE-2022-21720'],
       ['GLPI', [['<=', '9.5.7']], 'Reflected XSS using reload button', 'https://github.com/glpi-project/glpi/commit/e9b16bc8e9b61ebb2d35b96b9c71cd25c5af9e48', 'CVE-2022-21719'],
       ['GLPI', [['<', '10.0.0']], 'LDAP password exposed on source code', 'https://github.com/glpi-project/glpi/security/advisories/GHSA-4r49-52q9-5fgr', 'CVE-2022-24867'],
       ['GLPI', [['>=', '0.90'],['<', '10.0.0']], 'Cross Site CSS Injection', 'https://github.com/glpi-project/glpi/security/advisories/GHSA-p94c-8qp5-gfpx', 'CVE-2022-24869'],
       ['GLPI', [['<', '10.0.0']], 'XSS / open redirect via SVG file upload', 'https://github.com/glpi-project/glpi/security/advisories/GHSA-9hg4-fpwv-gx78', 'CVE-2022-24868'],
       ['GLPI', [['=', '10.0.0'],['<', '10.0.1']], 'Stored XSS on Kanban', 'https://github.com/glpi-project/glpi/security/advisories/GHSA-33g2-m556-gccr', 'CVE-2022-24876'],
       ['GLPI', [['=', '10.0.0'],['<', '10.0.1']], 'SQL injection on search pages', 'https://github.com/glpi-project/glpi/security/advisories/GHSA-5w33-4wrx-8hvw', 'CVE-2022-29250'],
       ['GLPI', [['=', '10.0.0'],['<', '10.0.2']], 'SQL injection on login page', 'https://www.swascan.com/security-advisory-teclib-glpi/', 'CVE-2022-31061'],
       ['GLPI', [['<', '9.5.8']], 'SQL injection on login page', 'https://www.swascan.com/security-advisory-teclib-glpi/', 'CVE-2022-31061'],
       ['GLPI', [['>=', '10.0.0'],['<', '10.0.2']], 'SQL injection with _actor parameter in assistance objects', 'https://github.com/glpi-project/glpi/security/advisories/GHSA-9q9x-7xxh-w4cg', 'CVE-2022-31056'],
       ['GLPI', [['>=', '10.0.0'],['<', '10.0.2']], 'Unauthenticated Sensitive Data Exposure on Refused Inventory Files', 'https://github.com/glpi-project/glpi/security/advisories/GHSA-g4hm-6vfr-q3wg', 'CVE-2022-31068'],
       ['GLPI', [['>=', '9.5.0'],['<', '10.0.3']], 'XSS through registration API', 'https://github.com/glpi-project/glpi/security/advisories/GHSA-jrgw-cx24-56x5', 'CVE-2022-35945'],
       ['GLPI', [['>=', '9.5.0'],['<','10.0.3']], 'Leak of sensitive informations through login page error', 'https://github.com/glpi-project/glpi/security/advisories/GHSA-6mmq-x3j2-677j', 'CVE-2022-31143'],
       ['GLPI', [['=', '10.0.0'],['<', '10.0.3']], 'Stored XSS through global search', 'https://github.com/glpi-project/glpi/security/advisories/GHSA-43j5-xhvj-9236', 'CVE-2022-31187'],
       ['GLPI', [['<', '10.0.0'],['<', '10.0.3']], 'Command injection using a third-party library script', 'https://mayfly277.github.io/posts/GLPI-htmlawed-CVE-2022-35914/', 'CVE-2022-35914'],
       ['GLPI', [['<', '9.5.4']], 'Command injection using a third-party library script', 'https://mayfly277.github.io/posts/GLPI-htmlawed-CVE-2022-35914/', 'CVE-2022-35914'],
       ['GLPI', [['>=', '0.72'],['<', '10.0.3']], 'SQL injection through plugin controller', 'https://github.com/glpi-project/glpi/security/advisories/GHSA-92q5-pfr8-r9r2', 'CVE-2022-35946'],
       ['GLPI', [['>=', '10.0.0'],['<', '10.0.03']], 'Authentication via SQL injection', 'https://github.com/glpi-project/glpi/security/advisories/GHSA-7p3q-cffg-c8xh', 'CVE-2022-35947'],
       ['GLPI', [['<', '9.5.9']], 'Authentication via SQL injection', 'https://github.com/glpi-project/glpi/security/advisories/GHSA-7p3q-cffg-c8xh', 'CVE-2022-35947'],
       ['GLPI', [['>=', '10.0.0'],['<', '10.0.3']], 'Blind Server-Side Request Forgery (SSRF) in RSS feeds and planning', 'https://huntr.dev/bounties/a0788aa8-212f-4624-9086-8b7f391dddac/', 'CVE-2022-36112'],
       ['GLPI', [['>=', '0.70'],['<', '10.0.4']], 'Improper access to debug panel', 'https://github.com/glpi-project/glpi/security/advisories/GHSA-6c2p-wgx9-vrjc', 'CVE-2022-39370'],
       ['GLPI', [['<', '10.0.4']], 'User\'s session persist after permanently deleting his account', 'https://huntr.dev/bounties/62096b15-2b7b-4de3-96d1-32754c5f9d44/', 'CVE-2022-39234'],
       ['GLPI', [['>=', '0.65'],['<', '10.0.4']], 'Stored XSS on login page', 'https://huntr.dev/bounties/54fc907e-6983-4c24-b249-1440aac1643c/', 'CVE-2022-39262'],
       ['GLPI', [['>=', '9.1'],['<', '10.0.4']], 'SQL Injection on REST API', 'https://github.com/glpi-project/glpi/security/advisories/GHSA-cp6q-9p4x-8hr9', 'CVE-2022-39323'],     
       ['GLPI', [['<', '10.0.4']], 'Blind Server-Side Request Forgery (SSRF) in RSS feeds and planning', 'https://huntr.dev/bounties/7a88f92b-1ee2-4ca8-9cf8-05fcf6cfe73f/', 'CVE-2022-39276'],     
       ['GLPI', [['>=', '0.60'],['<', '10.0.4']], 'XSS in external links', 'https://huntr.dev/bounties/8e047ae1-7a7c-48e0-bee3-d1c36e52ff42/', 'CVE-2022-39277'],     
       ['GLPI', [['>=', '0.70'],['<', '10.0.4']], 'Stored XSS in user information', 'https://github.com/glpi-project/glpi/security/advisories/GHSA-5rj7-95qc-89h2', 'CVE-2022-39372'],     
       ['GLPI', [['>=', '10.0.0'],['<', '10.0.4']], 'Stored XSS through asset inventory', 'https://github.com/glpi-project/glpi/security/advisories/GHSA-w7wc-728f-6mm8', 'CVE-2022-39371'],     
       ['GLPI', [['>= ', '10.0.0'],['<', '10.0.4']], 'Stored XSS in entity name', 'https://huntr.dev/bounties/d3c269fc-a865-425f-89e1-15fb32e85e96/', 'CVE-2022-39373'],     
       ['GLPI', [['>=', '0.84'],['<', '10.0.4']], 'XSS through public RSS feed', 'https://huntr.dev/bounties/b45146ef-0f1a-4de9-90be-5c4d78b34fdf/', 'CVE-2022-39375'],     
       ['GLPI', [['>=', '10.0.0'],['<', '10.0.4']], 'Improper input validation on emails links', 'https://huntr.dev/bounties/3557ccc4-9325-41e8-ae01-18685adcd888/', 'CVE-2022-39376'],
       ['GLPI', [['>=', '0.70'],['<', '9.5.12']], 'Improper input validation on emails links', 'https://huntr.dev/bounties/3557ccc4-9325-41e8-ae01-18685adcd888/', 'CVE-2022-39376'],     
       ['GLPI', [['>=', '10.0.0'],['<', '10.0.6']], 'XSS Stored inside Standard Interface Help Link href attribute', 'https://huntr.dev/bounties/67f2f5da-5316-4bae-96b6-b0f0d719c4bf/', 'CVE-2022-41941'],     
       ['GLPI', [['>=', '0.70'],['<', '9.5.12']], 'XSS Stored inside Standard Interface Help Link href attribute', 'https://huntr.dev/bounties/67f2f5da-5316-4bae-96b6-b0f0d719c4bf/', 'CVE-2022-41941'],     
       ['GLPI', [['>=', '10.0.0'],['<', '10.0.6']], 'XSS in RSS Description Link', 'https://huntr.dev/bounties/dda8bb6d-c556-4a21-9308-43c5bf968003/', 'CVE-2023-22724'],     
       ['GLPI', [['>=', '0.60'],['<', '9.5.12']], 'XSS on external links', 'https://huntr.dev/bounties/9976a2ed-b105-453c-8af8-2768eb1bbb87/', 'CVE-2023-22725'],     
       ['GLPI', [['>=', '10.0.0'],['<', '10.0.6']], 'XSS on external links', 'https://huntr.dev/bounties/9976a2ed-b105-453c-8af8-2768eb1bbb87/', 'CVE-2023-22725'],     
       ['GLPI', [['>=', '9.4.0'],['<', '9.5.12']], 'XSS on browse views', 'https://github.com/glpi-project/glpi/security/advisories/GHSA-352j-wr38-493c', 'CVE-2023-22722'],     
       ['GLPI', [['>=', '10.0.0'],['<', '10.0.6']], 'XSS on browse views', 'https://github.com/glpi-project/glpi/security/advisories/GHSA-352j-wr38-493c', 'CVE-2023-22722'],     
       ['GLPI', [['>=', '10.0.0'],['<', '10.0.6']], 'Unauthorized access to inventory files', 'https://github.com/glpi-project/glpi/security/advisories/GHSA-3ghv-p34r-5ghx', 'CVE-2023-22500'],     
       ['GLPI', [['>=', '10.0.0'],['<', '10.0.6']], 'Unauthorized access to data export', 'https://github.com/glpi-project/glpi/security/advisories/GHSA-6565-hm87-24hf', 'CVE-2023-23610'], 
       ]


def _release_cves(fixed_version, issues):
    parts = fixed_version.split(".")
    base_version = parts[0] + "." + parts[1] + ".0"
    release_url = "https://github.com/glpi-project/glpi/releases/tag/" + fixed_version
    return [
        ["GLPI", [[">=", base_version], ["<", fixed_version]], desc, release_url, cve]
        for cve, desc in issues
    ]


# Security issues documented in GLPI release notes after the original project CVE table.
CVE += _release_cves("9.5.4", [
    ("CVE-2021-21255", "Low: Entities switch IDOR"),
])
CVE += _release_cves("9.5.7", [
    ("CVE-2022-21719", "Reflected XSS using reload button"),
])
CVE += _release_cves("9.5.8", [
    ("CVE-2022-24868", "XSS / open redirect via SVG file upload"),
    ("CVE-2022-24869", "Cross Site CSS Injection"),
])
CVE += _release_cves("9.5.9", [
    ("CVE-2022-31143", "Leak of sensitive informations through login page error"),
    ("CVE-2022-35914", "Command injection using a third-party library script"),
    ("CVE-2022-35945", "XSS through registration API"),
    ("CVE-2022-35946", "SQL injection through plugin controller"),
    ("CVE-2022-36112", "Blind Server-Side Request Forgery (SSRF) in RSS feeds and planning"),
])
CVE += _release_cves("9.5.10", [
    ("CVE-2022-39234", "User's session persist after permanently deleting his account"),
    ("CVE-2022-39262", "Stored XSS on login page"),
    ("CVE-2022-39276", "Blind Server-Side Request Forgery (SSRF) in RSS feeds and planning"),
    ("CVE-2022-39277", "XSS in external links"),
    ("CVE-2022-39323", "SQL Injection on REST API"),
    ("CVE-2022-39370", "Improper access to debug panel"),
    ("CVE-2022-39372", "Stored XSS in user information"),
    ("CVE-2022-39375", "XSS through public RSS feed"),
    ("CVE-2022-39376", "Improper input validation on emails links"),
])
CVE += _release_cves("9.5.12", [
    ("CVE-2023-23610", "Moderate: Unauthorized access to data export"),
])
CVE += _release_cves("10.0.3", [
    ("CVE-2022-35914", "Command injection using a third-party library script"),
])
CVE += _release_cves("10.0.7", [
    ("CVE-2023-28849", "High: SQL injection and stored XSS via inventory agent request"),
    ("CVE-2023-28632", "High: Account takeover by authenticated user"),
    ("CVE-2023-28838", "High: SQL injection through dynamic reports"),
    ("CVE-2023-28852", "Moderate: Stored XSS through dashboard administration"),
    ("CVE-2023-28634", "Moderate: Privilege escalation from technician to super-admin"),
    ("CVE-2023-28636", "Moderate: Stored XSS on external links"),
    ("CVE-2023-28639", "Moderate: Reflected XSS in search pages"),
    ("CVE-2023-28633", "Low: Blind SSRF in RSS feeds"),
])
CVE += _release_cves("9.5.13", [
    ("CVE-2023-28632", "High: Account takeover by authenticated user"),
    ("CVE-2023-28838", "High: SQL injection through dynamic reports"),
    ("CVE-2023-28852", "Moderate: Stored XSS through dashboard administration"),
    ("CVE-2023-28636", "Moderate: Stored XSS on external links"),
    ("CVE-2023-28639", "Moderate: Reflected XSS in search pages"),
    ("CVE-2023-28634", "Moderate: Privilege escalation from technician to super-admin"),
    ("CVE-2023-28633", "Low: Blind SSRF in RSS feeds"),
])
CVE += _release_cves("10.0.8", [
    ("CVE-2023-35924", "High: SQL injection via inventory agent request"),
    ("CVE-2023-36808", "High: SQL injection through Computer Virtual Machine information"),
    ("CVE-2023-35939", "Moderate: Unauthorized access to dashboard data"),
    ("CVE-2023-35940", "Moderate: Unauthenticated access to dashboard data"),
    ("CVE-2023-34244", "Moderate: Reflected XSS in search pages"),
    ("CVE-2023-34107", "Moderate: Unauthorized access to knowledge base items"),
    ("CVE-2023-34106", "Moderate: Unauthorized access to user data"),
])
CVE += _release_cves("10.0.9", [
    ("CVE-2023-37278", "Moderate: SQL injection in dashboard administration"),
])
CVE += _release_cves("10.0.10", [
    ("CVE-2023-42802", "Critical: Unallowed PHP script execution"),
    ("CVE-2023-41320", "High: Account takeover via SQL injection in UI layout preferences"),
    ("CVE-2023-41326", "High: Account takeover via Kanban feature"),
    ("CVE-2023-41324", "High: Account takeover through API"),
    ("CVE-2023-42462", "High: File deletion through document upload process"),
    ("CVE-2023-41321", "Moderate: Sensitive fields enumeration through API"),
    ("CVE-2023-41322", "Moderate: Privilege escalation from technician to super-admin"),
    ("CVE-2023-41323", "Moderate: Users login enumeration by unauthenticated user"),
    ("CVE-2023-41888", "Moderate: Phishing through a login page malicious URL"),
    ("CVE-2023-42461", "Moderate: SQL injection in ITIL actors"),
])
CVE += _release_cves("10.0.11", [
    ("CVE-2023-43813", "Moderate: Authenticated SQL injection"),
    ("CVE-2023-46727", "High: SQL injection through inventory agent request"),
    ("CVE-2023-46726", "High: Remote code execution from LDAP server configuration form on PHP 7.4"),
])
CVE += _release_cves("10.0.12", [
    ("CVE-2024-23645", "Moderate: Reflected XSS in reports pages"),
    ("CVE-2023-51446", "Moderate: LDAP injection during authentication"),
])
CVE += _release_cves("10.0.13", [
    ("CVE-2024-27096", "High: SQL injection through the search engine"),
    ("CVE-2024-27098", "Moderate: Blind SSRF using arbitrary object instantiation"),
    ("CVE-2024-27104", "Moderate: Stored XSS in dashboards"),
    ("CVE-2024-27914", "Moderate: Reflected XSS in debug mode"),
    ("CVE-2024-27930", "Moderate: Sensitive fields access through dropdowns"),
    ("CVE-2024-27937", "Moderate: Users emails enumeration"),
])
CVE += _release_cves("10.0.15", [
    ("CVE-2024-31456", "High: Authenticated SQL injection from map search"),
    ("CVE-2024-29889", "High: Account takeover via SQL injection in saved searches feature"),
])
CVE += _release_cves("10.0.16", [
    ("CVE-2024-37148", "High: Account takeover via SQL injection in AJAX scripts"),
    ("CVE-2024-37149", "High: Remote code execution through the plugin loader"),
    ("CVE-2024-37147", "Moderate: Authenticated file upload to restricted tickets"),
])
CVE += _release_cves("10.0.17", [
    ("CVE-2024-50339", "Critical: Unauthenticated session hijacking"),
    ("CVE-2024-40638", "High: Account takeover through SQL injection"),
    ("CVE-2024-43416", "High: Users email enumeration by unauthenticated user"),
    ("CVE-2024-47758", "High: Account takeover without privilege escalation through the API"),
    ("CVE-2024-47761", "High: Account takeover via the password reset feature"),
    ("CVE-2024-47760", "High: Account takeover via API"),
    ("CVE-2024-48912", "High: Insecure account deletion by authenticated user"),
    ("CVE-2024-45608", "Moderate: Authenticated SQL injection"),
    ("CVE-2024-41679", "Moderate: Authenticated SQL injection in ticket form"),
    ("CVE-2024-45611", "Moderate: Stored XSS in RSS feeds"),
    ("CVE-2024-47759", "Moderate: Stored XSS via document upload"),
    ("CVE-2024-43417", "Moderate: Multiple reflected XSS"),
    ("CVE-2024-43418", "Moderate: Multiple reflected XSS"),
    ("CVE-2024-45609", "Moderate: Multiple reflected XSS"),
    ("CVE-2024-45610", "Moderate: Multiple reflected XSS"),
    ("CVE-2024-41678", "Moderate: Multiple reflected XSS"),
])
CVE += _release_cves("10.0.18", [
    ("CVE-2025-24799", "High: Unauthenticated SQL injection through the inventory endpoint"),
    ("CVE-2025-24801", "High: Authenticated remote code execution"),
    ("CVE-2025-21619", "High: SQL injection through the rules configuration"),
    ("CVE-2024-11955", "Moderate: Open redirection"),
    ("CVE-2025-21627", "Moderate: Reflected XSS in search page"),
    ("CVE-2025-21626", "Moderate: Exposure of sensitive information in status.php endpoint"),
    ("CVE-2025-23024", "Moderate: Plugins disabled by unauthenticated user"),
    ("CVE-2025-23046", "Moderate: Unauthorized authentication by email using the OAuthIMAP plugin"),
    ("CVE-2025-25192", "Moderate: Unauthorized access to debug mode"),
])
CVE += _release_cves("10.0.19", [
    ("CVE-2025-27514", "Stored XSS on projects kanban"),
    ("CVE-2025-52567", "Blind SSRF in RSS feeds and planning"),
    ("CVE-2025-52897", "XSS and open redirection in planning"),
    ("CVE-2025-53008", "Mail receiver credentials exfiltration"),
    ("CVE-2025-53357", "Reservations modification by unauthorized user"),
    ("CVE-2025-53113", "Access to unallowed items information through external links"),
    ("CVE-2025-53111", "Data exposure to non allowed users"),
    ("CVE-2025-53112", "Data removal from allowed users"),
    ("CVE-2025-53105", "Unauthorized rules execution order update"),
])
CVE += _release_cves("10.0.21", [
    ("CVE-2025-64516", "High: Unauthorized access to documents"),
    ("CVE-2025-59935", "Moderate: Unauthenticated stored XSS through the inventory endpoint"),
    ("CVE-2025-64520", "Moderate: Unauthorized access to Knowledge Base items through the API"),
])
CVE += _release_cves("11.0.3", [
    ("CVE-2025-64516", "High: Unauthorized access to documents"),
    ("CVE-2025-66417", "High: Unauthenticated SQL injection"),
])
CVE += _release_cves("10.0.23", [
    ("CVE-2026-22044", "Moderate: Authenticated SQL injection"),
    ("CVE-2026-23624", "Moderate: Session stealing on externally authenticated user change"),
])
CVE += _release_cves("11.0.5", [
    ("CVE-2026-23624", "Moderate: Session stealing on externally authenticated user change"),
    ("CVE-2026-22248", "High: Remote code execution via malicious upload"),
    ("CVE-2026-22247", "Moderate: SSRF via webhooks"),
])
CVE += _release_cves("10.0.24", [
    ("CVE-2026-25932", "High: Stored XSS in Supplier"),
    ("CVE-2026-29047", "High: Authenticated SQL injection"),
])
CVE += _release_cves("11.0.6", [
    ("CVE-2026-26026", "Critical: Server-side template injection"),
    ("CVE-2026-26027", "High: Stored XSS via inventory"),
    ("CVE-2026-26263", "High: Unauthenticated SQL injection via search engine"),
    ("CVE-2026-25937", "Moderate: MFA bypass"),
    ("CVE-2026-25936", "Moderate: Authenticated SQL injection"),
    ("CVE-2026-29047", "High: Authenticated SQL injection"),
])
CVE += _release_cves("10.0.25", [
    ("CVE-2026-42320", "Medium: Arbitrary files access"),
    ("CVE-2026-42321", "High: Stored XSS in asset locks"),
    ("CVE-2026-5385", "High: Stored XSS in knowledge base"),
    ("CVE-2026-42318", "High: Arbitrary item deletion via planning"),
    ("CVE-2026-42317", "High: Arbitrary files deletion by technician"),
])
CVE += _release_cves("11.0.7", [
    ("CVE-2026-32312", "Medium: Unauthorized export of form structure"),
    ("CVE-2026-42320", "Medium: Arbitrary files access"),
    ("CVE-2026-5385", "High: Stored XSS in knowledge base"),
    ("CVE-2026-40108", "High: Stored XSS in ITIL Costs"),
    ("CVE-2026-42318", "High: Arbitrary item deletion via planning"),
    ("CVE-2026-42317", "High: Arbitrary files deletion by technician"),
])
