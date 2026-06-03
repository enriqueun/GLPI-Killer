#!/usr/bin/env python3

import os, sys, time

PROJECT_DIR = os.path.dirname(os.path.abspath(__file__))
VENV_DIR = os.path.join(PROJECT_DIR, ".venv")
VENV_PYTHON = os.path.join(VENV_DIR, "bin", "python")
if os.path.exists(VENV_PYTHON) and os.path.abspath(sys.prefix) != os.path.abspath(VENV_DIR):
    os.execv(VENV_PYTHON, [VENV_PYTHON] + sys.argv)

from urllib.parse import urlsplit, urlunsplit
import argparse, chalk
from inc import Config, Infos, Credentials, Files, Plugins, Exploits
from inc.Reporter import Reporter

TITLE_FRAMES = [
    r"""
       (       )       (       )       (       )       (       )       (
    (  )\   ( /(    (  )\   ( /(    (  )\   ( /(    (  )\   ( /(    )\
     )((_)) )\())    )((_)) )\())    )((_)) )\())    )((_)) )\())  ((_)

     ____ _     ____ ___   _  _____ _     _     _____ ____
    / ___| |   |  _ \_ _| | |/ /_ _| |   | |   | ____|  _ \
   | |  _| |   | |_) | |  | ' / | || |   | |   |  _| | |_) |
   | |_| | |___|  __/| |  | . \ | || |___| |___| |___|  _ <
    \____|_____|_|  |___| |_|\_\___|_____|_____|_____|_| \_\

                    -=[ GLPI KILLER // BURNING RECON ENGINE ]=-
""",
    r"""
      \ | /       \ | /       \ | /       \ | /       \ | /       \ | /
   .   )|(    .    )|(    .    )|(    .    )|(    .    )|(    .    )|(
      / | \       / | \       / | \       / | \       / | \       / | \

     ____ _     ____ ___   _  _____ _     _     _____ ____
    / ___| |   |  _ \_ _| | |/ /_ _| |   | |   | ____|  _ \
   | |  _| |   | |_) | |  | ' / | || |   | |   |  _| | |_) |
   | |_| | |___|  __/| |  | . \ | || |___| |___| |___|  _ <
    \____|_____|_|  |___| |_|\_\___|_____|_____|_____|_| \_\

                      -=[ GLPI KILLER // NO MERCY FIRE MODE ]=-
""",
    r"""
         )       (       )       (       )       (       )       (
      ( /(   .  )\ )  ( /(   .  )\ )  ( /(   .  )\ )  ( /(   . )\ )
      )\())     (()/(  )\())     (()/(  )\())     (()/(  )\())   (()/

     ____ _     ____ ___   _  _____ _     _     _____ ____
    / ___| |   |  _ \_ _| | |/ /_ _| |   | |   | ____|  _ \
   | |  _| |   | |_) | |  | ' / | || |   | |   |  _| | |_) |
   | |_| | |___|  __/| |  | . \ | || |___| |___| |___|  _ <
    \____|_____|_|  |___| |_|\_\___|_____|_____|_____|_| \_\

                       -=[ GLPI KILLER // EVERYTHING BURNS ]=-
""",
]

SKULL_CORE = r"""
                            (
                .            )        )
                         (  (|              .
                     )   )\/ ( ( (
             *  (   ((  /     ))\))  (  )    )
           (     \   )\(          |  ))( )  (|
           >)     ))/   |          )/  \((  ) \
           (     (      .        -.     V )/   )(    (
            \   /     .   \            .       \))   ))
              )(      (  | |   )            .    (  /
             )(    ,'))     \ /          \( `.    )
             (\>  ,'/__      ))            __`.  /
            ( \   | /  ___   ( \/     ___   \ | ( (
             \.)  |/  /   \__      __/   \   \|  ))
            .  \. |>  \      | __ |      /   <|  /
                 )/    \____/ :..: \____/     \ <
          )   \ (|__  .      / ;: \          __| )  (
         ((    )\)  ~--_     --  --      _--~    /  ))
          \    (    |  ||               ||  |   (  /
                \.  |  ||_             _||  |  /
                  > :  |  ~V+-I_I_I-+V~  |  : (.
                 (  \:  T\   _     _   /T  : ./
                  \  :    T^T T-+-T T^T    ;<
                   \..`_       -+-       _'  )
         )            . `--=.._____..=--'. ./         (
        ((     ) (          )             (     ) (   )>
         > \/^/) )) (   ( /(.      ))     ))._/(__))./ (_.
        (  _../ ( \))    )   \ (  / \.  ./ ||  ..__:|  _. \
        |  \__.  ) |   (/  /: :)) |   \/   |(  <.._  )|  ) )
       ))  _./   |  )  ))  __  <  | :(     :))   .//( :  : |
       (: <     ):  --:   ^  \  )(   )\/:   /   /_/ ) :._) :
        \..)   (_..  ..  :    :  : .(   \..:..    ./__.  ./
                   ^    ^      \^ ^           ^\/^     ^
"""

FIRE_BOTTOM_FRAMES = [
    r"""
        (  .      )    (      .        )      (       )      .     (
       ))\   (   ((    )\    ((       /((    ))\    ((      /(    ))
      (((_)  )\   ))\ (((_)   ))\    (_))\  (((_)    )\    (_))  (((
    =====================================================================
""",
    r"""
      \  |  /      (    \  |  /        )      \  |  /     (     \ | /
   .   ) | (      ))\    ) | (    .   ((       ) | (     ))\     )|(
      /  |  \    (((_)  /  |  \      )))\     /  |  \   (((_)   / | \
    =====================================================================
""",
    r"""
         )       (       )       (       )       (       )       (
      ( /(  .   )\ )   ( /(     )\ )   ( /(     )\ )   ( /(    )\ )
      )\())    (()/(   )\())   (()/(   )\())   (()/(   )\())  (()/
    =====================================================================
""",
]


def banner_text(frame_index):
    parts = [
        TITLE_FRAMES[frame_index % len(TITLE_FRAMES)].strip("\n"),
        SKULL_CORE.strip("\n"),
        FIRE_BOTTOM_FRAMES[frame_index % len(FIRE_BOTTOM_FRAMES)].strip("\n"),
    ]
    return "\n".join(parts)


def show_banner():
    red = "\033[31;1m"
    dim_red = "\033[31m"
    yellow = "\033[33;1m"
    reset = "\033[0m"
    hide_cursor = "\033[?25l"
    show_cursor = "\033[?25h"
    clear = "\033[2J\033[H"

    if not sys.stdout.isatty():
        print(chalk.red(banner_text(2), bold=True))
        print("")
        return

    try:
        sys.stdout.write(hide_cursor)
        palette = [red, yellow, red, dim_red]
        for index in range(12):
            color = palette[index % len(palette)]
            sys.stdout.write(clear + color + banner_text(index) + reset)
            sys.stdout.flush()
            time.sleep(0.09)
        sys.stdout.write(clear + red + banner_text(2) + reset + "\n\n")
        sys.stdout.flush()
    finally:
        sys.stdout.write(show_cursor)
        sys.stdout.flush()


if "-h" not in sys.argv[1:] and "--help" not in sys.argv[1:]:
    show_banner()

def normalize_glpi_url(url):
    url = url.strip()
    if "://" not in url:
        url = "https://" + url

    parsed = urlsplit(url)
    path = parsed.path.rstrip("/")
    for marker in ("/plugins", "/front", "/ajax", "/public", "/files", "/vendor"):
        if path == marker or marker + "/" in path:
            path = path[:path.find(marker)]
            break

    return urlunsplit((parsed.scheme, parsed.netloc, path.rstrip("/"), "", ""))

def parsing():
    parser = argparse.ArgumentParser(
        prog='GLPI-Killer.py',
        description='GLPI-Killer - GLPI offensive recon. Default mode is aggressive.',
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog=(
            "Default behavior:\n"
            "  Passing only -u runs the full aggressive hunt:\n"
            "  recon, version trace, exposure hunt, plugin hunt, CVE arsenal, and credential matrix.\n\n"
            "Module selectors:\n"
            "  If you pass -e, -f, -p, -c, or -C, GLPI-Killer runs only the selected modules after recon.\n\n"
            "Examples:\n"
            "  ./GLPI-Killer.py -u https://glpi.local\n"
            "  ./GLPI-Killer.py -u https://glpi.local -e\n"
            "  ./GLPI-Killer.py -u https://glpi.local -e --version 10.0.18\n"
            "  ./GLPI-Killer.py -u https://glpi.local -C creds.txt\n"
        ),
    )
    parser.add_argument('-u', dest='url', metavar="url", required=True, help='Target GLPI URL')
    parser.add_argument('-e', dest='exploit', action='store_true', default=False, help='Run only the CVE arsenal after recon')
    parser.add_argument('-c', dest='credsmatrix', action='store_true', default=False, help='Run only the built-in credential matrix after recon')
    parser.add_argument('-C', dest='credsfile', metavar='credsfile', help='Run credential matrix using a user:password file')
    parser.add_argument('-f', dest='exposurehunt', action='store_true', default=False, help='Run only exposure hunt after recon')
    parser.add_argument('-p', dest='pluginhunt', action='store_true', default=False, help='Run only plugin hunt after recon')
    parser.add_argument('-d', dest='debug', action='store_true', default=False, help='Enable debug output')
    parser.add_argument('--version', dest='version', metavar='version', help='Force GLPI version when automatic detection fails')
    parser.add_argument('--offline-cves', dest='online_cves', action='store_false', default=True, help='Disable GitHub release CVE refresh and online asset fingerprinting')
    args = parser.parse_args()

    Config.DEBUG = args.debug
    Config.GLPI_URL = normalize_glpi_url(args.url)
    selector_mode = any([args.exploit, args.credsmatrix, bool(args.credsfile), args.exposurehunt, args.pluginhunt])
    Config.FULLHUNT = not selector_mode
    Config.EXPLOIT = args.exploit
    Config.CREDSMATRIX = args.credsmatrix
    Config.CREDSFILE = args.credsfile
    Config.EXPOSUREHUNT = args.exposurehunt
    Config.PLUGINHUNT = args.pluginhunt
    Config.ONLINE_CVES = args.online_cves
    Config.ONLINE_FINGERPRINT = args.online_cves
    if args.version:
        Config.VERSION = args.version.strip()
        Config.VERSION_CONFIDENCE = "user"
        Config.VERSION_METHOD = "--version"

    if Config.DEBUG:
        print("[DEBUG] Debug mode : ON")
        if args.url != Config.GLPI_URL:
            print("[DEBUG] Original url : " + args.url)
        print("[DEBUG] GLPI url : " + Config.GLPI_URL)
        print("[DEBUG] Aggressive default mode : " + str(Config.FULLHUNT))
        print("[DEBUG] Module selector mode : " + str(selector_mode))
        print("[DEBUG] Credential matrix module : " + str(Config.CREDSMATRIX))
        print("[DEBUG] Exposure hunt module : " + str(Config.EXPOSUREHUNT))
        print("[DEBUG] Plugin hunt module : " + str(Config.PLUGINHUNT))
        print("[DEBUG] Forced GLPI version : " + str(Config.VERSION if Config.VERSION else False))
        print("[DEBUG] Online CVE refresh : " + str(Config.ONLINE_CVES))
        print("")

def armedModules():
    modules = ["recon", "version trace"]
    if Config.FULLHUNT or Config.EXPOSUREHUNT:
        modules.append("exposure hunt")
    if Config.FULLHUNT or Config.PLUGINHUNT:
        modules.append("plugin hunt")
    if Config.FULLHUNT or Config.EXPLOIT:
        modules.append("CVE arsenal")
    if Config.FULLHUNT or Config.CREDSMATRIX or Config.CREDSFILE:
        modules.append("credential matrix")
    return modules

def main():
    Reporter.reset()
    parsing()
    Reporter.info("GLPI-Killer start : " + Config.GLPI_URL)
    Reporter.info("Armed modules : " + ", ".join(armedModules()))
    try:
        try:
            target_ready = Infos.TargetRecon().getInfo()
        except KeyboardInterrupt:
            Reporter.warn("Run interrupted by user")
            target_ready = False
        except Exception as e:
            Reporter.error("Unexpected failure during initial recon")
            if Config.DEBUG:
                print("[DEBUG] " + str(e))
            target_ready = False

        if target_ready:
            modules = []
            if (Config.FULLHUNT or Config.EXPOSUREHUNT):
                modules.append(("Exposure hunt", Files.ExposureHunt().files))
            if (Config.FULLHUNT or Config.PLUGINHUNT):
                modules.append(("Plugin hunt", Plugins.PluginHunt().plugins))
            if (Config.FULLHUNT or Config.EXPLOIT):
                modules.append(("CVE arsenal", Exploits().runArsenal))
            if (Config.FULLHUNT or Config.CREDSMATRIX or Config.CREDSFILE):
                modules.append(("Credential matrix", Credentials.CredentialMatrix().credentials))

            for name, module in modules:
                try:
                    module()
                except KeyboardInterrupt:
                    Reporter.warn("Run interrupted by user")
                    break
                except Exception as e:
                    Reporter.error(name + " module crashed; continuing")
                    if Config.DEBUG:
                        print("[DEBUG] " + str(e))
        else:
            Reporter.warn("Initial GLPI recon did not complete; active modules were skipped")
    finally:
        Reporter.summary()
main()
