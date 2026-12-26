#!/usr/bin/env python3
"""ubusec – Korrekturen auf Knopfdruck (läuft als root).

Aufruf:  fix.py apply|undo ART ZIEL ERGEBNISDATEI [DOMAIN]
Arten (bewusst wenige, gut prüfbare Änderungen; Firewall-Änderungen gibt es hier absichtlich nicht, SSH nur mit
Schutz vor dem Aussperren):
  wp-chmod       wp-config.php auf 640 setzen (nur Besitzer und Gruppe dürfen lesen)
  wp-fileedit    define('DISALLOW_FILE_EDIT', true); in wp-config.php ergänzen
  wp-uploads     PHP-Ausführung im Upload-Ordner per .htaccess sperren
  wp-xmlrpc      xmlrpc.php per .htaccess sperren (ganz oben, außerhalb der Blöcke von WordPress/Wordfence)
  wp-cron        wp-cron über einen Cronjob des Website-Benutzers (alle 5 Minuten) statt bei Seitenaufrufen
  wp-cache       PHP-Ausführung im Cache-Ordner wp-content/cache sperren
  wp-debug       WP_DEBUG_DISPLAY auf false (Fehlermeldungen nicht mehr öffentlich)
  wp-salts       Sicherheitsschlüssel in wp-config.php neu erzeugen
  wp-author      Autorenscan (/?author=N) per .htaccess sperren
  cfg-chmod      config.php (Nextcloud) bzw. local.php (Mautic) auf 640
  nc-perms       Besitzer/Schreibrechte im Nextcloud-Programmordner für den Updater richten
  nc-debug       Debug-Modus von Nextcloud abschalten
  https-redirect HTTP→HTTPS-Weiterleitung über Virtualmin anlegen
  postfix-tls    smtpd_tls_auth_only = yes, smtp_tls_security_level = may
  postfix-rbl    Ergebnisfilter =127.0.0.[2..11] für Spamhaus-Sperrlisten
  f2b-collabora  fail2ban-Filter und -Jail gegen Angriffe auf den Built-in CODE Server
  f2b-mail       fail2ban-Jails postfix-sasl und dovecot einschalten
  unattended     automatische Sicherheitsupdates einschalten
  freshclam      ClamAV-Signaturdienst einschalten
  svc-restart    Dienste mit alten Bibliotheken neu starten (ohne dbus, logind, ssh)
  proc-restart   Nextcloud-Hilfsprogramm bzw. Collabora nach App-Update neu starten
  svc-rpcbind    rpcbind abschalten (nur wenn kein NFS genutzt wird)
  wp-update      Plugins/Themes mit wp-cli aktualisieren (vorher Ordner und Datenbank sichern)
  wp-includes    PHP-Dateien in wp-includes per .htaccess sperren
  no-index       Verzeichnisauflistung per .htaccess abschalten
  rc-installer   Roundcube: enable_installer = false
  rc-logs        Roundcube: Protokollordner sperren
  apache-harden  ServerTokens Prod, ServerSignature Off, TraceEnable Off
  web-headers    HSTS, nosniff, Referrer-Policy, X-Frame-Options in die VirtualHosts einer Domain
  le-renew       Let's-Encrypt-Zertifikat erneuern (Virtualmin bzw. certbot)
  vmin-spam      Spamfilter einer Domain in Virtualmin einschalten
  mysql-clean    anonyme Benutzer und leere Testdatenbank entfernen
  keys-chmod     authorized_keys auf 600
  apt-security   ausstehende Sicherheitsupdates jetzt einspielen
  reboot-plan    Neustart für 04:30 planen
  apport-off     apport abschalten
  proto-block    dccp, sctp, rds, tipc sperren
Vor jeder Änderung wird gesichert. Bei Website-Änderungen wird die Startseite vorher und nachher abgerufen;
liefert sie danach einen Serverfehler, nimmt fix.py die Änderung sofort selbst zurück.
"""
import glob
import json
import os
import pwd
import re
import shutil
import socket
import stat
import subprocess
import sys
import tempfile
import time

# Sicherungen liegen im Sicherungsordner von ubusec (Einstellungen, Standard /root/ubusec), nicht mehr im Statusordner
BACKUP = os.environ.get("UBUSEC_BACKUP") or "/root/ubusec"
BASE = os.path.join(BACKUP, "korrekturen")
LEGACY_BASE = os.path.join(os.environ.get("UBUSEC_STATE", "/var/lib/ubusec"), "fixes")
DOMAIN_RX = re.compile(r"^[A-Za-z0-9.-]{3,253}$")
ROOTS = ("/home/", "/var/www/", "/srv/")

UPLOAD_BLOCK = ('# ubusec: keine PHP-Ausführung im Upload-Ordner\n'
                '<FilesMatch "\\.(php|phtml|php[0-9])$">\n  Require all denied\n</FilesMatch>\n')
ARCHIVE_BLOCK = ('# ubusec: mitgelieferte Archive nicht über das Web ausliefern (das Plugin/Theme liest sie direkt)\n'
                 '<FilesMatch "\\.(zip|tar|tgz|gz|bz2|xz|7z|rar)$">\n  Require all denied\n</FilesMatch>\n')
XMLRPC_BLOCK = ('# ubusec: XML-RPC sperren (Passwort-Raten); vor den Blöcken von WordPress/Wordfence\n'
                '<Files xmlrpc.php>\n  Require all denied\n</Files>\n\n')
FILEEDIT_LINE = "define('DISALLOW_FILE_EDIT', true); // ubusec: Datei-Editor im Backend abgeschaltet\n"
AUTHOR_BLOCK = ('# ubusec: Autorenscan sperren (/?author=N verrät Anmeldenamen); das Backend bleibt frei\n'
                '<IfModule mod_rewrite.c>\n  RewriteEngine On\n  RewriteCond %{REQUEST_URI} !/wp-admin/ [NC]\n'
                '  RewriteCond %{QUERY_STRING} (^|&)author=[0-9]+ [NC]\n  RewriteRule ^ - [F,L]\n</IfModule>\n\n')
WP_SALT_KEYS = ("AUTH_KEY", "SECURE_AUTH_KEY", "LOGGED_IN_KEY", "NONCE_KEY",
                "AUTH_SALT", "SECURE_AUTH_SALT", "LOGGED_IN_SALT", "NONCE_SALT")
F2B_CODE_FILTER = """# ubusec: Angriffe auf den Built-in CODE Server (Nextcloud Office, CVE-2026-110447)
[Definition]
failregex = ^<HOST> \\S+ \\S+ \\[[^\\]]*\\] "(?=[^"]*richdocumentscode/proxy\\.php)(?=[^"]*(?:\\$\\(|\\$\\{IFS\\}|%%24%%28|\\.\\./|%%2e%%2e))[A-Z]+ 
            ^<HOST> \\S+ \\S+ \\[[^\\]]*\\] "[A-Z]+ [^"]*richdocumentscode/(?:CyRoute_|shx|shrf)[^"/]*\\.php
ignoreregex =
"""
F2B_CODE_JAIL = """# ubusec: Angriffe auf den Built-in CODE Server sperren
[collabora-proxy]
enabled   = true
port      = http,https
filter    = collabora-proxy
logpath   = /var/log/virtualmin/*_access_log
backend   = auto
maxretry  = 1
findtime  = 1d
bantime   = 1w
"""
F2B_MAIL_JAIL = """# ubusec: Rateversuche auf Postfach-Passwörter bremsen
[postfix-sasl]
enabled = true

[dovecot]
enabled = true
"""
CODE_ATTACK_RX = re.compile(r'^(\S+) .*"[A-Z]+ ([^" ]*richdocumentscode/(?:proxy\.php[^" ]*|(?:CyRoute_|shx|shrf)[^" ]*\.php)[^" ]*)')
WPCRON_LINE = "define('DISABLE_WP_CRON', true); // ubusec: wp-cron läuft über einen Cronjob (crontab -u <benutzer> -l)\n"


class Refuse(Exception):
    pass


def run(cmd, timeout=60):
    try:
        p = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)
        return p.returncode, (p.stdout + p.stderr).strip()
    except (OSError, subprocess.TimeoutExpired) as e:
        return 1, str(e)


def http_status(domain):
    if not domain:
        return None
    rc, out = run(["curl", "-s", "-o", "/dev/null", "-w", "%{http_code}", "--max-time", "20", "-L", "--max-redirs", "3",
                   "https://%s/" % domain], 30)
    return int(out) if out.isdigit() else None


def safe_path(p, must_exist=True):
    if not re.fullmatch(r"/[A-Za-z0-9._/@+:-]{1,300}", p) or "/../" in p or not p.startswith(ROOTS):
        raise Refuse("Pfad nicht zulässig: %s" % p)
    real = os.path.realpath(p)
    if not real.startswith(ROOTS):
        raise Refuse("Pfad zeigt außerhalb der Webverzeichnisse: %s" % p)
    if must_exist and not os.path.exists(real):
        raise Refuse("Datei oder Ordner gibt es nicht: %s" % p)
    return real


def wp_root_of(path):
    d = path if os.path.isdir(path) else os.path.dirname(path)
    for cand in (d, os.path.dirname(d)):
        if os.path.isfile(os.path.join(cand, "wp-settings.php")) or os.path.isfile(os.path.join(cand, "wp-load.php")):
            return cand
    for cand in (os.path.dirname(os.path.dirname(d)),):   # …/wp-content/uploads → WordPress-Ordner
        if os.path.isfile(os.path.join(cand, "wp-settings.php")):
            return cand
    raise Refuse("Kein WordPress-Ordner: %s" % path)


def backup(fdir, path, changes):
    os.makedirs(os.path.join(fdir, "orig"), mode=0o700, exist_ok=True)
    entry = {"file": path, "existed": os.path.exists(path)}
    if entry["existed"]:
        st = os.stat(path)
        entry.update(mode=stat.S_IMODE(st.st_mode), uid=st.st_uid, gid=st.st_gid)
        b = os.path.join(fdir, "orig", "%d" % len(changes))
        shutil.copy2(path, b)
        os.chmod(b, 0o600)
        entry["backup"] = b
    changes.append(entry)
    return entry


def write_like(path, text, ref_dir_owner=None):
    """Datei schreiben und Besitzer/Rechte des Originals behalten (bzw. des Ordners bei neuen Dateien)."""
    existed = os.path.exists(path)
    st = os.stat(path) if existed else os.stat(ref_dir_owner or os.path.dirname(path))
    tmp = path + ".ubusec-tmp"
    with open(tmp, "w", encoding="utf-8") as f:
        f.write(text)
    os.chown(tmp, st.st_uid, st.st_gid)
    os.chmod(tmp, stat.S_IMODE(st.st_mode) if existed else 0o644)
    os.replace(tmp, path)


def restore(changes):
    later = []      # Dienste erst neu starten, wenn alle Dateien zurück sind
    for c in reversed(changes):
        if "moved" in c:
            if not os.path.exists(c["moved"]):
                shutil.move(c["to"], c["moved"])
            continue
        if "perms" in c:
            for path, uid, gid, mode in reversed(c["perms"]):
                try:
                    os.lchown(path, uid, gid)
                    if not os.path.islink(path):
                        os.chmod(path, mode)
                except OSError:
                    pass
            continue
        if "restart_after_undo" in c:    # Dienst mit der wiederhergestellten Konfiguration neu starten (s. u.)
            later.append(c["restart_after_undo"])
            continue
        if "tree" in c:
            if os.path.exists(c["tree_backup"]):
                if os.path.lexists(c["tree"]):
                    if os.path.isdir(c["tree"]) and not os.path.islink(c["tree"]):
                        shutil.rmtree(c["tree"])
                    else:
                        os.remove(c["tree"])
                run(["cp", "-a", c["tree_backup"], c["tree"]], 600)
            continue
        if "symlink" in c:
            if not c["existed"] and os.path.islink(c["symlink"]):
                os.remove(c["symlink"])
            continue
        if "vmin_feature" in c:
            run(["virtualmin", "disable-feature", "--domain", c["vmin_feature"][0], c["vmin_feature"][1]], 300)
            continue
        if "mysql_restore" in c:
            try:
                base = mysql_base()
                with open(c["mysql_restore"], encoding="utf-8") as fh:
                    subprocess.run(base, stdin=fh, capture_output=True, timeout=60)
            except (Refuse, OSError, subprocess.TimeoutExpired):
                pass
            continue
        if "shutdown_planned" in c:
            run(["shutdown", "-c"], 30)
            continue
        if "svc_state_off" in c:
            svc, en, act = c["svc_state_off"]
            if en == "enabled":
                run(["systemctl", "enable", svc], 30)
            if act == "active":
                run(["systemctl", "start", svc], 60)
            continue
        if "sysctl_only" in c:
            for k, v in c["sysctl_only"].items():
                run(["sysctl", "-q", "-w", "%s=%s" % (k, v)], 10)
            continue
        if "virtualmin_redirect" in c:
            run(["virtualmin", "delete-redirect", "--domain", c["virtualmin_redirect"], "--path", c.get("path", "/")], 60)
            continue
        if "virtualmin_redirect_old" in c:   # frühere Weiterleitung (alte ubusec-Fassung) wiederherstellen
            d = c["virtualmin_redirect_old"][0]
            run(["virtualmin", "create-redirect", "--domain", d, "--path", "/", "--redirect", "https://%s/" % d,
                 "--http", "--code", "301", "--fix-wellknown"], 120)
            continue
        if "svc_state" in c:
            svc, en, act = c["svc_state"]
            if en != "enabled":
                run(["systemctl", "disable", svc], 30)
            if act != "active":
                run(["systemctl", "stop", svc], 60)
            continue
        if "crontab_user" in c:
            u = c["crontab_user"]
            if c.get("crontab_old") is None:
                run(["crontab", "-u", u, "-r"], 20)
            else:
                subprocess.run(["crontab", "-u", u, "-"], input=c["crontab_old"], text=True, capture_output=True, timeout=20)
            continue
        if "postconf" in c:
            setv = {k: v for k, v in c["postconf"].items() if v.strip()}
            if setv:
                run(["postconf", "-e"] + ["%s = %s" % (k, v) for k, v in setv.items()], 20)
            for k in [k for k, v in c["postconf"].items() if not v.strip()]:
                run(["postconf", "-X", k], 20)
            run(["systemctl", "reload", "postfix"], 30)
            continue
        if "file" not in c:
            continue
        p = c["file"]
        if c.get("sysctl_old"):
            for k, v in c["sysctl_old"].items():
                run(["sysctl", "-q", "-w", "%s=%s" % (k, v)], 10)
        if c.get("chmod_only"):
            os.chmod(p, c["mode"])
        elif c["existed"]:
            shutil.copy2(c["backup"], p)
            os.chown(p, c["uid"], c["gid"])
            os.chmod(p, c["mode"])
        elif os.path.exists(p):
            os.remove(p)
    for svc in later:
        run(["systemctl", "restart", svc], 60)


def reload_after(kind):
    """Dienste nach dem Zurücknehmen neu laden, damit der alte Zustand wieder gilt."""
    if kind in ("ssh-safe", "ssh-root-keyonly"):
        if run(["systemctl", "reload", "ssh"], 30)[0] != 0:
            run(["systemctl", "reload", "sshd"], 30)
    elif kind == "bind-version":
        if run(["systemctl", "reload", "named"], 30)[0] != 0:
            run(["systemctl", "reload", "bind9"], 30)
    elif kind in ("f2b-collabora", "f2b-mail"):
        run(["fail2ban-client", "reload"], 60)
    elif kind in ("apache-harden", "web-headers"):
        run(["systemctl", "reload", "apache2"], 60)
    elif kind == "php-ini":
        for svc in glob.glob("/lib/systemd/system/php*-fpm.service") + glob.glob("/usr/lib/systemd/system/php*-fpm.service"):
            run(["systemctl", "reload", os.path.basename(svc)], 30)


def read(p):
    try:
        with open(p, encoding="utf-8", errors="replace") as f:
            return f.read()
    except OSError:
        return ""


# ------------------------------------------------------------------ Änderungen ---
def do_wp_chmod(target, fdir, changes):
    p = safe_path(target)
    if os.path.basename(p) != "wp-config.php":
        raise Refuse("Nur wp-config.php")
    wp_root_of(p)
    st = os.stat(p)
    old = stat.S_IMODE(st.st_mode)
    if old & 0o007 == 0:
        return "wp-config.php ist bereits nicht für alle lesbar (Rechte %o) – nichts zu tun." % old, []
    changes.append({"file": p, "chmod_only": True, "mode": old})
    os.chmod(p, 0o640)
    return "Rechte von %s: %o → %o" % (p, old, stat.S_IMODE(os.stat(p).st_mode)), ["chmod 640 " + p]


def do_wp_fileedit(target, fdir, changes):
    p = safe_path(target)
    if os.path.basename(p) != "wp-config.php":
        raise Refuse("Nur wp-config.php")
    wp_root_of(p)
    txt = read(p)
    if re.search(r"define\(\s*['\"]DISALLOW_FILE_EDIT['\"]\s*,\s*true", txt, re.I):
        return "DISALLOW_FILE_EDIT ist bereits gesetzt – nichts zu tun.", []
    if re.search(r"define\(\s*['\"]DISALLOW_FILE_EDIT['\"]", txt, re.I):
        raise Refuse("DISALLOW_FILE_EDIT ist bereits mit anderem Wert gesetzt – bitte von Hand ändern.")
    lines = txt.splitlines(keepends=True)
    idx = next((i for i, l in enumerate(lines) if re.search(r"That's all, stop editing|Das war's, Schluss mit dem Bearbeiten", l, re.I)), None)
    if idx is None:
        idx = next((i for i, l in enumerate(lines) if re.search(r"require_once\s*\(?\s*ABSPATH\s*\.\s*['\"]wp-settings\.php", l)), None)
    if idx is None:
        raise Refuse("Keine passende Stelle in wp-config.php gefunden – bitte von Hand ergänzen.")
    backup(fdir, p, changes)
    lines.insert(idx, FILEEDIT_LINE + "\n")
    write_like(p, "".join(lines))
    if run(["php", "-l", p], 30)[0] != 0 and shutil.which("php"):
        raise Refuse("PHP meldet nach der Änderung einen Syntaxfehler – zurückgenommen.")
    return "In %s vor Zeile %d eingefügt" % (p, idx + 1), ["+ " + FILEEDIT_LINE.strip()]


def do_wp_uploads(target, fdir, changes):
    up = safe_path(target)
    if not up.rstrip("/").endswith("/wp-content/uploads") or not os.path.isdir(up):
        raise Refuse("Kein Upload-Ordner von WordPress")
    wp_root_of(up)
    ht = os.path.join(up, ".htaccess")
    txt = read(ht)
    if re.search(r"(?i)(php_flag\s+engine\s+off|Require all denied|Deny from all|SetHandler\s+none)", txt):
        return "Upload-Ordner ist bereits gesperrt – nichts zu tun.", []
    backup(fdir, ht, changes)
    write_like(ht, (txt + ("\n" if txt and not txt.endswith("\n") else "") + UPLOAD_BLOCK), ref_dir_owner=up)
    return "%s %s" % (ht, "ergänzt" if txt else "angelegt"), ["+ " + l for l in UPLOAD_BLOCK.splitlines()]


def do_wp_archive_block(target, fdir, changes):
    """Archive in einem Plugin-/Theme-Ordner per .htaccess sperren – die Datei bleibt, wo sie ist (Themes wie
    Impreza installieren ihre Zusatz-Plugins aus solchen ZIP-Dateien; Verschieben würde das brechen)."""
    d = safe_path(target)
    if not os.path.isdir(d) or not re.search(r"/wp-content/(plugins|themes)/[^/]+(/|$)", d + "/"):
        raise Refuse("Kein Ordner innerhalb von wp-content/plugins oder wp-content/themes: %s" % d)
    root = d.split("/wp-content/")[0]
    if not os.path.isfile(os.path.join(root, "wp-settings.php")):
        raise Refuse("Kein WordPress-Ordner: %s" % root)
    ht = os.path.join(d, ".htaccess")
    txt = read(ht)
    if re.search(r"(?i)Require all denied|Deny from all", txt) and re.search(r"(?i)zip", txt):
        return "Archive in diesem Ordner sind bereits gesperrt – nichts zu tun.", []
    backup(fdir, ht, changes)
    write_like(ht, (txt + ("\n" if txt and not txt.endswith("\n") else "") + ARCHIVE_BLOCK), ref_dir_owner=d)
    return ("%s %s – Archive (.zip, .tar.gz …) sind über das Web nicht mehr abrufbar; Plugin/Theme kann sie weiter "
            "verwenden. Nach einem Update des Themes/Plugins kann die Datei fehlen – dann meldet ubusec es erneut."
            % (ht, "ergänzt" if txt else "angelegt")), ["+ " + l for l in ARCHIVE_BLOCK.splitlines()]


def do_wp_xmlrpc(target, fdir, changes):
    root = wp_root_of(safe_path(target))
    ht = os.path.join(root, ".htaccess")
    txt = read(ht)
    if re.search(r"(?i)<Files\s+\"?xmlrpc\.php", txt):
        return "xmlrpc.php ist in der .htaccess bereits geregelt – nichts zu tun.", []
    backup(fdir, ht, changes)
    write_like(ht, XMLRPC_BLOCK + txt, ref_dir_owner=root)
    return "%s: Sperre ganz oben eingefügt (vor den Blöcken von WordPress und Wordfence)" % ht, \
        ["+ " + l for l in XMLRPC_BLOCK.strip().splitlines()]


def php_cli_for(user):
    for conf in sorted(glob.glob("/etc/php/*/fpm/pool.d/*.conf"), reverse=True):
        if re.search(r"(?m)^\s*user\s*=\s*%s\s*$" % re.escape(user), read(conf)):
            v = conf.split("/")[3]
            if os.path.exists("/usr/bin/php" + v):
                return "/usr/bin/php" + v
    return shutil.which("php") or "/usr/bin/php"


def wp_insert_define(p, line, fdir, changes):
    """Eine define-Zeile vor „That's all, stop editing“ (bzw. vor wp-settings.php) einfügen; mit Syntaxprüfung."""
    lines = read(p).splitlines(keepends=True)
    idx = next((i for i, l in enumerate(lines) if re.search(r"That's all, stop editing|Das war's, Schluss mit dem Bearbeiten", l, re.I)), None)
    if idx is None:
        idx = next((i for i, l in enumerate(lines) if re.search(r"require_once\s*\(?\s*ABSPATH\s*\.\s*['\"]wp-settings\.php", l)), None)
    if idx is None:
        raise Refuse("Keine passende Stelle in wp-config.php gefunden – bitte von Hand ergänzen.")
    backup(fdir, p, changes)
    lines.insert(idx, line + "\n")
    write_like(p, "".join(lines))
    if shutil.which("php") and run(["php", "-l", p], 30)[0] != 0:
        raise Refuse("PHP meldet nach der Änderung einen Syntaxfehler – zurückgenommen.")
    return idx + 1


def do_wp_cron(target, fdir, changes):
    """wp-cron auf einen Cronjob umstellen: erst den Cronjob anlegen und einmal testen, dann wp-cron in wp-config.php abschalten."""
    p = safe_path(target)
    if os.path.basename(p) != "wp-config.php":
        raise Refuse("Nur wp-config.php")
    root = wp_root_of(p)
    st = os.stat(p)
    try:
        user = pwd.getpwuid(st.st_uid).pw_name
    except KeyError:
        raise Refuse("Besitzer von wp-config.php unbekannt")
    if st.st_uid == 0:
        raise Refuse("wp-config.php gehört root – der Cronjob soll als Website-Benutzer laufen. Bitte erst den Besitzer korrigieren.")
    txt = read(p)
    if re.search(r"define\(\s*['\"]DISABLE_WP_CRON['\"]\s*,\s*(false|0)", txt, re.I):
        raise Refuse("DISABLE_WP_CRON ist in wp-config.php ausdrücklich auf false gesetzt – bitte von Hand entscheiden.")
    php = php_cli_for(user)
    wp = shutil.which("wp")
    cmd = ("%s %s cron event run --due-now --quiet --path=%s" % (php, wp, root)) if wp else ("cd %s && %s -q wp-cron.php" % (root, php))
    rc, old = run(["crontab", "-u", user, "-l"], 20)
    old = old + "\n" if rc == 0 and old and not old.endswith("\n") else (old if rc == 0 else None)
    if old and (root in old) and re.search(r"wp-cron\.php|cron\s+event\s+run", old):
        jobs_ok = True
    else:
        jobs_ok = False
    lines_out = []
    if not jobs_ok:
        # einmal testen, bevor etwas dauerhaft geändert wird
        trc, tout = run(["runuser", "-u", user, "--", "sh", "-c", cmd], 300)
        if trc != 0:
            raise Refuse("Probelauf als %s fehlgeschlagen – nichts geändert: %s" % (user, tout[-300:]))
        entry = "# ubusec: WordPress-Aufgaben für %s alle 5 Minuten (statt bei Seitenaufrufen)\n*/5 * * * * %s >/dev/null 2>&1\n" % (root, cmd)
        changes.append({"crontab_user": user, "crontab_old": old})
        r = subprocess.run(["crontab", "-u", user, "-"], input=(old or "") + entry, text=True, capture_output=True, timeout=20)
        if r.returncode != 0:
            raise Refuse("crontab konnte nicht geschrieben werden: %s" % (r.stderr or r.stdout).strip())
        lines_out += ["+ crontab -u %s: */5 * * * * %s" % (user, cmd)]
    if not re.search(r"define\(\s*['\"]DISABLE_WP_CRON['\"]\s*,\s*(true|1)", txt, re.I):
        n = wp_insert_define(p, WPCRON_LINE.strip(), fdir, changes)
        lines_out += ["+ %s (Zeile %d): %s" % (p, n, WPCRON_LINE.strip())]
    if not lines_out:
        return "wp-cron ist bereits auf einen Cronjob umgestellt – nichts zu tun.", []
    return ("wp-cron läuft jetzt alle 5 Minuten als %s über die Kommandozeile (Probelauf erfolgreich) statt bei "
            "Seitenaufrufen." % user), lines_out


def do_wp_cache(target, fdir, changes):
    d = safe_path(target)
    if not d.rstrip("/").endswith("/wp-content/cache") or not os.path.isdir(d):
        raise Refuse("Kein Cache-Ordner von WordPress")
    if not os.path.isfile(os.path.join(d.rsplit("/wp-content/", 1)[0], "wp-settings.php")):
        raise Refuse("Kein WordPress-Ordner")
    ht = os.path.join(d, ".htaccess")
    txt = read(ht)
    if re.search(r"(?i)(php_flag\s+engine\s+off|Require all denied|Deny from all|SetHandler\s+none)", txt):
        return "Cache-Ordner ist bereits gesperrt – nichts zu tun.", []
    block = UPLOAD_BLOCK.replace("Upload-Ordner", "Cache-Ordner")
    backup(fdir, ht, changes)
    write_like(ht, (txt + ("\n" if txt and not txt.endswith("\n") else "") + block), ref_dir_owner=d)
    return "%s %s" % (ht, "ergänzt" if txt else "angelegt"), ["+ " + l for l in block.splitlines()]


def wp_config_target(target):
    p = safe_path(target)
    if os.path.basename(p) != "wp-config.php":
        raise Refuse("Nur wp-config.php")
    wp_root_of(p)
    return p


def php_lint(p):
    if shutil.which("php") and run(["php", "-l", p], 30)[0] != 0:
        raise Refuse("PHP meldet nach der Änderung einen Syntaxfehler – zurückgenommen.")


def do_wp_debug(target, fdir, changes):
    p = wp_config_target(target)
    txt = read(p)
    rx = re.compile(r"define\(\s*['\"]WP_DEBUG_DISPLAY['\"]\s*,\s*[^)]*\)\s*;", re.I)
    if re.search(r"define\(\s*['\"]WP_DEBUG_DISPLAY['\"]\s*,\s*false", txt, re.I):
        return "WP_DEBUG_DISPLAY ist bereits false – nichts zu tun.", []
    if rx.search(txt):
        backup(fdir, p, changes)
        write_like(p, rx.sub("define('WP_DEBUG_DISPLAY', false); // ubusec", txt, count=1))
        php_lint(p)
        return "WP_DEBUG_DISPLAY in %s auf false gesetzt" % p, ["WP_DEBUG_DISPLAY → false"]
    n = wp_insert_define(p, "define('WP_DEBUG_DISPLAY', false); // ubusec: Fehlermeldungen nicht öffentlich anzeigen", fdir, changes)
    return "In %s vor Zeile %d eingefügt – Fehler werden weiter protokolliert, aber Besuchern nicht mehr gezeigt." % (p, n), \
        ["+ define('WP_DEBUG_DISPLAY', false);"]


def do_wp_salts(target, fdir, changes):
    import secrets
    import string
    p = wp_config_target(target)
    txt = read(p)
    if re.search(r"(?i)(require|include)[^;]*salt", txt):
        raise Refuse("Die Schlüssel stehen in einer eigenen Datei (require …salt…) – bitte dort ändern.")
    chars = string.ascii_letters + string.digits + "!#%&()*+,-.:;<=>?@[]^_{|}~"
    backup(fdir, p, changes)
    new, done, missing = txt, [], []
    for k in WP_SALT_KEYS:
        val = "".join(secrets.choice(chars) for _ in range(64))
        rx = re.compile(r"define\(\s*['\"]%s['\"]\s*,\s*(['\"]).*?\1\s*\)\s*;" % k, re.S)
        if rx.search(new):
            new = rx.sub(lambda m: "define( '%s', '%s' );" % (k, val), new, count=1)
            done.append(k)
        else:
            missing.append("define( '%s', '%s' );" % (k, val))
    write_like(p, new)
    if missing:
        lines = read(p).splitlines(keepends=True)
        idx = next((i for i, l in enumerate(lines) if re.search(r"That's all, stop editing|Das war's, Schluss mit dem Bearbeiten|require_once\s*\(?\s*ABSPATH", l, re.I)), None)
        if idx is None:
            raise Refuse("Keine passende Stelle für die fehlenden Schlüssel gefunden – bitte von Hand ergänzen.")
        lines[idx:idx] = ["/* ubusec: Sicherheitsschlüssel */\n"] + [m + "\n" for m in missing] + ["\n"]
        write_like(p, "".join(lines))
    php_lint(p)
    return ("%d Sicherheitsschlüssel in %s neu erzeugt – alle Benutzer werden einmal abgemeldet." % (len(WP_SALT_KEYS), p),
            ["neu: " + k for k in done] + ["ergänzt: " + m.split("'")[1] for m in missing])


def do_wp_author(target, fdir, changes):
    root = wp_root_of(safe_path(target))
    ht = os.path.join(root, ".htaccess")
    txt = read(ht)
    if re.search(r"(?i)QUERY_STRING[^\n]*author", txt):
        return "Der Autorenscan ist in der .htaccess bereits geregelt – nichts zu tun.", []
    backup(fdir, ht, changes)
    write_like(ht, AUTHOR_BLOCK + txt, ref_dir_owner=root)
    return "%s: Sperre ganz oben eingefügt (/?author=N antwortet mit 403, das Backend bleibt frei)" % ht, \
        ["+ " + l for l in AUTHOR_BLOCK.strip().splitlines()]


def do_cfg_chmod(target, fdir, changes):
    p = safe_path(target)
    ok = (p.endswith("/config/config.php") and os.path.isfile(os.path.join(os.path.dirname(os.path.dirname(p)), "occ"))) or \
         (p.endswith("/app/config/local.php") and os.path.isdir(os.path.join(os.path.dirname(os.path.dirname(os.path.dirname(p))), "app")))
    if not ok:
        raise Refuse("Nur config.php von Nextcloud oder local.php von Mautic")
    old = stat.S_IMODE(os.stat(p).st_mode)
    if old & 0o007 == 0:
        return "Die Datei ist bereits nicht für alle lesbar (Rechte %o) – nichts zu tun." % old, []
    changes.append({"file": p, "chmod_only": True, "mode": old})
    os.chmod(p, old & ~0o007)
    return "Rechte von %s: %o → %o" % (p, old, stat.S_IMODE(os.stat(p).st_mode)), []


def nc_root(target):
    d = safe_path(target)
    if d.endswith("/config/config.php"):
        d = os.path.dirname(os.path.dirname(d))
    if not (os.path.isfile(os.path.join(d, "occ")) and os.path.isfile(os.path.join(d, "config", "config.php"))):
        raise Refuse("Kein Nextcloud-Ordner: %s" % target)
    return d


def do_nc_perms(target, fdir, changes):
    d = nc_root(target)
    st = os.stat(os.path.join(d, "config", "config.php"))
    if st.st_uid == 0:
        raise Refuse("config.php gehört root – bitte zuerst klären, welchem Benutzer die Nextcloud gehört.")
    m = re.search(r"'datadirectory'\s*=>\s*'([^']+)'", read(os.path.join(d, "config", "config.php")))
    skip = os.path.realpath(m.group(1)) if m else None
    rec, n_own, n_w = [], 0, 0
    entry = {"perms": rec}
    changes.append(entry)
    for root, dirs, files in os.walk(d):
        dirs[:] = [x for x in dirs if not (skip and os.path.realpath(os.path.join(root, x)) == skip)]
        for name in dirs + files:
            p = os.path.join(root, name)
            try:
                ls = os.lstat(p)
            except OSError:
                continue
            fix_own = ls.st_uid != st.st_uid
            fix_w = not stat.S_ISLNK(ls.st_mode) and not (ls.st_mode & 0o200)
            if not (fix_own or fix_w):
                continue
            rec.append([p, ls.st_uid, ls.st_gid, stat.S_IMODE(ls.st_mode)])
            if fix_own:
                os.lchown(p, st.st_uid, st.st_gid)
                n_own += 1
            if fix_w:
                os.chmod(p, stat.S_IMODE(ls.st_mode) | 0o200)
                n_w += 1
    if not rec:
        changes.remove(entry)
        return "Alle Dateien gehören bereits dem Nextcloud-Benutzer und sind beschreibbar – nichts zu tun.", []
    return ("%d Besitzer und %d Schreibrechte im Programmordner korrigiert (Datenordner unberührt) – der Updater kann "
            "jetzt alle Dateien ersetzen." % (n_own, n_w)), ["%s: %d Einträge" % (d, len(rec))]


def do_nc_debug(target, fdir, changes):
    d = nc_root(target)
    cfg = os.path.join(d, "config", "config.php")
    if not re.search(r"'debug'\s*=>\s*true", read(cfg)):
        return "Der Debug-Modus ist bereits aus – nichts zu tun.", []
    try:
        user = pwd.getpwuid(os.stat(cfg).st_uid).pw_name
    except KeyError:
        raise Refuse("Besitzer von config.php unbekannt")
    backup(fdir, cfg, changes)
    rc, out = run(["runuser", "-u", user, "--", "php", os.path.join(d, "occ"), "config:system:set", "debug",
                   "--value=false", "--type=boolean"], 120)
    if rc != 0:
        raise Refuse("occ meldet einen Fehler: %s" % out[-200:])
    if re.search(r"'debug'\s*=>\s*true", read(cfg)):
        raise Refuse("occ lief, aber config.php enthält weiter 'debug' => true – bitte von Hand prüfen.")
    return "Debug-Modus von Nextcloud abgeschaltet (occ config:system:set debug false)", ["'debug' => false"]


def vmin_redirects(dom):
    """Weiterleitungen einer Virtualmin-Domain: {Pfad: {Feld: Wert}} aus list-redirects --multiline."""
    rc, out = run(["virtualmin", "list-redirects", "--domain", dom, "--multiline"], 60)
    res, cur = {}, None
    for l in out.splitlines() if rc == 0 else []:
        if l and not l.startswith(" "):
            cur = l.strip()
            res[cur] = {}
        elif cur and ":" in l:
            k, v = l.strip().split(":", 1)
            res[cur][k.strip()] = v.strip()
    return res


def has_ipv6(dom):
    try:
        return bool(socket.getaddrinfo(dom, 80, socket.AF_INET6))
    except OSError:
        return False


def redirect_check(dom):
    """Startseite und Unterseite über IPv4 (und IPv6, falls vorhanden): 30x auf dieselbe https-Adresse? → (ok, Zeilen)"""
    lines, ok = [], True
    for fam in (["-4", "-6"] if has_ipv6(dom) else ["-4"]):
        for path in ("/", "/ubusec-test"):
            rc, res = run(["curl", fam, "-s", "-o", "/dev/null", "-w", "%{http_code} %{redirect_url}", "--max-time", "20",
                           "http://%s%s" % (dom, path)], 30)
            want = "https://%s%s" % (dom, path)
            good = bool(re.match(r"30[1278] ", res)) and res.split(" ", 1)[1].strip() == want
            ok = ok and good
            lines.append("%s %s http://%s%s → %s%s" % ("✓" if good else "✗", "IPv6" if fam == "-6" else "IPv4", dom, path,
                                                        res.strip() or "keine Antwort", "" if good else " (erwartet: 301 %s)" % want))
    return ok, lines


def do_https_redirect(target, fdir, changes):
    dom = target.lower()
    if not DOMAIN_RX.fullmatch(dom) or not shutil.which("virtualmin"):
        raise Refuse("Nur mit Virtualmin und einem gültigen Domainnamen")
    rc, out = run(["virtualmin", "list-domains", "--name-only"], 60)
    if dom not in out.split():
        raise Refuse("%s ist keine Virtualmin-Domain (z. B. ein Alias) – bitte in der Hauptdomain einrichten." % dom)
    dest = "https://%s/" % dom
    before = vmin_redirects(dom)
    # Eine frühere Weiterleitung auf https://dom/, die Unterseiten verwirft (alte ubusec-Fassung mit --fix-wellknown),
    # wird ersetzt – sie stünde sonst vor der neuen und gewänne
    for path, info in before.items():
        if info.get("Destination", "").rstrip("/") == dest.rstrip("/") and "Ignore" in info.get("Sub-path handling", ""):
            rc, o = run(["virtualmin", "delete-redirect", "--domain", dom, "--path", path], 60)
            if rc == 0:
                changes.append({"virtualmin_redirect_old": [dom, path]})
    if changes:
        time.sleep(1)
        before = vmin_redirects(dom)
    # 1. Wahl: /.well-known bleibt frei (Let's Encrypt), Unterseiten werden über $1 mitgenommen
    # 2. Wahl: einfache Weiterleitung von / (Virtualmin nimmt Unterseiten mit; Let's Encrypt folgt der Weiterleitung)
    tries = [["--path", r"^/(?!\.well-known)(.*)$", "--redirect", dest + "$1", "--regexp", "--http", "--code", "301"],
             ["--path", "/", "--redirect", dest, "--http", "--code", "301"],
             ["--path", "/", "--redirect", dest, "--http"]]
    last = []
    for opts in tries:
        rc, out = run(["virtualmin", "create-redirect", "--domain", dom] + opts, 120)
        if rc != 0:
            last = ["Virtualmin: " + out.strip()[-200:]]
            continue
        added = [p for p in vmin_redirects(dom) if p not in before]
        for p in added:
            changes.append({"virtualmin_redirect": dom, "path": p})
        time.sleep(2)
        ok, lines = redirect_check(dom)
        if ok:
            wk = "/.well-known bleibt für Let's Encrypt frei" if "--regexp" in opts else \
                "Let's Encrypt folgt der Weiterleitung"
            return "http://%s leitet jetzt auf https:// weiter – Startseite und Unterseiten (%s)." % (dom, wk), lines
        last = lines
        for p in added:                    # diese Variante wieder entfernen, nächste probieren
            run(["virtualmin", "delete-redirect", "--domain", dom, "--path", p], 60)
            changes[:] = [c for c in changes if c.get("path") != p]
    raise Refuse("Die Weiterleitung ließ sich nicht so einrichten, dass Startseite und Unterseiten auf https:// umleiten "
                 "– zurückgenommen. " + " · ".join(last))


def postconf_set(changes, want):
    old = {k: run(["postconf", "-h", k], 10)[1] for k in want}
    todo = {k: v for k, v in want.items() if old[k].strip() != v}
    if not todo:
        return {}
    changes.append({"postconf": {k: old[k] for k in todo}})
    run(["postconf", "-e"] + ["%s = %s" % (k, v) for k, v in todo.items()], 20)
    rc, out = run(["postfix", "check"], 30)
    if rc != 0:
        raise Refuse("postfix check meldet einen Fehler: %s" % out[:200])
    run(["systemctl", "reload", "postfix"], 30)
    return {k: (old[k], v) for k, v in todo.items()}


def do_postfix_tls(target, fdir, changes):
    if target != "postfix" or not shutil.which("postconf"):
        raise Refuse("Postfix nicht gefunden")
    want = {"smtpd_tls_auth_only": "yes"}
    if run(["postconf", "-h", "smtp_tls_security_level"], 10)[1].strip() not in ("may", "encrypt", "dane", "verify", "secure"):
        want["smtp_tls_security_level"] = "may"
    done = postconf_set(changes, want)
    if not done:
        return "Die Werte sind bereits gesetzt – nichts zu tun.", []
    return "Postfix: Anmeldung nur noch verschlüsselt, Versand verschlüsselt, wenn der Gegenserver es kann", \
        ["%s = %s (vorher: %s)" % (k, v[1], v[0] or "nicht gesetzt") for k, v in done.items()]


def do_postfix_rbl(target, fdir, changes):
    if target != "postfix" or not shutil.which("postconf"):
        raise Refuse("Postfix nicht gefunden")
    want = {}
    for k in ("smtpd_recipient_restrictions", "smtpd_client_restrictions", "smtpd_sender_restrictions",
              "smtpd_helo_restrictions", "postscreen_dnsbl_sites"):
        v = run(["postconf", "-h", k], 10)[1].strip()
        nv = re.sub(r"(\b[a-z0-9.-]*spamhaus\.org)(?![=\w.-])", r"\1=127.0.0.[2..11]", v)
        if nv != v:
            want[k] = nv
    if not want:
        return "Alle Spamhaus-Sperrlisten haben bereits einen Ergebnisfilter – nichts zu tun.", []
    done = postconf_set(changes, want)
    return "Spamhaus-Sperrlisten werten nur noch echte Treffer (127.0.0.2–11), Fehlerantworten nicht mehr", \
        ["%s = %s" % (k, v[1]) for k, v in done.items()]


def f2b_check():
    if not shutil.which("fail2ban-client"):
        raise Refuse("fail2ban ist nicht installiert")


def do_f2b_collabora(target, fdir, changes):
    f2b_check()
    flt, jail = "/etc/fail2ban/filter.d/collabora-proxy.conf", "/etc/fail2ban/jail.d/collabora-proxy.conf"
    if os.path.exists(jail) and "collabora-proxy" in run(["fail2ban-client", "status"], 20)[1]:
        return "Die Jail collabora-proxy ist bereits aktiv – nichts zu tun.", []
    if not glob.glob("/var/log/virtualmin/*_access_log"):
        raise Refuse("Keine Virtualmin-Zugriffsprotokolle unter /var/log/virtualmin – bitte von Hand einrichten.")
    jail_txt = F2B_CODE_JAIL
    if run(["systemctl", "is-active", "firewalld"], 10)[1].strip() == "active":
        jail_txt += "banaction = firewallcmd-rich-rules\n"
    for f, t in ((flt, F2B_CODE_FILTER), (jail, jail_txt)):
        backup(fdir, f, changes)
        with open(f, "w", encoding="utf-8") as fh:
            fh.write(t)
        os.chmod(f, 0o644)
    rc, out = run(["fail2ban-client", "-t"], 60)
    if rc != 0:
        raise Refuse("fail2ban meldet einen Konfigurationsfehler: %s" % out[-300:])
    run(["fail2ban-client", "reload"], 60)
    time.sleep(2)
    if "collabora-proxy" not in run(["fail2ban-client", "status"], 20)[1]:
        raise Refuse("Die Jail collabora-proxy startet nicht – zurückgenommen.")
    # Angreifer aus den Protokollen der letzten Zeit gleich sperren (fail2ban liest Altes nicht nach)
    ips = set()
    for f in glob.glob("/var/log/virtualmin/*_access_log"):
        try:
            with open(f, "rb") as fh:
                fh.seek(max(0, os.path.getsize(f) - 20_000_000))
                for line in fh.read().decode("utf-8", "replace").splitlines():
                    m = CODE_ATTACK_RX.match(line)
                    if m and (re.search(r"\$\(|\$\{IFS\}|%24%28|\.\./|%2e%2e", m.group(2), re.I) or "proxy.php" not in m.group(2)):
                        ips.add(m.group(1))
        except OSError:
            pass
    ips = sorted(ip for ip in ips if re.fullmatch(r"[0-9a-fA-F:.]{3,45}", ip))[:200]
    for ip in ips:
        run(["fail2ban-client", "set", "collabora-proxy", "banip", ip], 20)
    lines = ["+ %s" % flt, "+ %s%s" % (jail, " (Sperren über firewalld)" if "firewallcmd" in jail_txt else "")]
    if ips:
        lines.append("gesperrt (1 Woche): " + ", ".join(ips[:20]) + (" …" if len(ips) > 20 else ""))
    return "fail2ban sperrt Angriffe auf den Built-in CODE Server jetzt automatisch (%d bekannte Angreifer sofort gesperrt)." % len(ips), lines


def do_f2b_mail(target, fdir, changes):
    f2b_check()
    jail = "/etc/fail2ban/jail.d/ubusec-mail.conf"
    st = run(["fail2ban-client", "status"], 20)[1].lower()
    if "postfix-sasl" in st and "dovecot" in st:
        return "Die Jails postfix-sasl und dovecot sind bereits aktiv – nichts zu tun.", []
    backup(fdir, jail, changes)
    with open(jail, "w", encoding="utf-8") as fh:
        fh.write(F2B_MAIL_JAIL)
    os.chmod(jail, 0o644)
    rc, out = run(["fail2ban-client", "-t"], 60)
    if rc != 0:
        raise Refuse("fail2ban meldet einen Konfigurationsfehler: %s" % out[-300:])
    run(["fail2ban-client", "reload"], 60)
    time.sleep(2)
    st = run(["fail2ban-client", "status"], 20)[1].lower()
    if "postfix-sasl" not in st or "dovecot" not in st:
        raise Refuse("Die Jails starten nicht – zurückgenommen.")
    return "fail2ban sperrt jetzt Adressen, die Postfach-Passwörter raten (SMTP-Anmeldung und IMAP/POP3).", ["+ " + jail]


MINISERV_CONFS = ("/etc/webmin/miniserv.conf", "/etc/usermin/miniserv.conf")
MINISERV_WANT = {"blockhost_failures": "5", "blockhost_time": "3600", "blockuser_failures": "5", "blockuser_time": "3600",
                 "syslog": "1"}


def do_webmin_harden(target, fdir, changes):
    """Webmins und Usermins eigene Sperre gegen Passwort-Rater schärfen – wirkt ohne fail2ban und ohne feste IP."""
    if target != "webmin":
        raise Refuse("Falsches Ziel")
    lines, services = [], []
    for conf in MINISERV_CONFS:
        if not os.path.isfile(conf):
            continue
        txt = read(conf)
        cur = dict(re.findall(r"(?m)^([a-z_]+)=(.*)$", txt))
        todo = {}
        for k, v in MINISERV_WANT.items():
            old = cur.get(k, "")
            if k.endswith("_failures"):     # strengere eigene Werte (z. B. 3) bleiben
                bad = not old.isdigit() or int(old) == 0 or int(old) > int(v)
            elif k.endswith("_time"):
                bad = not old.isdigit() or int(old) < int(v)
            else:
                bad = old != v
            if bad:
                todo[k] = v
        if not todo:
            continue
        backup(fdir, conf, changes)
        new = txt
        for k, v in todo.items():
            if re.search(r"(?m)^%s=" % k, new):
                new = re.sub(r"(?m)^%s=.*$" % k, "%s=%s" % (k, v), new)
            else:
                new = new.rstrip("\n") + "\n%s=%s\n" % (k, v)
        write_like(conf, new)
        svc = "usermin" if "/usermin/" in conf else "webmin"
        services.append(svc)
        lines += ["%s: %s = %s (vorher: %s)" % (svc, k, v, cur.get(k) or "nicht gesetzt") for k, v in todo.items()]
    if not lines:
        return "Webmin/Usermin sperren Passwort-Rater bereits ausreichend – nichts zu tun.", []
    for svc in services:
        changes.append({"restart_after_undo": svc + ".service"})
        rc, out = run(["systemctl", "restart", svc], 60)
        if rc != 0 or run(["systemctl", "is-active", svc], 10)[1].strip() != "active":
            raise Refuse("%s startete nach der Änderung nicht – zurückgenommen: %s" % (svc, out[-200:]))
    return ("Webmin/Usermin sperren jetzt eine Adresse (und ein Konto) nach 5 Fehlversuchen für eine Stunde und schreiben "
            "Fehlversuche ins Systemprotokoll."), lines


def do_unattended(target, fdir, changes):
    if target != "apt":
        raise Refuse("Falsches Ziel")
    if not os.path.exists("/usr/bin/unattended-upgrade"):
        rc, out = run(["apt-get", "install", "-y", "-q", "unattended-upgrades"], 600)
        if rc != 0:
            raise Refuse("unattended-upgrades ließ sich nicht installieren: %s" % out[-200:])
    f = "/etc/apt/apt.conf.d/20auto-upgrades"
    want = 'APT::Periodic::Update-Package-Lists "1";\nAPT::Periodic::Unattended-Upgrade "1";\n'
    txt = read(f)
    lines = []
    if not (re.search(r'Unattended-Upgrade\s+"1"', txt) and re.search(r'Update-Package-Lists\s+"1"', txt)):
        backup(fdir, f, changes)
        with open(f, "w", encoding="utf-8") as fh:
            fh.write("// ubusec: automatische Sicherheitsupdates\n" + want)
        os.chmod(f, 0o644)
        lines.append("%s: Update-Package-Lists 1, Unattended-Upgrade 1" % f)
    for t in ("apt-daily.timer", "apt-daily-upgrade.timer"):
        en = run(["systemctl", "is-enabled", t], 10)[1].strip()
        if en not in ("enabled", "static", "alias"):
            changes.append({"svc_state": [t, en, run(["systemctl", "is-active", t], 10)[1].strip()]})
            run(["systemctl", "enable", "--now", t], 30)
            lines.append("%s eingeschaltet" % t)
    if not lines:
        return "Automatische Sicherheitsupdates sind bereits eingeschaltet – nichts zu tun.", []
    return "Automatische Sicherheitsupdates eingeschaltet – sie laufen täglich (Protokoll: /var/log/unattended-upgrades/).", lines


def do_freshclam(target, fdir, changes):
    if target != "clamav" or not os.path.exists("/usr/bin/freshclam"):
        raise Refuse("clamav-freshclam ist nicht installiert")
    svc = "clamav-freshclam"
    en = run(["systemctl", "is-enabled", svc], 10)[1].strip()
    act = run(["systemctl", "is-active", svc], 10)[1].strip()
    changes.append({"svc_state": [svc, en, act]})
    run(["systemctl", "enable", svc], 30)
    rc, out = run(["systemctl", "restart", svc], 60)
    if rc != 0:
        raise Refuse("Der Dienst startet nicht: %s" % out[-200:])
    return "clamav-freshclam läuft und lädt die Signaturen jetzt und künftig selbst (Protokoll: /var/log/clamav/freshclam.log).", \
        ["%s: vorher %s/%s, jetzt enabled/active" % (svc, en, act)]


RESTART_SKIP = re.compile(r"^(dbus|dbus-broker|systemd-logind|ssh|sshd|systemd-.*|user@.*|getty@.*|serial-getty@.*|ubusec.*|"
                          r"networking|NetworkManager|wpa_supplicant|polkit)\.service$")


def do_svc_restart(target, fdir, changes):
    if target != "services" or not shutil.which("needrestart"):
        raise Refuse("needrestart ist nicht installiert")
    rc, out = run(["needrestart", "-b", "-r", "l"], 120)
    svcs = re.findall(r"(?m)^NEEDRESTART-SVC:\s*(\S+)", out)
    todo = [x for x in svcs if not RESTART_SKIP.match(x)]
    skipped = [x for x in svcs if RESTART_SKIP.match(x)]
    if not todo:
        return ("Keine Dienste, die ubusec gefahrlos neu starten kann%s." %
                (" – übrig: %s (erledigt sich beim nächsten Neustart des Servers)" % ", ".join(skipped) if skipped else "")), []
    ok, bad = [], []
    for x in todo:
        (ok if run(["systemctl", "restart", x], 120)[0] == 0 else bad).append(x)
    changes.append({"note": "restart"})
    lines = ["neu gestartet: " + ", ".join(ok)] if ok else []
    if bad:
        lines.append("Fehler beim Neustart: " + ", ".join(bad) + " – bitte mit systemctl status prüfen")
    if skipped:
        lines.append("bewusst nicht neu gestartet: %s (erledigt sich beim nächsten Neustart des Servers)" % ", ".join(skipped))
    return "%d Dienste neu gestartet." % len(ok), lines


def do_proc_restart(target, fdir, changes):
    m = re.fullmatch(r"collabora:([a-z_][a-z0-9_-]{0,31})", target)
    if m:
        user = m.group(1)
        if user == "root":
            raise Refuse("Nicht für root")
        rc, out = run(["pkill", "-TERM", "-u", user, "-f", "appimage_extracted_|Collabora_Online\\.AppImage"], 20)
        if rc not in (0, 1):
            raise Refuse("pkill: %s" % out)
        changes.append({"note": "restart"})
        return ("Alte Collabora-Version beendet. Beim nächsten Öffnen eines Dokuments startet Nextcloud die neue Version "
                "(das dauert dann etwa eine Minute)."), []
    if not re.fullmatch(r"[A-Za-z0-9@_.-]{1,80}\.service", target):
        raise Refuse("Unbekanntes Ziel")
    exe = run(["systemctl", "show", "-p", "ExecStart", "--value", target], 10)[1]
    if "/apps/" not in exe:
        raise Refuse("%s ist kein Dienst einer Nextcloud-App" % target)
    rc, out = run(["systemctl", "restart", target], 60)
    if rc != 0:
        raise Refuse("Neustart fehlgeschlagen: %s" % out[-200:])
    changes.append({"note": "restart"})
    return "%s neu gestartet – er läuft jetzt mit der aktualisierten Programmdatei." % target, []


def do_svc_rpcbind(target, fdir, changes):
    if target != "rpcbind":
        raise Refuse("Nur rpcbind")
    mounts = read("/proc/mounts")
    exports = re.sub(r"(?m)^\s*#.*$", "", read("/etc/exports")).strip()
    if re.search(r"\snfs4?\s", mounts) or exports:
        raise Refuse("NFS wird genutzt (Freigaben oder eingebundene NFS-Laufwerke) – rpcbind wird gebraucht.")
    changes.append({"service": "rpcbind"})
    rc, out = run(["systemctl", "disable", "--now", "rpcbind.socket", "rpcbind.service"], 60)
    if rc != 0:
        raise Refuse("systemctl meldet einen Fehler: %s" % out[:200])
    return "rpcbind gestoppt und abgeschaltet (startet nicht mehr beim Hochfahren)", ["systemctl disable --now rpcbind.socket rpcbind.service"]


# ------------------------------------------------------------ weitere Korrekturen ---
SYSCTL_SAFE = {   # Werte, die auch mit Docker/VPN unbedenklich sind (ip_forward fehlt bewusst)
    "fs.protected_symlinks": "1", "fs.protected_hardlinks": "1", "fs.suid_dumpable": "0", "kernel.kptr_restrict": "1",
    "kernel.dmesg_restrict": "1", "kernel.yama.ptrace_scope": "1", "net.ipv4.tcp_syncookies": "1",
    "net.ipv4.conf.all.accept_redirects": "0", "net.ipv4.conf.all.send_redirects": "0",
    "net.ipv4.conf.all.accept_source_route": "0", "net.ipv4.conf.all.log_martians": "1",
    "net.ipv6.conf.all.accept_redirects": "0"}
SYSCTL_FILE = "/etc/sysctl.d/99-ubusec.conf"
SSH_FILE = "/etc/ssh/sshd_config.d/01-ubusec.conf"


def do_sysctl(target, fdir, changes):
    if target != "kernel":
        raise Refuse("Nur kernel")
    todo = {}
    for k, v in SYSCTL_SAFE.items():
        rc, cur = run(["sysctl", "-n", k], 10)
        if rc == 0 and cur.strip() != v:
            todo[k] = (cur.strip(), v)
    if not todo:
        return "Alle Kernel-Parameter haben bereits die empfohlenen Werte – nichts zu tun.", []
    backup(fdir, SYSCTL_FILE, changes)
    changes[-1]["sysctl_old"] = {k: o for k, (o, _) in todo.items()}
    old = read(SYSCTL_FILE)
    body = "".join(l for l in old.splitlines(keepends=True) if l.split("=")[0].strip() not in todo)
    body = (body or "# von ubusec – Kernel-Härtung (Rückgängig über die Weboberfläche)\n") + \
        "".join("%s = %s\n" % (k, v) for k, (_, v) in sorted(todo.items()))
    write_like(SYSCTL_FILE, body, ref_dir_owner="/etc/sysctl.d")
    os.chmod(SYSCTL_FILE, 0o644)
    for k, (_, v) in todo.items():
        run(["sysctl", "-q", "-w", "%s=%s" % (k, v)], 10)
    return "%s geschrieben und sofort wirksam" % SYSCTL_FILE, ["%s: %s → %s" % (k, o, v) for k, (o, v) in sorted(todo.items())]


def do_ssh_safe(target, fdir, changes):
    """Nur Einstellungen, die niemanden aussperren: X11Forwarding no, MaxAuthTries 4."""
    if target != "sshd":
        raise Refuse("Nur sshd")
    main = read("/etc/ssh/sshd_config")
    if not re.search(r"(?mi)^\s*Include\s+/etc/ssh/sshd_config\.d/\*\.conf", main):
        raise Refuse("sshd_config bindet sshd_config.d nicht ein – bitte von Hand in /etc/ssh/sshd_config ändern.")
    backup(fdir, SSH_FILE, changes)
    write_like(SSH_FILE, "# von ubusec – sichere SSH-Härtung (sperrt niemanden aus)\nX11Forwarding no\nMaxAuthTries 4\n",
               ref_dir_owner="/etc/ssh/sshd_config.d")
    os.chmod(SSH_FILE, 0o644)
    sshd = shutil.which("sshd") or "/usr/sbin/sshd"
    rc, out = run([sshd, "-t"], 20)
    if rc != 0:
        raise Refuse("sshd -t meldet einen Fehler: %s" % out[:200])
    rc, eff = run([sshd, "-T"], 20)
    if rc == 0 and ("x11forwarding no" not in eff.lower() or "maxauthtries 4" not in eff.lower()):
        raise Refuse("Eine andere Datei in sshd_config.d legt diese Werte vorher fest – bitte dort ändern.")
    if run(["systemctl", "reload", "ssh"], 30)[0] != 0:
        run(["systemctl", "reload", "sshd"], 30)
    return "%s angelegt, SSH-Dienst neu geladen (bestehende Sitzungen bleiben offen)" % SSH_FILE, \
        ["X11Forwarding no", "MaxAuthTries 4"]


KEYONLY_FILE = "/etc/ssh/sshd_config.d/00-ubusec-root.conf"


def do_ssh_root_keyonly(target, fdir, changes):
    """PermitRootLogin prohibit-password – nur wenn eine Schlüssel-Anmeldung als root nachweislich funktioniert hat."""
    if target != "sshd":
        raise Refuse("Nur sshd")
    sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
    import sshkeys
    keys, _ = sshkeys.read_keys()
    good = [k for k in keys if k["valid"] and not k["restricted"]]
    if not good:
        raise Refuse("Für root ist noch kein SSH-Schlüssel eingetragen. Bitte zuerst der Anleitung „SSH-Schlüssel“ "
                     "folgen – sonst würdest du dich aussperren.")
    if not sshkeys.key_login_ok(keys, sshkeys.logins(keys)):
        raise Refuse("Es gab in den letzten %d Tagen noch keine erfolgreiche Anmeldung als root mit einem der "
                     "eingetragenen Schlüssel. Bitte erst von jedem Gerät, das du nutzt, einmal per Schlüssel "
                     "anmelden – dann umstellen." % sshkeys.KEYONLY_DAYS)
    main = read("/etc/ssh/sshd_config")
    if not re.search(r"(?mi)^\s*Include\s+/etc/ssh/sshd_config\.d/\*\.conf", main):
        raise Refuse("sshd_config bindet sshd_config.d nicht ein – bitte von Hand in /etc/ssh/sshd_config ändern.")
    backup(fdir, KEYONLY_FILE, changes)
    write_like(KEYONLY_FILE, "# von ubusec – root nur noch mit SSH-Schlüssel (Passwort für root abgeschaltet)\n"
                             "# Notfall (z. B. über die Konsole des Anbieters):\n"
                             "#   rm %s && systemctl reload ssh\nPermitRootLogin prohibit-password\n" % KEYONLY_FILE,
               ref_dir_owner="/etc/ssh/sshd_config.d")
    os.chmod(KEYONLY_FILE, 0o644)
    sshd = shutil.which("sshd") or "/usr/sbin/sshd"
    rc, out = run([sshd, "-t"], 20)
    if rc != 0:
        raise Refuse("sshd -t meldet einen Fehler: %s" % out[:200])
    rc, eff = run([sshd, "-T"], 20)
    if rc == 0 and not re.search(r"(?m)^permitrootlogin (without-password|prohibit-password)$", eff.lower()):
        raise Refuse("Eine andere SSH-Einstellung legt PermitRootLogin vorher fest (z. B. direkt in "
                     "/etc/ssh/sshd_config vor der Include-Zeile) – bitte dort ändern.")
    if run(["systemctl", "reload", "ssh"], 30)[0] != 0:
        run(["systemctl", "reload", "sshd"], 30)
    return ("Root meldet sich ab jetzt nur noch mit Schlüssel an (%d Schlüssel eingetragen). Bestehende Sitzungen "
            "bleiben offen – bitte jetzt in einem NEUEN Fenster anmelden und testen." % len(good)), \
        ["PermitRootLogin prohibit-password", "Notfall: sudo rm %s && sudo systemctl reload ssh" % KEYONLY_FILE]


def do_postfix_banner(target, fdir, changes):
    if target != "postfix" or not shutil.which("postconf"):
        raise Refuse("Postfix nicht gefunden")
    old = {k: run(["postconf", "-h", k], 10)[1] for k in ("smtpd_banner", "disable_vrfy_command")}
    changes.append({"postconf": old})
    run(["postconf", "-e", "smtpd_banner = $myhostname ESMTP", "disable_vrfy_command = yes"], 20)
    rc, out = run(["postfix", "check"], 30)
    if rc != 0:
        raise Refuse("postfix check meldet einen Fehler: %s" % out[:200])
    run(["systemctl", "reload", "postfix"], 30)
    return "Postfix-Banner verkürzt, VRFY abgeschaltet", ["smtpd_banner = $myhostname ESMTP (vorher: %s)" % old["smtpd_banner"],
                                                       "disable_vrfy_command = yes"]


def postgrey_port():
    m = re.search(r"--inet=(?:([\d.]+):)?(\d+)", read("/etc/default/postgrey"))
    return (m.group(1) or "127.0.0.1", m.group(2)) if m else ("127.0.0.1", "10023")


def do_postfix_greylist(target, fdir, changes):
    if target != "postfix" or not shutil.which("postconf"):
        raise Refuse("Postfix nicht gefunden")
    if run(["systemctl", "is-active", "--quiet", "postgrey"], 10)[0] != 0:
        raise Refuse("postgrey läuft nicht – erst installieren bzw. starten (apt install postgrey)")
    host, port = postgrey_port()
    try:
        socket.create_connection((host, int(port)), 3).close()
    except OSError:
        raise Refuse("postgrey antwortet nicht auf %s:%s – nichts geändert" % (host, port))
    key = "smtpd_recipient_restrictions"
    cur = run(["postconf", "-h", key], 10)[1].strip()
    items = [x for x in re.split(r"[,\s]+", cur) if x]
    classes = [x for x in re.split(r"[,\s]+", run(["postconf", "-h", "smtpd_restriction_classes"], 10)[1]) if x]
    if "check_policy_service" in items or any("check_policy_service" in run(["postconf", "-h", c], 10)[1] for c in classes):
        raise Refuse("In %s ist schon ein check_policy_service eingetragen – bitte von Hand prüfen" % key)
    rule = "check_policy_service inet:%s:%s" % (host, port)
    if not cur:
        new = "permit_mynetworks, permit_sasl_authenticated, reject_unauth_destination, " + rule
    elif "reject_unauth_destination" in items or "defer_unauth_destination" in items \
            or "reject_unauth_destination" in run(["postconf", "-h", "smtpd_relay_restrictions"], 10)[1]:
        new = cur.rstrip(", ") + ", " + rule
    else:
        raise Refuse("Kein reject_unauth_destination gefunden – Greylisting wird nicht ohne Relay-Schutz eingetragen")
    changes.append({"postconf": {key: cur}})
    run(["postconf", "-e", "%s = %s" % (key, new)], 20)
    rc, out = run(["postfix", "check"], 30)
    if rc != 0:
        raise Refuse("postfix check meldet einen Fehler: %s" % out[:200])
    run(["systemctl", "reload", "postfix"], 30)
    return "Greylisting in Postfix eingebunden", [
        "%s = %s" % (key, new),
        "Erste Mails unbekannter Absender kommen jetzt 5 bis 15 Minuten später an – das ist so gewollt",
        "Im Mail-Log: grep postgrey /var/log/mail.log"]


def do_bind_version(target, fdir, changes):
    p = "/etc/bind/named.conf.options"
    if target != "bind" or not os.path.isfile(p):
        raise Refuse("BIND-Konfiguration nicht gefunden")
    txt = read(p)
    if re.search(r"(?m)^\s*version\s+", txt):
        return "In named.conf.options ist bereits eine version-Zeile – nichts zu tun.", []
    m = re.search(r"(?m)^\s*options\s*\{[^\n]*\n", txt)
    if not m:
        raise Refuse("Kein options-Block gefunden – bitte von Hand ergänzen.")
    backup(fdir, p, changes)
    write_like(p, txt[:m.end()] + '\tversion "none";   // ubusec: Version nicht verraten\n' + txt[m.end():])
    checker = shutil.which("named-checkconf")
    if checker and run([checker], 30)[0] != 0:
        raise Refuse("named-checkconf meldet einen Fehler – zurückgenommen.")
    if run(["systemctl", "reload", "named"], 30)[0] != 0:
        run(["systemctl", "reload", "bind9"], 30)
    return "%s: version \"none\" ergänzt, BIND neu geladen" % p, ['+ version "none";']


def do_php_ini(target, fdir, changes):
    p = os.path.realpath(target)
    if not (re.fullmatch(r"/etc/php/[0-9.]+/(fpm|cgi|cli|apache2)/php\.ini", p)
            or re.fullmatch(r"/home/[A-Za-z0-9._-]+/(domains/[A-Za-z0-9.-]+/)?etc/php[0-9.]*/php\.ini", p)):
        raise Refuse("Keine php.ini an einem bekannten Ort: %s" % target)
    txt = read(p)
    want = {"session.cookie_httponly": "1", "expose_php": "Off", "display_errors": "Off", "allow_url_include": "Off"}
    only_if_on = ("display_errors", "allow_url_include")    # fehlen sie, gilt ohnehin Off
    on = ("on", "1", "true", "yes", "stdout", "stderr")
    lines, seen, diff = txt.splitlines(keepends=True), set(), []
    for i, l in enumerate(lines):
        m = re.match(r"^\s*;?\s*(session\.cookie_httponly|expose_php|display_errors|allow_url_include)\s*=\s*(.*?)\s*$", l)
        if m and m.group(1) not in seen and not l.lstrip().startswith(";"):
            k = m.group(1)
            seen.add(k)
            v = m.group(2).split(";")[0].strip().strip('"').lower()
            bad = (v in on) if k in only_if_on else v not in (want[k].lower(), "true" if want[k] == "1" else "x")
            if bad:
                lines[i] = "%s = %s\n" % (k, want[k])
                diff.append("%s: %s → %s" % (k, m.group(2) or "(leer)", want[k]))
    add = [k for k in want if k not in seen and k not in only_if_on]
    if not diff and not add:
        return "Werte sind bereits gesetzt – nichts zu tun.", []
    backup(fdir, p, changes)
    new = "".join(lines)
    if add:
        new += ("" if new.endswith("\n") else "\n") + "; von ubusec ergänzt\n" + "".join("%s = %s\n" % (k, want[k]) for k in add)
        diff += ["+ %s = %s" % (k, want[k]) for k in add]
    write_like(p, new)
    for svc in glob.glob("/lib/systemd/system/php*-fpm.service") + glob.glob("/usr/lib/systemd/system/php*-fpm.service"):
        run(["systemctl", "reload", os.path.basename(svc)], 30)
    return "%s angepasst, PHP-FPM neu geladen" % p, diff


QUARANTINE_OK = re.compile(r"/(wp-content/uploads|uploads|upload|media/files|sites/[^/]+/files)/(.+/)?[^/]+\.(php[0-9]?|phtml)$|/(phpinfo|info|test)\.php$|/\.DS_Store$|/wp-content/(plugins|themes)/[^/]+/[^/]+\.(zip|tar|tar\.gz|tgz|7z|rar)$|/installer$")


def do_quarantine(target, fdir, changes):
    """Datei/Ordner aus dem Webverzeichnis in die Sicherung von ubusec verschieben (Rückgängig: zurückschieben)."""
    p = safe_path(target)
    if not QUARANTINE_OK.search(p):
        raise Refuse("Diese Datei verschiebt ubusec nicht automatisch: %s" % p)
    if p.endswith("/installer") and not (os.path.isdir(p) and os.path.isfile(os.path.join(os.path.dirname(p), "program/include/iniset.php"))):
        raise Refuse("Kein Roundcube-Installer-Ordner: %s" % p)
    if re.search(r"/(phpinfo|info|test)\.php$", p) and "/uploads/" not in p and "phpinfo" not in read(p).lower():
        raise Refuse("Die Datei enthält kein phpinfo() – bitte selbst ansehen: %s" % p)
    os.makedirs(os.path.join(fdir, "orig"), mode=0o700, exist_ok=True)
    dest = os.path.join(fdir, "orig", "q%d" % len(changes))
    st = os.lstat(p)
    shutil.move(p, dest)
    changes.append({"moved": p, "to": dest, "uid": st.st_uid, "gid": st.st_gid})
    return "%s in die Sicherung von ubusec verschoben (%s)" % (p, dest), ["- " + p]


def do_sticky(target, fdir, changes):
    """Sticky-Bit für einen für alle beschreibbaren Ordner: Schreiben bleibt erlaubt, aber nur der Besitzer
    einer Datei darf sie löschen oder umbenennen (wie bei /tmp)."""
    if not re.fullmatch(r"/[A-Za-z0-9._/@+:-]{1,300}", target) or "/../" in target or \
            target.rstrip("/") in ("", "/proc", "/sys", "/dev") or target.startswith(("/proc/", "/sys/")):
        raise Refuse("Pfad nicht zulässig: %s" % target)
    p = os.path.realpath(target)
    if not os.path.isdir(p) or os.path.islink(target):
        raise Refuse("Kein Ordner: %s" % target)
    m = stat.S_IMODE(os.stat(p).st_mode)
    if m & 0o1000:
        return "Sticky-Bit ist bereits gesetzt – nichts zu tun.", []
    if not m & 0o002:
        return "Ordner ist nicht für alle beschreibbar – nichts zu tun.", []
    changes.append({"file": p, "chmod_only": True, "mode": m})
    os.chmod(p, m | 0o1000)
    return "Sticky-Bit für %s gesetzt (%o → %o)" % (p, m, m | 0o1000), ["chmod +t " + p]


# ------------------------------------------------------------------ Runde 2 ---
def curl_get(url, limit=16384):
    """Status und Anfang des Inhalts einer Adresse (ohne Weiterleitungen, Zertifikat wird geprüft)."""
    rc, out = run(["curl", "-s", "--max-time", "20", "-r", "0-%d" % limit, "-w", "\n%{http_code}", url], 30)
    body, _, code = out.rpartition("\n")
    return (int(code) if code.isdigit() else None), body


def apache_vhosts(domain):
    """VirtualHost-Blöcke einer Domain: (Datei, erste Zeile, letzte Zeile, DocumentRoot, Port)."""
    res = []
    for f in sorted(set(os.path.realpath(x) for x in glob.glob("/etc/apache2/sites-enabled/*.conf"))):
        lines = read(f).splitlines()
        start = None
        for i, l in enumerate(lines):
            m = re.match(r"(?i)^\s*<VirtualHost\s+[^>]*:(\d+)\s*>", l)
            if m:
                start, port, names, dr = i, m.group(1), [], ""
                continue
            if start is None:
                continue
            m = re.match(r"(?i)^\s*Server(Name|Alias)\s+(.+)$", l)
            if m:
                names += [n.lower() for n in m.group(2).split()]
            m = re.match(r"(?i)^\s*DocumentRoot\s+\"?([^\"\s]+)", l)
            if m:
                dr = m.group(1)
            if re.match(r"(?i)^\s*</VirtualHost>", l):
                if domain.lower() in names:
                    res.append((f, start, i, dr, port))
                start = None
    return res


def url_path_for(domain, path):
    """Webpfad eines Ordners auf der Website (über das DocumentRoot der Domain), sonst None."""
    p = os.path.realpath(path)
    for _, _, _, dr, _ in apache_vhosts(domain):
        r = os.path.realpath(dr) if dr else ""
        if r and (p == r or p.startswith(r + "/")):
            return p[len(r):] + "/"
    return None


def apache_reload_checked():
    rc, out = run(["apache2ctl", "configtest"], 60)
    if rc != 0:
        raise Refuse("Apache meldet einen Fehler in der Konfiguration – zurückgenommen: %s" % out[-300:])
    run(["systemctl", "reload", "apache2"], 60)


def wp_owner(root):
    st = os.stat(root)
    if st.st_uid == 0:
        raise Refuse("Der WordPress-Ordner gehört root – wp-cli soll als Website-Benutzer laufen.")
    try:
        return pwd.getpwuid(st.st_uid).pw_name
    except KeyError:
        raise Refuse("Besitzer des WordPress-Ordners unbekannt")


def do_wp_update(target, fdir, changes):
    """Plugins und Themes mit Updates aus dem WordPress-Verzeichnis aktualisieren – vorher Ordner und Datenbank sichern."""
    root = wp_root_of(safe_path(target))
    wp = shutil.which("wp")
    if not wp:
        raise Refuse("wp-cli ist nicht installiert (https://wp-cli.org) – bitte im WordPress-Backend aktualisieren.")
    user = wp_owner(root)
    php = php_cli_for(user)
    home = pwd.getpwnam(user).pw_dir

    def wpc(*args, timeout=300):
        return run(["runuser", "-u", user, "--", "env", "HOME=" + home, php, wp, "--path=" + root, "--no-color"] + list(args), timeout)
    todo = {}
    for kind in ("plugin", "theme"):
        rc, out = wpc(kind, "list", "--update=available", "--field=name", "--skip-plugins", "--skip-themes", timeout=180)
        if rc != 0:
            raise Refuse("wp-cli konnte die %ss nicht auflisten: %s" % (kind, out[-300:]))
        todo[kind] = [n.strip() for n in out.splitlines() if re.fullmatch(r"[A-Za-z0-9._-]{1,100}", n.strip())]
    if not todo["plugin"] and not todo["theme"]:
        return "Alle Plugins und Themes sind aktuell (oder ihre Updates kommen nicht aus dem WordPress-Verzeichnis) – nichts zu tun.", []
    # Sicherung: Datenbank (zum Zurückspielen von Hand) und die betroffenen Ordner
    os.makedirs(fdir, mode=0o700, exist_ok=True)
    dump = os.path.join(fdir, "datenbank.sql")
    # Abzug zuerst in einen privaten Ordner des Website-Benutzers außerhalb des Webordners (dort darf er schreiben)
    tdir = tempfile.mkdtemp(prefix="ubusec-wpdb-")
    os.chown(tdir, pwd.getpwnam(user).pw_uid, -1)
    os.chmod(tdir, 0o700)
    tmpd = os.path.join(tdir, "db.sql")
    try:
        rc, out = wpc("db", "export", tmpd, "--skip-plugins", "--skip-themes", timeout=900)
        if rc != 0 or not os.path.isfile(tmpd):
            raise Refuse("Die Datenbank ließ sich nicht sichern – nichts geändert: %s" % out[-300:])
        shutil.move(tmpd, dump)
    finally:
        shutil.rmtree(tdir, ignore_errors=True)
    os.chown(dump, 0, 0)
    os.chmod(dump, 0o600)
    content = os.path.join(root, "wp-content")
    for kind in ("plugin", "theme"):
        for slug in todo[kind]:
            src = os.path.join(content, kind + "s", slug)
            if not os.path.exists(src):
                continue
            dst = os.path.join(fdir, "orig-" + kind + "s", slug)
            os.makedirs(os.path.dirname(dst), mode=0o700, exist_ok=True)
            rc, out = run(["cp", "-a", src, dst], 600)       # cp -a: Besitzer, Rechte und Zeiten bleiben erhalten
            if rc != 0:
                raise Refuse("Sicherung von %s fehlgeschlagen – nichts geändert: %s" % (src, out[-200:]))
            changes.append({"tree": src, "tree_backup": dst})
    lines = []
    for kind in ("plugin", "theme"):
        if not todo[kind]:
            continue
        rc, out = wpc(kind, "update", *todo[kind], timeout=900)
        ok = False
        for l in out.splitlines():
            l = l.strip()
            if l.startswith("|") and re.search(r"\|\s*(Updated|Error)\s*\|", l):
                lines.append(kind.capitalize() + " " + " ".join(x.strip() for x in l.strip("|").split("|")))
            elif l.startswith(("Success", "Error", "Warning")):
                lines.append(l)
                ok = ok or l.startswith("Success")
        if rc != 0 and not ok:
            raise Refuse("wp-cli meldet einen Fehler beim Aktualisieren – alte Fassungen wiederhergestellt: %s" % out[-300:])
    changes.append({"note": "db", "dump": dump})
    n = len(todo["plugin"]) + len(todo["theme"])
    return ("%d %s aktualisiert (%s). Gesichert: die alten Ordner und die Datenbank (%s)." %
            (n, "Erweiterung" if n == 1 else "Erweiterungen", ", ".join(todo["plugin"] + todo["theme"]), dump)), lines


WPINC_BLOCK = ('# ubusec: PHP-Dateien in wp-includes nicht direkt aufrufbar (WordPress-Härtungsanleitung)\n'
               '<IfModule mod_rewrite.c>\n  RewriteEngine On\n  RewriteRule ^wp-admin/includes/ - [F,L]\n'
               '  RewriteRule !^wp-includes/ - [S=3]\n  RewriteRule ^wp-includes/[^/]+\\.php$ - [F,L]\n'
               '  RewriteRule ^wp-includes/js/tinymce/langs/.+\\.php - [F,L]\n  RewriteRule ^wp-includes/theme-compat/ - [F,L]\n'
               '</IfModule>\n\n')


def do_wp_includes(target, fdir, changes):
    root = wp_root_of(safe_path(target))
    if os.path.isfile(os.path.join(root, "wp-includes", "ms-files.php")) and \
            re.search(r"define\(\s*['\"]MULTISITE['\"]\s*,\s*true", read(os.path.join(root, "wp-config.php")), re.I):
        raise Refuse("WordPress-Multisite: die Sperre kann ms-files.php blockieren – bitte von Hand entscheiden.")
    ht = os.path.join(root, ".htaccess")
    txt = read(ht)
    if "wp-includes/[^/]+" in txt:
        return "Die Sperre steht bereits in der .htaccess – nichts zu tun.", []
    backup(fdir, ht, changes)
    write_like(ht, WPINC_BLOCK + txt, ref_dir_owner=root)
    return "%s: Sperre ganz oben eingefügt (vor dem Block von WordPress)" % ht, ["+ " + l for l in WPINC_BLOCK.strip().splitlines()]


def verify_blocked(domain, rel, what):
    """Nach einer .htaccess-Sperre prüfen, ob Apache sie beachtet (AllowOverride)."""
    if not domain or rel is None:
        return ""
    time.sleep(1)
    code, body = curl_get("https://%s%s" % (domain, rel))
    if code is not None and code < 400 and what(code, body):
        raise Refuse("Apache beachtet die .htaccess in diesem Ordner nicht (AllowOverride) – zurückgenommen. "
                     "Bitte die Sperre in der Apache-Konfiguration der Domain eintragen.")
    return " Geprüft: https://%s%s antwortet jetzt mit %s." % (domain, rel, code)


DOMAIN_ARG = {"v": ""}


def do_wp_includes_checked(target, fdir, changes):
    msg, lines = do_wp_includes(target, fdir, changes)
    if changes:
        root = wp_root_of(safe_path(target))
        rel = url_path_for(DOMAIN_ARG["v"], root) if DOMAIN_ARG["v"] else None
        msg += verify_blocked(DOMAIN_ARG["v"], (rel or "/") + "wp-includes/version.php" if rel else None,
                              lambda c, b: c == 200 and "<html" not in b.lower())
    return msg, lines


NOINDEX_LINE = "# ubusec: keine Verzeichnisauflistung\nOptions -Indexes\n"


def do_no_index(target, fdir, changes):
    d = safe_path(target)
    if not os.path.isdir(d):
        raise Refuse("Kein Ordner: %s" % d)
    ht = os.path.join(d, ".htaccess")
    txt = read(ht)
    if re.search(r"(?mi)^\s*Options\s+.*-Indexes", txt):
        return "In der .htaccess steht bereits „Options -Indexes“ – nichts zu tun.", []
    backup(fdir, ht, changes)
    write_like(ht, NOINDEX_LINE + ("\n" + txt if txt else ""), ref_dir_owner=d)
    msg = "%s: „Options -Indexes“ eingetragen" % ht
    dom = DOMAIN_ARG["v"]
    rel = url_path_for(dom, d) if dom else None
    msg += verify_blocked(dom, rel, lambda c, b: "<title>Index of" in b)
    return msg, ["+ Options -Indexes"]


def do_rc_installer(target, fdir, changes):
    p = safe_path(target)
    if not p.endswith("/config/config.inc.php") or not os.path.isfile(os.path.join(os.path.dirname(os.path.dirname(p)), "program/include/iniset.php")):
        raise Refuse("Keine Roundcube-Konfiguration")
    txt = read(p)
    new = re.sub(r"(\$config\['enable_installer'\]\s*=\s*)true", r"\1false", txt)
    if new == txt:
        return "Der Installer ist in der Konfiguration bereits abgeschaltet – nichts zu tun.", []
    backup(fdir, p, changes)
    write_like(p, new)
    if shutil.which("php") and run(["php", "-l", p], 30)[0] != 0:
        raise Refuse("PHP meldet nach der Änderung einen Syntaxfehler – zurückgenommen.")
    return "%s: enable_installer = false" % p, ["$config['enable_installer'] = false;"]


def do_rc_logs(target, fdir, changes):
    d = safe_path(target)
    if not d.endswith("/logs") or not os.path.isfile(os.path.join(os.path.dirname(d), "program/include/iniset.php")):
        raise Refuse("Kein Protokollordner von Roundcube")
    ht = os.path.join(d, ".htaccess")
    txt = read(ht)
    if re.search(r"(?mi)^\s*(Require\s+all\s+denied|Deny\s+from\s+all)", txt):
        msg = "In %s ist der Zugriff schon gesperrt." % ht
    else:
        backup(fdir, ht, changes)
        write_like(ht, "# ubusec: Protokolle nicht über das Web ausliefern\nRequire all denied\n" + txt, ref_dir_owner=d)
        msg = "%s: Zugriff gesperrt" % ht
    dom = DOMAIN_ARG["v"]
    rel = url_path_for(dom, d) if dom else None
    if changes:
        msg += verify_blocked(dom, (rel + "errors.log") if rel else None, lambda c, b: c == 200 and "<html" not in b.lower())
    elif rel:
        code, _ = curl_get("https://%s%serrors.log" % (dom, rel))
        if code == 200:
            raise Refuse("Die Sperre steht schon in %s, Apache beachtet sie aber nicht (AllowOverride) – bitte in der "
                         "Apache-Konfiguration der Domain sperren." % ht)
    return msg, ["+ Require all denied"] if changes else []


APACHE_HARDEN = "/etc/apache2/conf-available/zz-ubusec-hardening.conf"


def do_apache_harden(target, fdir, changes):
    if target != "apache" or not os.path.isdir("/etc/apache2/conf-available"):
        raise Refuse("Kein Apache unter /etc/apache2")
    body = ("# ubusec: keine Versionsdetails, keine TRACE-Methode (Rückgängig über die Weboberfläche)\n"
            "ServerTokens Prod\nServerSignature Off\nTraceEnable Off\n")
    if read(APACHE_HARDEN) == body and os.path.exists("/etc/apache2/conf-enabled/zz-ubusec-hardening.conf"):
        return "Die Einstellungen sind bereits aktiv – nichts zu tun.", []
    backup(fdir, APACHE_HARDEN, changes)
    link = "/etc/apache2/conf-enabled/zz-ubusec-hardening.conf"
    changes.append({"symlink": link, "existed": os.path.lexists(link)})
    with open(APACHE_HARDEN, "w", encoding="utf-8") as f:
        f.write(body)
    os.chmod(APACHE_HARDEN, 0o644)
    if not os.path.lexists(link):
        os.symlink("../conf-available/zz-ubusec-hardening.conf", link)
    apache_reload_checked()
    return "%s angelegt und eingeschaltet (wird nach security.conf geladen und gilt damit)." % APACHE_HARDEN, \
        ["ServerTokens Prod", "ServerSignature Off", "TraceEnable Off"]


HEADERS_FILE = "/etc/apache2/ubusec-headers.conf"
HEADERS_FRAME_FILE = "/etc/apache2/ubusec-headers-frame.conf"
HEADERS_BODY = ("# ubusec: Sicherheits-Header (eingebunden in die VirtualHosts einzelner Domains)\n"
                "<IfModule mod_headers.c>\n"
                "  Header always set Strict-Transport-Security \"max-age=31536000\" \"expr=%{HTTPS} == 'on'\"\n"
                "  Header always set X-Content-Type-Options \"nosniff\"\n"
                "  Header always set Referrer-Policy \"strict-origin-when-cross-origin\"\n"
                "</IfModule>\n")
HEADERS_FRAME_BODY = ("# ubusec: Einbettung nur durch die eigene Website\n"
                      "<IfModule mod_headers.c>\n  Header always set X-Frame-Options \"SAMEORIGIN\"\n</IfModule>\n")


def do_web_headers(target, fdir, changes):
    dom = target.lower()
    if not DOMAIN_RX.fullmatch(dom):
        raise Refuse("Kein gültiger Domainname")
    if run(["apache2ctl", "-M"], 30)[1].find("headers_module") < 0:
        raise Refuse("Das Apache-Modul headers ist nicht eingeschaltet (a2enmod headers) – bitte zuerst von Hand einschalten.")
    blocks = apache_vhosts(dom)
    if not blocks:
        raise Refuse("Keine Apache-Konfiguration für %s gefunden (sites-enabled)." % dom)
    # gemeinsame Dateien für alle Domains: werden beim Zurücknehmen einer Domain nicht entfernt (andere binden sie ein)
    for f, body in ((HEADERS_FILE, HEADERS_BODY), (HEADERS_FRAME_FILE, HEADERS_FRAME_BODY)):
        if read(f) != body:
            with open(f, "w", encoding="utf-8") as fh:
                fh.write(body)
            os.chmod(f, 0o644)
    done, lines = [], []
    for f in sorted(set(b[0] for b in blocks)):
        txt = read(f).splitlines(keepends=True)
        mine = sorted([b for b in blocks if b[0] == f], key=lambda b: -b[2])
        changed = False
        for _, s, e, _, port in mine:
            block = "".join(txt[s:e + 1])
            if "ubusec-headers" in block:
                continue
            # Collabora/Office-Proxy und Seiten, die bewusst eingebettet werden: keine X-Frame-Options
            embed = re.search(r"(?i)(:9980|coolwsd|loolwsd|/cool\b|/browser\b|onlyoffice)", block)
            ins = "    Include %s\n" % HEADERS_FILE + ("" if embed else "    Include %s\n" % HEADERS_FRAME_FILE)
            txt.insert(e, "    # ubusec: Sicherheits-Header\n" + ins)
            changed = True
            lines.append("%s (Port %s): Include %s%s" % (f, port, HEADERS_FILE, "" if embed else " + X-Frame-Options"))
        if changed:
            backup(fdir, f, changes)
            write_like(f, "".join(txt))
            done.append(f)
    if not done:
        return "Die Header sind für %s bereits eingebunden – nichts zu tun." % dom, []
    apache_reload_checked()
    return ("Sicherheits-Header für %s eingebunden: HSTS (1 Jahr), nosniff, Referrer-Policy%s. Eigene Header von Anwendungen "
            "(z. B. Nextcloud) haben weiterhin Vorrang." % (dom, "" if all("X-Frame" not in l for l in lines) else ", X-Frame-Options")), lines


def do_le_renew(target, fdir, changes):
    dom = target.lower()
    if not DOMAIN_RX.fullmatch(dom):
        raise Refuse("Kein gültiger Domainname")
    if shutil.which("virtualmin"):
        rc, out = run(["virtualmin", "list-domains", "--name-only"], 60)
        if dom in out.split():
            rc, out = run(["virtualmin", "generate-letsencrypt-cert", "--domain", dom], 600)
            if rc != 0:
                raise Refuse("Virtualmin konnte kein neues Zertifikat holen: %s" % out[-400:])
            changes.append({"note": "le"})
            return "Neues Let's-Encrypt-Zertifikat für %s über Virtualmin geholt und eingebunden." % dom, out.splitlines()[-5:]
    if shutil.which("certbot") and os.path.isfile("/etc/letsencrypt/renewal/%s.conf" % dom):
        rc, out = run(["certbot", "renew", "--cert-name", dom, "--force-renewal", "--non-interactive"], 600)
        if rc != 0:
            raise Refuse("certbot konnte das Zertifikat nicht erneuern: %s" % out[-400:])
        run(["systemctl", "reload", "apache2"], 60)
        changes.append({"note": "le"})
        return "Zertifikat für %s mit certbot erneuert." % dom, out.splitlines()[-5:]
    raise Refuse("%s ist weder eine Virtualmin-Domain noch ein certbot-Zertifikat – bitte von Hand erneuern." % dom)


def do_vmin_spam(target, fdir, changes):
    dom = target.lower()
    if not DOMAIN_RX.fullmatch(dom) or not shutil.which("virtualmin"):
        raise Refuse("Nur mit Virtualmin und einem gültigen Domainnamen")
    rc, out = run(["virtualmin", "enable-feature", "--domain", dom, "--spam"], 300)
    if rc != 0:
        raise Refuse("Virtualmin: %s" % out[-300:])
    changes.append({"vmin_feature": [dom, "--spam"]})
    return "Spamfilter für %s in Virtualmin eingeschaltet." % dom, out.splitlines()[-3:]


def mysql_base():
    if run(["mysql", "-N", "-B", "-e", "SELECT 1"], 20)[0] == 0:
        return ["mysql", "-N", "-B"]
    if os.path.exists("/etc/mysql/debian.cnf") and run(["mysql", "--defaults-file=/etc/mysql/debian.cnf", "-N", "-B", "-e", "SELECT 1"], 20)[0] == 0:
        return ["mysql", "--defaults-file=/etc/mysql/debian.cnf", "-N", "-B"]
    raise Refuse("Kein Zugriff auf MySQL/MariaDB als root")


def do_mysql_clean(target, fdir, changes):
    if target != "mysql" or not shutil.which("mysql"):
        raise Refuse("MySQL/MariaDB ist nicht installiert")
    base = mysql_base()
    undo, lines = [], []
    rc, out = run(base + ["-e", "SELECT host FROM mysql.user WHERE user=''"], 30)
    hosts = [h for h in out.splitlines() if rc == 0 and re.fullmatch(r"[A-Za-z0-9.%_:-]{1,255}", h)]
    rc, tdb = run(base + ["-e", "SHOW DATABASES LIKE 'test'"], 20)
    has_test = rc == 0 and tdb.strip() == "test"
    if has_test:
        rc, n = run(base + ["-e", "SELECT COUNT(*) FROM information_schema.tables WHERE table_schema='test'"], 20)
        if rc != 0 or n.strip() != "0":
            raise Refuse("Die Datenbank „test“ enthält Tabellen – sie wird offenbar benutzt. Bitte von Hand prüfen.")
    if not hosts and not has_test:
        return "Keine anonymen Benutzer und keine Testdatenbank – nichts zu tun.", []
    for h in hosts:
        rc, cu = run(base + ["-e", "SHOW CREATE USER ''@'%s'" % h], 20)
        rc2, gr = run(base + ["-e", "SHOW GRANTS FOR ''@'%s'" % h], 20)
        if rc == 0:
            undo.append(cu.strip().rstrip(";") + ";")
        if rc2 == 0:
            undo += [g.strip().rstrip(";") + ";" for g in gr.splitlines() if g.strip().upper().startswith("GRANT")]
    if has_test:
        undo.insert(0, "CREATE DATABASE IF NOT EXISTS `test`;")
    sqlf = os.path.join(fdir, "mysql-wiederherstellen.sql")
    with open(sqlf, "w", encoding="utf-8") as f:
        f.write("\n".join(undo) + "\nFLUSH PRIVILEGES;\n")
    os.chmod(sqlf, 0o600)
    changes.append({"mysql_restore": sqlf})
    stmts = ["DROP USER IF EXISTS ''@'%s'" % h for h in hosts]
    if has_test:
        stmts += ["DROP DATABASE IF EXISTS `test`"]
    stmts += ["DELETE FROM mysql.db WHERE Db='test' OR Db='test\\\\_%'", "FLUSH PRIVILEGES"]
    rc, out = run(base + ["-e", "; ".join(stmts)], 60)
    if rc != 0:
        raise Refuse("MySQL meldet einen Fehler: %s" % out[-300:])
    lines += ["entfernt: anonymer Benutzer ''@'%s'" % h for h in hosts]
    if has_test:
        lines.append("entfernt: leere Datenbank test (und die Zugriffsrechte auf test/test_*)")
    return "MySQL/MariaDB aufgeräumt wie mit mysql_secure_installation.", lines


def do_keys_chmod(target, fdir, changes):
    p = os.path.realpath(target)
    if not re.fullmatch(r"/(root|home/[A-Za-z0-9._-]+)/\.ssh/authorized_keys[A-Za-z0-9._-]*", p) or not os.path.isfile(p):
        raise Refuse("Keine authorized_keys-Datei: %s" % target)
    old = stat.S_IMODE(os.stat(p).st_mode)
    if not old & 0o022:
        return "Die Datei ist nicht mehr für andere beschreibbar (%o) – nichts zu tun." % old, []
    changes.append({"file": p, "chmod_only": True, "mode": old})
    os.chmod(p, 0o600)
    return "Rechte von %s: %o → 600 (nur der Besitzer darf lesen und schreiben)" % (p, old), []


def do_apt_security(target, fdir, changes):
    if target != "apt":
        raise Refuse("Falsches Ziel")
    uu = shutil.which("unattended-upgrade")
    if not uu:
        raise Refuse("unattended-upgrades ist nicht installiert – bitte zuerst „Automatische Sicherheitsupdates einschalten“.")
    run(["apt-get", "update", "-q"], 300)
    rc, out = run([uu, "-v"], 1500)
    changes.append({"note": "apt"})
    inst = re.findall(r"(?m)^Packages that will be upgraded:\s*(.+)$", out)
    lines = (["installiert: " + inst[-1]] if inst else []) + [l for l in out.splitlines() if re.search(r"(?i)error|fehler|lock", l)][-5:]
    if rc != 0:
        raise Refuse("unattended-upgrade meldet einen Fehler (Protokoll: /var/log/unattended-upgrades/): %s" % out[-300:])
    return ("Sicherheitsupdates eingespielt%s. Falls ein Neustart nötig ist, meldet ubusec das beim nächsten Scan." %
            ("" if inst else " (keine ausstehenden Pakete gefunden)")), lines


def do_reboot_plan(target, fdir, changes):
    if target != "reboot":
        raise Refuse("Falsches Ziel")
    if os.path.exists("/run/systemd/shutdown/scheduled"):
        return "Es ist bereits ein Neustart geplant (abbrechen: sudo shutdown -c).", []
    rc, out = run(["shutdown", "-r", "04:30", "ubusec: geplanter Neustart nach Updates"], 30)
    if rc != 0:
        raise Refuse("shutdown: %s" % out[-200:])
    changes.append({"shutdown_planned": True})
    return "Neustart für 04:30 Uhr geplant (nächste Gelegenheit). Abbrechen: hier „Rückgängig machen“ oder sudo shutdown -c.", \
        [out] if out else []


APPORT_DEFAULT = "/etc/default/apport"


def do_apport_off(target, fdir, changes):
    if target != "apport":
        raise Refuse("Falsches Ziel")
    lines = []
    txt = read(APPORT_DEFAULT)
    if txt and not re.search(r"(?m)^enabled=0", txt):
        backup(fdir, APPORT_DEFAULT, changes)
        new = re.sub(r"(?m)^enabled=.*$", "enabled=0", txt) if re.search(r"(?m)^enabled=", txt) else txt + "enabled=0\n"
        write_like(APPORT_DEFAULT, new)
        lines.append("%s: enabled=0" % APPORT_DEFAULT)
    for svc in ("apport.service", "apport-autoreport.path", "apport-forward.socket"):
        en = run(["systemctl", "is-enabled", svc], 10)[1].strip()
        act = run(["systemctl", "is-active", svc], 10)[1].strip()
        if en in ("enabled", "static") or act == "active":
            changes.append({"svc_state_off": [svc, en, act]})
            run(["systemctl", "disable", "--now", svc], 60)
            lines.append("%s abgeschaltet" % svc)
    rc, cur = run(["sysctl", "-n", "fs.suid_dumpable"], 10)
    if rc == 0 and cur.strip() != "0":
        changes.append({"sysctl_only": {"fs.suid_dumpable": cur.strip()}})
        run(["sysctl", "-q", "-w", "fs.suid_dumpable=0"], 10)
        lines.append("fs.suid_dumpable: %s → 0" % cur.strip())
    if not lines:
        return "apport ist bereits abgeschaltet – nichts zu tun.", []
    return "apport (automatische Absturzberichte) abgeschaltet; fs.suid_dumpable bleibt jetzt auf 0.", lines


PROTO_FILE = "/etc/modprobe.d/ubusec-protokolle.conf"


def do_proto_block(target, fdir, changes):
    if target != "kernel-modules":
        raise Refuse("Falsches Ziel")
    want = []
    for p in ("dccp", "sctp", "rds", "tipc"):
        rc, out = run(["modprobe", "-n", "-v", p], 20)
        if rc == 0 and "/bin/false" not in out and "/bin/true" not in out and "builtin" not in out:
            want.append(p)
    if not want:
        return "Die Protokolle sind bereits gesperrt oder gar nicht vorhanden – nichts zu tun.", []
    loaded = [p for p in want if os.path.isdir("/sys/module/" + p)]
    backup(fdir, PROTO_FILE, changes)
    body = "# ubusec: selten genutzte Netzwerkprotokolle nicht automatisch laden (Lynis NETW-3200)\n" + \
        "".join("install %s /bin/false\nblacklist %s\n" % (p, p) for p in sorted(set(want) | set(re.findall(r"(?m)^install (\w+)", read(PROTO_FILE)))))
    with open(PROTO_FILE, "w", encoding="utf-8") as f:
        f.write(body)
    os.chmod(PROTO_FILE, 0o644)
    msg = "Gesperrt: %s (%s)." % (", ".join(want), PROTO_FILE)
    if loaded:
        msg += " Bereits geladen und erst nach dem nächsten Neustart weg: %s." % ", ".join(loaded)
    return msg, ["install %s /bin/false" % p for p in want]


ACTIONS = {"wp-chmod": do_wp_chmod, "sticky": do_sticky, "wp-fileedit": do_wp_fileedit, "wp-uploads": do_wp_uploads,
           "wp-archive-block": do_wp_archive_block,
           "wp-xmlrpc": do_wp_xmlrpc, "svc-rpcbind": do_svc_rpcbind, "sysctl": do_sysctl, "ssh-safe": do_ssh_safe,
           "ssh-root-keyonly": do_ssh_root_keyonly,
           "postfix-banner": do_postfix_banner, "postfix-greylist": do_postfix_greylist, "bind-version": do_bind_version, "php-ini": do_php_ini,
           "quarantine": do_quarantine, "wp-cron": do_wp_cron, "wp-cache": do_wp_cache, "wp-debug": do_wp_debug,
           "wp-salts": do_wp_salts, "wp-author": do_wp_author, "cfg-chmod": do_cfg_chmod, "nc-perms": do_nc_perms,
           "nc-debug": do_nc_debug, "https-redirect": do_https_redirect, "postfix-tls": do_postfix_tls,
           "postfix-rbl": do_postfix_rbl, "f2b-collabora": do_f2b_collabora, "f2b-mail": do_f2b_mail,
           "unattended": do_unattended, "freshclam": do_freshclam, "svc-restart": do_svc_restart,
           "proc-restart": do_proc_restart, "wp-update": do_wp_update, "wp-includes": do_wp_includes_checked,
           "no-index": do_no_index, "rc-installer": do_rc_installer, "rc-logs": do_rc_logs, "apache-harden": do_apache_harden,
           "web-headers": do_web_headers, "le-renew": do_le_renew, "vmin-spam": do_vmin_spam, "mysql-clean": do_mysql_clean,
           "keys-chmod": do_keys_chmod, "apt-security": do_apt_security, "reboot-plan": do_reboot_plan,
           "apport-off": do_apport_off, "proto-block": do_proto_block, "webmin-harden": do_webmin_harden}
NO_UNDO = {"svc-restart", "proc-restart", "apt-security", "le-renew"}
WEB_ACTIONS = {"wp-fileedit", "wp-uploads", "wp-archive-block", "wp-xmlrpc", "wp-chmod", "php-ini", "quarantine", "wp-cron",
               "wp-cache", "wp-debug", "wp-salts", "wp-author", "cfg-chmod", "nc-perms", "nc-debug", "https-redirect",
               "wp-update", "wp-includes", "no-index", "rc-installer", "rc-logs", "web-headers", "apache-harden"}


def save(out, doc):
    doc["time"] = int(time.time())
    tmp = out + ".tmp"
    with open(tmp, "w", encoding="utf-8") as f:
        json.dump(doc, f, ensure_ascii=False)
    os.replace(tmp, out)


def main():
    if len(sys.argv) < 5:
        sys.exit(2)
    op, kind, target, out = sys.argv[1:5]
    domain = sys.argv[5] if len(sys.argv) > 5 and DOMAIN_RX.match(sys.argv[5]) else ""
    if kind not in ACTIONS or op not in ("apply", "undo"):
        sys.exit(2)
    fid = os.path.basename(out)[:-5]
    fdir = os.path.join(BASE, fid)
    if op == "undo" and not os.path.isdir(fdir) and os.path.isfile(os.path.join(LEGACY_BASE, fid, "meta.json")):
        fdir = os.path.join(LEGACY_BASE, fid)          # Sicherung aus einer Version vor dem Sicherungsordner
    os.makedirs(BASE, mode=0o700, exist_ok=True)
    os.makedirs(fdir, mode=0o700, exist_ok=True)
    meta_p = os.path.join(fdir, "meta.json")

    DOMAIN_ARG["v"] = domain
    if op == "undo" and kind in NO_UNDO:
        save(out, {"kind": kind, "status": "nothing", "message": "Das lässt sich nicht zurücknehmen.", "lines": []})
        return
    if op == "undo":
        try:
            meta = json.load(open(meta_p))
        except (OSError, ValueError):
            save(out, {"kind": kind, "status": "failed", "message": "Keine Sicherung gefunden – Rückgängig nicht möglich."})
            return
        try:
            if kind == "svc-rpcbind":
                run(["systemctl", "enable", "--now", "rpcbind.socket", "rpcbind.service"], 60)
            else:
                restore(meta["changes"])
                reload_after(kind)
            save(out, {"kind": kind, "status": "undone", "message": "Änderung zurückgenommen – der vorherige Zustand ist wiederhergestellt.",
                       "lines": []})
        except OSError as e:
            save(out, {"kind": kind, "status": "failed", "message": "Rückgängig fehlgeschlagen: %s" % e})
        return

    changes = []
    before = http_status(domain) if kind in WEB_ACTIONS else None
    try:
        msg, lines = ACTIONS[kind](target, fdir, changes)
    except Refuse as e:
        restore(changes)
        reload_after(kind)
        save(out, {"kind": kind, "status": "refused", "message": str(e), "lines": []})
        return
    except OSError as e:
        restore(changes)
        reload_after(kind)
        save(out, {"kind": kind, "status": "failed", "message": "Fehler: %s – nichts geändert." % e, "lines": []})
        return
    if not changes:
        save(out, {"kind": kind, "status": "nothing", "message": msg, "lines": []})
        return
    json.dump({"kind": kind, "target": target, "changes": changes}, open(meta_p, "w"))
    os.chmod(meta_p, 0o600)
    doc = {"kind": kind, "status": "applied", "message": msg, "lines": lines, "noundo": kind in NO_UNDO}
    if kind in WEB_ACTIONS and domain:
        time.sleep(1)
        after = http_status(domain)
        doc["health"] = {"before": before, "after": after, "domain": domain}
        if after is not None and after >= 500 and (before is None or before < 500):
            restore(changes)
            reload_after(kind)
            doc.update(status="rolledback", message="Die Website %s antwortete danach mit Fehler %s – Änderung sofort "
                                                    "zurückgenommen. Bitte von Hand prüfen." % (domain, after))
    save(out, doc)


if __name__ == "__main__":
    main()
