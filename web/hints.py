"""Verbesserungshinweise zu den Meldungen von ubusec.

Jeder Eintrag: (Regex auf "modul|meldung", Hinweis). Der erste Treffer gewinnt.
Ein Hinweis hat:
  why    – warum das wichtig ist (ein, zwei Sätze, verständlich ohne Fachwissen)
  steps  – konkrete Schritte; Einträge, die mit "$ " beginnen, sind Befehle
  effort – grobe Einschätzung: "5 Min", "15 Min", "1 Std", "prüfen"
  alarm  – True, wenn ein Einbruch möglich ist (zeigt die Notfall-Hinweise)
"""
import re

INCIDENT = [
    "Nicht nur das Symptom löschen: Ein Angreifer hinterlässt meist mehrere Hintertüren.",
    "Beweise sichern, bevor du etwas änderst (z. B. Provider-Snapshot des Servers anlegen).",
    "Bei bestätigtem Einbruch: Server aus sauberer Quelle neu aufsetzen, Daten aus Backups vor dem Einbruch zurückspielen.",
    "Alle Passwörter, SSH-Schlüssel, API-Tokens und Datenbank-Zugänge dieses Servers wechseln.",
]

_H = [
    # ------------------------------------------------------------- updates ---
    (r"^updates\|\d+ Sicherheitsupdates", dict(
        why="Für diese Pakete gibt es bereits Korrekturen bekannter Sicherheitslücken. Bis sie installiert sind, "
            "ist der Server über öffentlich dokumentierte Wege angreifbar.",
        steps=["$ sudo apt update && sudo apt upgrade",
               "Anschließend prüfen, ob ein Neustart nötig ist (erscheint sonst beim nächsten Scan)."],
        effort="5 Min")),
    (r"^updates\|\d+ weitere Paket-Updates", dict(
        why="Keine Sicherheitskorrekturen, aber Fehlerbehebungen. Regelmäßig mit einspielen hält den Abstand zu "
            "künftigen Sicherheitsupdates klein.",
        steps=["$ sudo apt update && sudo apt upgrade"], effort="5 Min")),
    (r"^updates\|Zurückgehaltene Pakete", dict(
        why="Pakete auf „hold“ bekommen auch keine Sicherheitsupdates mehr.",
        steps=["Prüfen, ob das Zurückhalten noch nötig ist.", "$ sudo apt-mark unhold <paket>"], effort="prüfen")),
    (r"^updates\|Neustart erforderlich", dict(
        why="Einige Updates (Kernel, Systembibliotheken) wirken erst nach einem Neustart. Bis dahin läuft der alte, "
            "verwundbare Code weiter.",
        steps=["Zu einer ruhigen Zeit neu starten:", "$ sudo reboot"], effort="5 Min")),
    (r"^updates\|Laufender Kernel ist veraltet", dict(
        why="Der Kernel mit den Sicherheitskorrekturen ist installiert, aber noch nicht aktiv.",
        steps=["$ sudo reboot", "Tipp: Ubuntu Pro bietet Livepatch, das Kernel-Korrekturen ohne Neustart einspielt."],
        effort="5 Min")),
    (r"^updates\|\d+ Dienste laufen noch mit alten", dict(
        why="Diese Dienste haben die alten Bibliotheken noch im Speicher. Eine geschlossene Lücke bleibt in ihnen offen, "
            "bis sie neu gestartet werden.",
        steps=["$ sudo needrestart -r a", "Oder gezielt: sudo systemctl restart <dienst>"], effort="5 Min")),
    (r"^updates\|Automatische Sicherheitsupdates", dict(
        why="Ohne automatische Updates hängt die Sicherheit davon ab, dass jemand täglich daran denkt. Kritische Lücken "
            "werden oft innerhalb von Stunden nach Bekanntwerden ausgenutzt.",
        steps=["$ sudo apt install unattended-upgrades",
               "$ sudo dpkg-reconfigure -plow unattended-upgrades",
               "Optional automatischer Neustart nachts: in /etc/apt/apt.conf.d/50unattended-upgrades "
               "Unattended-Upgrade::Automatic-Reboot \"true\"; und Automatic-Reboot-Time \"03:30\"; setzen."],
        effort="15 Min")),
    (r"^updates\|Ubuntu .* erhält keine Sicherheitsupdates", dict(
        why="Für diese Ubuntu-Version werden keine Lücken mehr geschlossen. Jede neu bekannte Schwachstelle bleibt offen.",
        steps=["Backup anlegen.", "$ sudo do-release-upgrade",
               "Oder Ubuntu Pro (ESM) aktivieren: sudo pro attach <token>"], effort="1 Std")),
    (r"^updates\|Ubuntu .* aus dem Standard-Support", dict(
        why="Sicherheitsupdates gibt es nur noch mit Ubuntu Pro (für bis zu 5 Rechner kostenlos).",
        steps=["Token holen: https://ubuntu.com/pro", "$ sudo pro attach <token>",
               "Langfristig auf die nächste LTS-Version wechseln: sudo do-release-upgrade"], effort="15 Min")),
    (r"^updates\|apt-get update fehlgeschlagen", dict(
        why="Ohne aktuelle Paketlisten kann ubusec ausstehende Updates nicht zuverlässig erkennen.",
        steps=["$ sudo apt update", "Fehlermeldungen (Quellen, Schlüssel, DNS) beheben."], effort="15 Min")),

    # ----------------------------------------------------------------- cve ---
    (r"^cve\|\d+ Sicherheitsmeldungen \(USN\) der Stufe (Critical|High)", dict(
        why="Für installierte Pakete sind schwere Sicherheitslücken mit verfügbarem Fix bekannt. Genau nach solchen "
            "Lücken suchen automatisierte Angriffe.",
        steps=["$ sudo apt update && sudo apt upgrade",
               "Einzelne Meldung gezielt beheben: sudo pro fix USN-xxxx-x",
               "Bleibt die Meldung nach dem Upgrade bestehen, liegt der Fix in ESM: sudo pro attach <token>"],
        effort="15 Min")),
    (r"^cve\|\d+ Sicherheitsmeldungen \(USN\) der Stufe", dict(
        why="Eine USN (Ubuntu Security Notice) ist eine Sicherheitsmeldung von Ubuntu: Für ein installiertes Paket ist eine "
            "Lücke bekannt und ein Update verfügbar. Der Titel nennt das Paket („GCC vulnerability“ = Lücke im Compiler GCC); "
            "dahinter steht kurz, wofür das Paket da ist. Ein Klick auf die USN-Nummer öffnet die Beschreibung bei Ubuntu. "
            "Stufe Medium/Low heißt: schwer auszunutzen oder für Server wenig relevant – trotzdem einspielen.",
        steps=["$ sudo apt update && sudo apt upgrade",
               "Was eine Meldung betrifft und ob sie behoben ist: sudo pro fix USN-xxxx-x (Nummer aus der Liste)",
               "Bleibt die Meldung nach dem Upgrade bestehen, liegt der Fix in ESM (Ubuntu Pro) – siehe die Meldung dazu.",
               "Kernel- und glibc-Updates wirken erst nach einem Neustart bzw. Neustart der Dienste."],
        effort="5 Min")),
    (r"^cve\|\d+ Pakete erhalten Sicherheitskorrekturen nur mit Ubuntu Pro", dict(
        why="Diese Pakete stammen meist aus „universe“ (z. B. FFmpeg, ImageMagick, 7-Zip). Ubuntu selbst liefert dafür keine "
            "Korrekturen; Canonical stellt sie nur über Ubuntu Pro (ESM) bereit. Ohne Pro bleiben die Lücken offen.",
        steps=["Weg 1 – Ubuntu Pro: für den persönlichen, nicht-kommerziellen Einsatz kostenlos (bis 5 Rechner). "
               "Token auf https://ubuntu.com/pro holen, dann:",
               "$ sudo pro attach <token>",
               "$ sudo apt update && sudo apt upgrade",
               "Weg 2 – ohne Pro: nicht benötigte Pakete entfernen. Vorher prüfen, was mit entfernt würde:",
               "$ sudo apt purge --simulate <paket>",
               "Typisch verzichtbar auf Webservern: ffmpeg (nur für Video-Vorschauen in Nextcloud), 7zip/p7zip, zvbi, "
               "libcjson (meist Teil von ffmpeg). ImageMagick nutzen WordPress und Nextcloud für Bildvorschauen – "
               "dort lieber PHP-GD verwenden (php-gd) und Imagick nur entfernen, wenn Vorschauen weiter funktionieren.",
               "$ sudo apt autoremove",
               "Weg 3 – Risiko eingrenzen: Die meisten dieser Lücken greifen nur, wenn ein Angreifer eine präparierte Datei "
               "verarbeiten lässt (Video, Bild, Archiv). Uploads von Fremden einschränken senkt das Risiko."],
        effort="15 Min")),
    (r"^cve\|\d+ Sicherheitsmeldungen", dict(
        why="Für installierte Pakete sind Sicherheitslücken mit verfügbarem Fix bekannt.",
        steps=["$ sudo apt update && sudo apt upgrade",
               "Bleibt die Meldung bestehen, liegt der Fix nur in Ubuntu Pro (ESM) – welche Pakete das sind und was ohne Pro "
               "möglich ist, steht im Befund „… Pakete erhalten Sicherheitskorrekturen nur mit Ubuntu Pro“."],
        effort="15 Min")),
    (r"^cve\|Ubuntu-OVAL-Daten konnten nicht", dict(
        why="Ohne die Schwachstellendaten von Canonical findet die CVE-Prüfung nichts.",
        steps=["Prüfen, ob der Server security-metadata.canonical.com per HTTPS erreicht.",
               "$ curl -I https://security-metadata.canonical.com/oval/"], effort="15 Min")),

    # -------------------------------------------------------------- config ---
    (r"^config\|Lynis-Warnung: Found BIND version", dict(
        why="Der DNS-Server BIND verrät auf Anfrage seine genaue Version. Das hilft Angreifern, passende Lücken zu finden.",
        steps=["In /etc/bind/named.conf.options im Abschnitt options { … } ergänzen: version \"none\";",
               "$ sudo named-checkconf && sudo systemctl reload named",
               "Braucht der Server keinen eigenen DNS-Dienst (Domains liegen beim Provider), BIND ganz abschalten: "
               "sudo systemctl disable --now named"], effort="5 Min")),
    (r"^config\|Lynis-Warnung: Found some information disclosure in SMTP banner", dict(
        why="Der Mailserver nennt bei jeder Verbindung Betriebssystem bzw. Software (z. B. „Postfix (Ubuntu)“).",
        steps=["$ sudo postconf -e 'smtpd_banner = $myhostname ESMTP'",
               "$ sudo postconf -e 'disable_vrfy_command = yes'",
               "$ sudo systemctl reload postfix"], effort="5 Min")),
    (r"^config\|Lynis-Warnung", dict(
        why="Lynis stuft diesen Punkt als Warnung ein, also als konkretes Sicherheitsproblem, nicht nur als Empfehlung.",
        steps=["Details und Lösungsvorschlag anzeigen:", "$ sudo lynis show details <TEST-ID>"], effort="prüfen")),
    (r"^config\|Lynis-Härtungsindex", dict(
        why="Der Index fasst zusammen, wie viele empfohlene Härtungsmaßnahmen umgesetzt sind. Jeder Vorschlag ist ein "
            "kleiner Baustein; ab etwa 75 gilt ein Server als ordentlich gehärtet.",
        steps=["Vorschläge der Reihe nach durchgehen (Liste unten auf der Seite „Empfehlungen“).",
               "$ sudo lynis show details <TEST-ID>"], effort="1 Std")),
    (r"^config\|Mehrere Benutzerkonten mit derselben UID", dict(
        why="Konten mit derselben Benutzernummer (UID) sind für Linux dieselbe Person: gleiche Rechte, gleiche Dateien. "
            "Bei Virtualmin ist das für Webzugänge einer Domain normal – diese erkennt ubusec und meldet sie nicht. "
            "Die hier genannten passen nicht in dieses Muster: ein zweites Konto mit eigener Shell oder außerhalb des "
            "Heimatordners. Angreifer legen so manchmal unauffällig ein Zweitkonto an – besonders verdächtig bei UID 0 (root).",
        steps=["Für jede genannte UID ansehen, wer dazugehört (UID einsetzen):",
               "$ awk -F: '$3==1003 {print $1, $6, $7}' /etc/passwd",
               "Kennst du jedes Konto und ist es gewollt: Meldung ausblenden.",
               "Unbekanntes Konto: nicht löschen, sondern erst sperren und prüfen, seit wann es existiert:",
               "$ sudo usermod -L -s /usr/sbin/nologin KONTONAME",
               "$ sudo grep -n KONTONAME /var/log/auth.log*",
               "Bei einem unbekannten Konto mit UID 0 den Server als kompromittiert behandeln."], effort="15 Min")),
    (r"^config\|SSH: Root-Login mit Passwort", dict(
        why="Root ist der erste Benutzername, den Angreifer ausprobieren – jeder Server im Internet bekommt täglich "
            "tausende Rateversuche. Mit Passwort-Login genügt ein erratenes Passwort für die volle Kontrolle. Mit "
            "SSH-Schlüssel laufen diese Versuche ins Leere. Die Einrichtung dauert pro Gerät etwa 5 Minuten; jedes "
            "Gerät (PC, Mac, iPad, WebSSH) bekommt einfach seinen eigenen Schlüssel.",
        steps=["Seite „SSH-Schlüssel“ öffnen (Knopf unten) – dort steht die Anleitung für Windows, Mac, Linux und WebSSH.",
               "Auf jedem Gerät einen Schlüssel erzeugen und den öffentlichen Teil dort eintragen.",
               "Von jedem Gerät aus einmal per Schlüssel anmelden – ubusec zeigt, welcher Schlüssel benutzt wurde.",
               "Dann „Jetzt umstellen“: Root nur noch mit Schlüssel (das Passwort bleibt für Webmin/Konsole gültig).",
               "Anleitung auch auf der Kommandozeile:", "$ ubusec --ssh-help"], effort="30 Min",
        link="/ssh", link_label="Anleitung und Schlüssel verwalten")),
    (r"^config\|SSH: Passwort-Anmeldung aktiv", dict(
        why="Jeder Server im Internet bekommt täglich tausende Passwort-Rateversuche. Mit Schlüssel-Anmeldung laufen "
            "diese ins Leere.",
        steps=["SSH-Schlüssel für alle Benutzer einrichten und testen (ssh-copy-id).",
               "In /etc/ssh/sshd_config.d/99-hardening.conf: PasswordAuthentication no und KbdInteractiveAuthentication no",
               "$ sudo sshd -t && sudo systemctl reload ssh",
               "Virtualmin: SFTP-Benutzer mit Passwort brauchen ggf. einen Match-Block als Ausnahme."], effort="15 Min",
        link="/ssh", link_label="Anleitung SSH-Schlüssel")),
    (r"^config\|SSH: Passwort-Anmeldung für andere Benutzer", dict(
        why="Das Wichtigste ist erledigt: root – der Name, den Angreifer immer zuerst probieren – kommt nur noch mit "
            "Schlüssel herein. Die anderen genannten Benutzer (bei Virtualmin meist die Domain-Besitzer für SFTP) "
            "können sich weiter mit Passwort anmelden. Das ist ein kleines Restrisiko: Ein erratenes Passwort öffnet "
            "dann den Webordner dieser Domain, nicht den ganzen Server.",
        steps=["Wenn das so gewollt ist: Meldung ausblenden – starke Passwörter und fail2ban genügen dann.",
               "Benutzer, die gar kein SSH/SFTP brauchen: in Virtualmin bei diesem Benutzer eine Anmeldeart ohne "
               "SSH-Shell wählen (z. B. nur E-Mail) – dann entfällt auch der Passwort-Zugang per SSH.",
               "Wer SFTP nutzt, kann ebenfalls einen Schlüssel bekommen (ssh-copy-id benutzer@server) – erst wenn das "
               "für alle klappt, PasswordAuthentication no setzen:",
               "$ echo 'PasswordAuthentication no' | sudo tee /etc/ssh/sshd_config.d/01-ubusec-nopw.conf",
               "$ sudo sshd -t && sudo systemctl reload ssh"], effort="5 Min (ausblenden) bis 1 Std.",
        link="/ssh", link_label="Anleitung SSH-Schlüssel")),
    (r"^config\|SSH: Leere Passwörter", dict(
        why="Konten ohne Passwort wären per SSH ohne jede Hürde zugänglich.",
        steps=["In der SSH-Konfiguration: PermitEmptyPasswords no", "$ sudo sshd -t && sudo systemctl reload ssh"],
        effort="5 Min")),
    (r"^config\|SSH: X11Forwarding", dict(
        why="Auf Servern ohne grafische Oberfläche unnötig; jede unnötige Funktion ist zusätzliche Angriffsfläche.",
        steps=["In der SSH-Konfiguration: X11Forwarding no", "$ sudo systemctl reload ssh"], effort="5 Min")),
    (r"^config\|SSH: MaxAuthTries", dict(
        why="Weniger Versuche pro Verbindung bremsen Rateangriffe.",
        steps=["In der SSH-Konfiguration: MaxAuthTries 4", "$ sudo systemctl reload ssh"], effort="5 Min")),
    (r"^config\|\d+ Kernel-Parameter", dict(
        why="Diese Kernel-Einstellungen erschweren das Ausnutzen von Lücken und bestimmte Netzwerkangriffe.",
        steps=["Werte aus der Liste in /etc/sysctl.d/99-ubusec.conf eintragen, z. B. fs.protected_symlinks = 1",
               "$ sudo sysctl --system",
               "Vorsicht bei Servern mit Docker/VPN: ip_forward und Redirect-Werte können dort nötig sein."],
        effort="15 Min")),
    (r"^config\|Selten genutzte Netzwerkprotokolle nicht gesperrt", dict(
        why="DCCP, SCTP, RDS und TIPC braucht ein Webserver praktisch nie. Der Kernel lädt ihre Module aber automatisch, "
            "sobald ein Programm sie anfordert – auch ein Angreifer ohne root-Rechte. In diesen Modulen gab es wiederholt "
            "Lücken, über die sich Rechte ausweiten ließen.",
        steps=["Mit dem Knopf oder von Hand in /etc/modprobe.d/ubusec-protokolle.conf je Protokoll: install dccp /bin/false",
               "Bereits geladene Module verschwinden erst nach dem nächsten Neustart.",
               "SCTP nur auslassen, wenn eine Telefonanlage (Asterisk) oder WebRTC-Server es nutzt."],
        effort="5 Min")),
    (r"^config\|Absturzberichte \(apport\) aktiv", dict(
        why="apport sammelt Speicherabbilder abgestürzter Programme – auf einem Server unnötig, und die Abbilder können "
            "Passwörter oder Sitzungsdaten enthalten. Außerdem setzt apport beim Start fs.suid_dumpable auf 2; deshalb "
            "meldet ubusec diesen Wert manchmal, obwohl er in /etc/sysctl.d auf 0 steht.",
        steps=["Mit dem Knopf oder von Hand: in /etc/default/apport enabled=0",
               "$ sudo systemctl disable --now apport.service",
               "$ sudo sysctl -w fs.suid_dumpable=0"],
        effort="5 Min")),
    (r"^config\|Redis ohne Passwort", dict(
        why="Redis dient Nextcloud und WordPress als schneller Zwischenspeicher. Ohne Passwort kann jedes Programm, das den "
            "Port erreicht – auf einem Server mit mehreren Websites also jede Website –, die Daten lesen, ändern oder "
            "löschen und darüber z. B. Sitzungen übernehmen. Ist Redis von außen erreichbar, ist das ein bekannter Weg "
            "für Einbrüche.",
        steps=["Passwort setzen: in /etc/redis/redis.conf requirepass <langes-zufallspasswort>",
               "$ sudo systemctl restart redis-server",
               "Danach das Passwort in jeder Anwendung eintragen, die Redis nutzt – z. B. Nextcloud config.php: "
               "'redis' => ['host' => 'localhost', 'port' => 6379, 'password' => '…']",
               "Alternative ohne Passwort: nur Unix-Socket (port 0, unixsocket /run/redis/redis-server.sock, "
               "unixsocketperm 770) und die Website-Benutzer in die Gruppe redis aufnehmen.",
               "Erreichbar von außen: bind 127.0.0.1 -::1 und protected-mode yes setzen."],
        effort="20 Min")),
    (r"^config\|Arbeitsspeicher knapp", dict(
        why="Ist der Swap stark belegt, reicht der Arbeitsspeicher im Alltag nicht. Programme werden langsam, und bei "
            "Lastspitzen beendet der Kernel Prozesse zwangsweise (OOM) – Websites, Datenbank oder ein laufender Scan.",
        steps=["Größte Verbraucher ansehen: ps -eo comm,rss --sort=-rss | head",
               "Häufige Ursachen: zu viele PHP-FPM-Prozesse (pm.max_children), großer MySQL-Puffer (innodb_buffer_pool_size), "
               "Nextcloud-Hintergrundjobs.",
               "Virenscan entlasten: Läuft der ClamAV-Dienst (clamav-daemon), prüft ubusec automatisch über ihn; sonst "
               "Einstellungen → Scan-Einstellungen → weniger parallele Prüfungen.",
               "Dauerhaft knapp: Arbeitsspeicher beim Provider aufstocken."], effort="prüfen")),
    (r"^malware\|ClamAV-Dienst während des Virenscans nicht erreichbar", dict(
        why="ubusec prüft über den laufenden ClamAV-Dienst. Er hat während des Scans nicht mehr geantwortet – die "
            "restlichen Dateien wurden mit clamscan geprüft, der Scan ist also vollständig. Fällt der Dienst aus, "
            "prüfen aber auch Mailfilter und Nextcloud „Antivirus for files“ nichts mehr.",
        steps=["$ systemctl status clamav-daemon --no-pager",
               "$ journalctl -u clamav-daemon -n 50 --no-pager",
               "Häufige Ursache: der Dienst wurde wegen Speichermangel beendet (im Journal „oom-kill“) oder beim "
               "Signatur-Update neu gestartet.",
               "Dauerhaft ohne Dienst prüfen: Einstellungen → Scan-Einstellungen → Virenscanner „Immer eigene clamscan-Prozesse“"],
        effort="10 Min")),
    (r"^config\|Swap wird früh genutzt", dict(
        why="Mit dem Standardwert lagert Linux schon früh Daten in den Swap aus. Auf Servern mit Datenbanken soll der Swap "
            "nur ein Notpolster sein.",
        steps=["$ echo 'vm.swappiness=10' | sudo tee /etc/sysctl.d/99-swap.conf && sudo sysctl --system"], effort="5 Min")),
    (r"^config\|Weitere Konten mit UID 0", dict(
        why="Jedes Konto mit UID 0 hat volle Root-Rechte. Zusätzliche UID-0-Konten sind ein klassisches Zeichen für "
            "eine versteckte Hintertür.",
        steps=["$ sudo grep ':0:' /etc/passwd", "Herkunft klären; unbekannte Konten sperren: sudo usermod -L <name>"],
        effort="prüfen", alarm=True)),
    (r"^config\|Konten ohne Passwort", dict(
        why="Ein Konto ohne Passwort kann je nach Dienst ohne Anmeldung genutzt werden.",
        steps=["Konto sperren oder Passwort setzen:", "$ sudo passwd -l <name>"], effort="5 Min")),
    (r"^config\|sudo ohne Passwort", dict(
        why="Wer das Benutzerkonto übernimmt, wird mit NOPASSWD sofort root, ohne weitere Hürde. Auf Cloud-Servern legt "
            "die Erstinstallation das oft für den Standardbenutzer „ubuntu“ an (Datei 90-cloud-init-users) – auch wenn "
            "du dieses Konto nie benutzt.",
        steps=["Erst klären, ob jemand das Konto benutzt (letzte Anmeldungen):",
               "$ last -n 5 BENUTZER; sudo ls -la /home/BENUTZER/.ssh/",
               "Wird es nicht gebraucht: Konto sperren und die sudo-Regel entfernen (nicht das Konto, mit dem du gerade "
               "arbeitest!):",
               "$ sudo usermod -L -s /usr/sbin/nologin BENUTZER",
               "$ sudo rm /etc/sudoers.d/90-cloud-init-users",
               "Wird es gebraucht: NOPASSWD entfernen (dann fragt sudo nach dem Passwort des Kontos):",
               "$ sudo visudo -f /etc/sudoers.d/DATEI"], effort="10 Min")),
    (r"^config\|AppArmor ist nicht aktiv", dict(
        why="AppArmor sperrt Dienste in ihre vorgesehenen Bereiche. Ohne es kann ein übernommener Dienst mehr anrichten.",
        steps=["$ sudo systemctl enable --now apparmor", "$ sudo aa-status"], effort="5 Min")),
    (r"^config\|Kein Brute-Force-Schutz", dict(
        why="fail2ban sperrt IP-Adressen, die wiederholt falsche Passwörter probieren (SSH, Mail, Webmin, WordPress-Login).",
        steps=["$ sudo apt install fail2ban",
               "/etc/fail2ban/jail.local anlegen mit [sshd] enabled = true",
               "$ sudo systemctl enable --now fail2ban",
               "Virtualmin bringt unter „Webmin → Networking → Fail2Ban“ eine Oberfläche dafür mit."], effort="15 Min")),
    (r"^config\|\d+ fehlgeschlagene SSH-Anmeldungen", dict(
        why="Zeigt, wie stark der Server angegriffen wird. Mit Schlüssel-Login und fail2ban ist das unkritisch.",
        steps=["Kein Handlungsbedarf, solange Passwort-Login aus ist bzw. fail2ban läuft."], effort="—")),

    # --------------------------------------------------------------- perms ---
    (r"^perms\|Unsichere Rechte .* auf /etc/(shadow|gshadow)", dict(
        why="Diese Datei enthält die Passwort-Hashes. Lesbar für alle heißt: jeder Benutzer kann sie offline knacken.",
        steps=["$ sudo chown root:shadow /etc/shadow /etc/gshadow", "$ sudo chmod 640 /etc/shadow /etc/gshadow"],
        effort="5 Min")),
    (r"^perms\|Unsichere Rechte", dict(
        why="Wer diese Datei verändern kann, kann sich Root-Rechte verschaffen oder die Anmeldung manipulieren.",
        steps=["Schreibrechte für Gruppe/Andere entfernen:", "$ sudo chmod go-w <datei>",
               "Für SSH-Hostschlüssel: sudo chmod 600 /etc/ssh/ssh_host_*_key"], effort="5 Min")),
    (r"^perms\|.* gehört nicht root", dict(
        why="Systemdateien müssen root gehören, sonst kann ihr Besitzer das System manipulieren.",
        steps=["$ sudo chown root:root <datei>"], effort="5 Min")),
    (r"^perms\|\d+ Dateien für alle beschreibbar", dict(
        why="Jeder Benutzer und jeder übernommene Dienst (z. B. eine gehackte Website) kann diese Dateien verändern.",
        steps=["$ sudo chmod o-w <datei>",
               "Bei Websites: Dateien 644, Ordner 755 – nie 777.",
               "Alle auf einmal (nach Prüfung der Liste): xargs -a <liste> -d '\\n' sudo chmod o-w"], effort="15 Min")),
    (r"^perms\|\d+ Verzeichnisse für alle beschreibbar", dict(
        why="In solchen Ordnern kann jeder Dateien anderer löschen oder austauschen.",
        steps=["Schreibrecht entziehen: sudo chmod o-w <ordner>",
               "Oder, falls gemeinsam genutzt (wie /tmp): sudo chmod +t <ordner>",
               "Virtualmin legt /var/fcgiwrap (Sockets für CGI-Skripte der Domains) für alle beschreibbar an – dort reicht "
               "das Sticky-Bit: sudo chmod +t /var/fcgiwrap"], effort="5 Min")),
    (r"^perms\|\d+ Dateien ohne gültigen Besitzer", dict(
        why="Meist Reste gelöschter Benutzer. Ein neu angelegter Benutzer mit derselben ID würde sie automatisch besitzen.",
        steps=["Liste prüfen; nicht mehr benötigte Dateien löschen, sonst: sudo chown root:root <datei>"],
        effort="15 Min")),
    (r"^perms\|\d+ SUID/SGID-Programme gehören zu keinem Paket", dict(
        why="SUID-Programme laufen mit den Rechten ihres Besitzers, oft root. Eines, das zu keinem Paket gehört, "
            "ist ein typisches Versteck für eine Root-Hintertür.",
        steps=["$ ls -l <datei> && sha256sum <datei>",
               "Herkunft klären (selbst installierte Software unter /usr/local oder /opt ist möglich).",
               "Unbekannt? SUID-Bit entfernen und Datei sichern: sudo chmod u-s,g-s <datei>"],
        effort="prüfen", alarm=True)),
    (r"^perms\|Home-Verzeichnisse für andere", dict(
        why="Andere Benutzer können Dateien in diesen Home-Verzeichnissen lesen.",
        steps=["$ sudo chmod 750 /home/<name>",
               "Virtualmin: Webserver-Zugriff läuft über die Gruppe – vorher prüfen, ob die Websites danach laufen."],
        effort="15 Min")),
    (r"^perms\|authorized_keys für andere beschreibbar", dict(
        why="Wer diese Datei beschreiben kann, kann einen eigenen Schlüssel eintragen und sich als dieser Benutzer anmelden.",
        steps=["$ chmod 600 <datei> && chmod 700 $(dirname <datei>)"], effort="5 Min")),

    # ------------------------------------------------------------ firewall ---
    (r"^firewall\|Keine aktive Firewall", dict(
        why="Ohne Firewall ist jeder Dienst, der auf einem Netzwerk-Port lauscht, aus dem Internet erreichbar – auch "
            "solche, die nur intern gedacht sind (Datenbanken, Caches).",
        steps=["Zuerst SSH erlauben, sonst sperrst du dich aus:", "$ sudo ufw allow OpenSSH",
               "$ sudo ufw allow 80,443/tcp",
               "Mailserver: sudo ufw allow 25,465,587,993/tcp",
               "$ sudo ufw default deny incoming && sudo ufw enable",
               "Virtualmin hat alternativ ein eigenes Firewall-Modul (Webmin → Networking)."], effort="15 Min")),
    (r"^firewall\|ufw: Eingehender Verkehr ist standardmäßig erlaubt", dict(
        why="Die Firewall ist an, lässt aber alles durch, was nicht ausdrücklich verboten ist.",
        steps=["Benötigte Ports erlauben (mindestens SSH), dann:", "$ sudo ufw default deny incoming"],
        effort="15 Min")),
    (r"^firewall\|IPv6 wird nicht gefiltert", dict(
        why="Die Firewall-Regeln gelten nur für IPv4. Über die IPv6-Adresse des Servers ist jeder Dienst ohne Filter "
            "erreichbar – auch die, die für IPv4 gesperrt sind (z. B. Webmin). Typisch bei Webmins „Linux Firewall“: "
            "Für IPv6 gibt es ein eigenes Modul „Linux IPv6 Firewall“. Mit dem AAAA-Eintrag im DNS ist die Adresse öffentlich.",
        steps=["ufw: in /etc/default/ufw IPV6=yes setzen, dann sudo ufw disable && sudo ufw enable – fertig.",
               "Sonst Webmin → Networking → Linux IPv6 Firewall dieselben Freigaben wie für IPv4 anlegen, dazu "
               "„ICMPv6 erlauben“ (ohne ICMPv6 funktioniert IPv6 nicht) und „Activate at boot“.",
               "Oder per Befehl (gibt nur SSH, HTTP und HTTPS frei – weitere Ports in --dports ergänzen):",
               "$ sudo ip6tables-save | sudo tee /root/ip6tables-vorher.txt >/dev/null",
               "$ sudo ip6tables -F INPUT && sudo ip6tables -A INPUT -i lo -j ACCEPT && sudo ip6tables -A INPUT -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT && sudo ip6tables -A INPUT -p ipv6-icmp -j ACCEPT && sudo ip6tables -A INPUT -p tcp -m multiport --dports 22,80,443 -j ACCEPT && sudo ip6tables -P INPUT DROP",
               "Dauerhaft speichern: sudo apt install iptables-persistent && sudo netfilter-persistent save",
               "Zurück: sudo ip6tables -P INPUT ACCEPT && sudo ip6tables -F INPUT"],
        effort="15 Min")),
    (r"^firewall\|Riskante Dienste lauschen öffentlich", dict(
        why="Diese Dienste sind nicht dafür gebaut, direkt aus dem Internet erreichbar zu sein, und werden laufend "
            "automatisiert gescannt. Was nicht von außen gebraucht wird, sollte nur lokal lauschen oder abgeschaltet sein.",
        steps=["rpcbind (111) – nur für NFS nötig. Ohne NFS abschalten: sudo systemctl disable --now rpcbind rpcbind.socket",
               "FTP (21, proftpd) – überträgt Passwörter unverschlüsselt. Nicht genutzt? sudo systemctl disable --now proftpd. "
               "Sonst SFTP (über SSH) verwenden oder FTP in Virtualmin auf TLS (FTPS) umstellen.",
               "MySQL/MariaDB (3306) – in /etc/mysql/mariadb.conf.d/50-server.cnf: bind-address = 127.0.0.1",
               "Redis (6379) – in /etc/redis/redis.conf: bind 127.0.0.1 ::1",
               "Oder per Firewall sperren: sudo ufw deny <port>"], effort="15 Min")),
    (r"^firewall\|Admin-/Web-Oberflächen öffentlich", dict(
        why="Webmin/Virtualmin (Port 10000) und Usermin (20000) geben bei erfolgreichem Angriff Zugriff auf den Server – "
            "Webmin sogar als root. Angreifer probieren dort rund um die Uhr Passwörter durch. Ohne feste IP-Adresse lässt "
            "sich der Zugang nicht auf „nur ich“ beschränken; dann zählt, dass ein erratenes Passwort allein nicht reicht "
            "und Rater schnell gesperrt werden. Sind Zwei-Faktor-Anmeldung und Sperre eingerichtet, stuft ubusec die "
            "Meldung auf „niedrig“ herab.",
        steps=["1. Zwei-Faktor-Anmeldung (wichtigster Schritt): Webmin → Webmin-Konfiguration → Zwei-Faktor-Authentifizierung "
               "→ „Google Authenticator“ wählen; danach Webmin → Webmin-Benutzer → dein Benutzer → Zwei-Faktor einrichten "
               "(QR-Code mit einer Authenticator-App scannen).",
               "2. Sperre gegen Passwort-Rater: Knopf „Sperre gegen Passwort-Rater schärfen“ unten (5 Fehlversuche → 1 Stunde).",
               "3. Usermin (Port 20000) nur behalten, wenn Postfach-Benutzer es nutzen (Webmail, Passwort ändern) – sonst:",
               "$ sudo systemctl disable --now usermin",
               "4. UDP 10000/20000 dient nur der Suche nach anderen Webmin-Servern: Webmin-Konfiguration → Ports und Adressen → "
               "„Auf Broadcasts lauschen“: Nein.",
               "Am sichersten (ohne feste IP): Webmin nur über SSH-Tunnel – wie die ubusec-Oberfläche. In "
               "/etc/webmin/miniserv.conf die Zeile bind=127.0.0.1 ergänzen, dann sudo systemctl restart webmin. Aufruf "
               "danach: auf dem eigenen Rechner ssh -L 10000:127.0.0.1:10000 benutzer@server, im Browser https://localhost:10000. "
               "Vorher prüfen, dass der SSH-Zugang funktioniert – sonst sperrst du dich aus Webmin aus.",
               "Mit fester IP-Adresse (z. B. Büro): sudo ufw allow from <deine-IP> to any port 10000 proto tcp und "
               "sudo ufw deny 10000/tcp – oder Webmin-Konfiguration → IP-Zugriffskontrolle (erlaubt auch DynDNS-Namen)."],
        effort="15 Min")),
    (r"^firewall\|Öffentlich lauschende Ports", dict(
        why="Überblick: Jeder dieser Ports ist ein möglicher Zugang. Was nicht gebraucht wird, sollte abgeschaltet werden.",
        steps=["Unbekannten Dienst identifizieren: sudo ss -tulpn | grep :<port>",
               "Nicht benötigte Dienste stoppen: sudo systemctl disable --now <dienst>"], effort="prüfen")),

    # ----------------------------------------------------------- integrity ---
    (r"^integrity\|\d+ Programme/Bibliotheken weichen", dict(
        why="Programmdateien dürfen sich nur durch Paket-Updates ändern. Eine Abweichung kann ein manipuliertes "
            "Systemprogramm (Rootkit) bedeuten.",
        steps=["Paket ermitteln: dpkg -S <datei>", "Neu installieren: sudo apt install --reinstall <paket>",
               "Erneut scannen. Tritt die Abweichung wieder auf oder ist sie nicht erklärbar: Notfall-Hinweise befolgen."],
        effort="prüfen", alarm=True)),
    (r"^integrity\|\d+ weitere Paketdateien verändert", dict(
        why="Nicht-ausführbare Paketdateien wurden geändert – oft harmlos (manuelle Anpassungen), sollte aber erklärbar sein.",
        steps=["Paket ermitteln: dpkg -S <datei>", "Falls nicht beabsichtigt: sudo apt install --reinstall <paket>"],
        effort="prüfen")),
    (r"^integrity\|AIDE:", dict(
        why="AIDE vergleicht alle System- und Programmdateien mit dem Stand, den es beim Einrichten (oder beim letzten "
            "„Dateiänderungen übernehmen“) gespeichert hat. Nach Updates ändern sich viele Dateien – das ist erwartet. ubusec "
            "ordnet die Liste deshalb ein: Was durch Paket-Updates seit diesem Stand erklärt ist, was in Protokoll- und "
            "Cache-Ordnern liegt (normal) und was übrig bleibt – zusammengefasst je Ordner.",
        steps=["Den Rest ansehen: Neue oder geänderte Dateien in /etc/cron*, /etc/systemd, /usr/local/bin, /root/.ssh, "
               "/etc/sudoers.d oder Programme in /usr/bin ohne passendes Update sind genauer zu prüfen.",
               "Zu einer Datei herausfinden, zu welchem Paket sie gehört und ob sie dem Original entspricht:",
               "$ dpkg -S /pfad/zur/datei && sudo dpkg --verify PAKET",
               "Die ganze Liste: Berichte → dieser Bericht → Rohdaten → aide.txt (mit Erklärung der Zeichen und zum Herunterladen).",
               "Ist alles erklärbar (Updates, eigene Arbeit): „Dateiänderungen übernehmen“ (sudo ubusec --accept dateien) – AIDE speichert dann im Hintergrund "
               "einen neuen Stand."], effort="15 Min")),

    # ------------------------------------------------------------ baseline ---
    (r"^baseline\|Neue Benutzerkonten", dict(
        why="Angreifer legen gern eigene Konten an, um wiederzukommen.",
        steps=["Hast du (oder Virtualmin beim Anlegen einer Domain) dieses Konto erstellt? Dann unten auf „Diesen Bereich übernehmen“ "
               "klicken (oder auf dem Server: sudo ubusec --accept users).",
               "Unbekannt: sperren mit sudo usermod -L -e 1 <name>, Anmeldungen prüfen mit last <name>"],
        effort="prüfen", alarm=True)),
    (r"^baseline\|Neue sudo-Regeln", dict(
        why="Eine neue sudo-Regel kann einem Benutzer Root-Rechte geben.",
        steps=["$ sudo visudo -c && sudo cat /etc/sudoers.d/*", "Unbekannte Regel entfernen."],
        effort="prüfen", alarm=True)),
    (r"^baseline\|Neue SSH-Schlüssel", dict(
        why="Ein fremder Schlüssel in authorized_keys ist eine dauerhafte Hintertür.",
        steps=["Schlüssel anhand des Fingerabdrucks zuordnen: ssh-keygen -lf <datei>",
               "Unbekannte Zeile aus der Datei löschen."], effort="prüfen", alarm=True)),
    (r"^baseline\|Neue öffentlich lauschende Ports", dict(
        why="Ein neu geöffneter Port kann ein neuer Dienst sein – oder eine Hintertür.",
        steps=["$ sudo ss -tulpn | grep :<port>", "Unbekannter Prozess: ls -l /proc/<PID>/exe"],
        effort="prüfen", alarm=True)),
    (r"^baseline\|Neue Cronjobs", dict(
        why="Cronjobs sind der häufigste Weg, mit dem sich Malware nach einem Neustart wieder startet.",
        steps=["Eintrag prüfen: Wer hat ihn angelegt, was wird ausgeführt?", "Unbekannt: Datei bzw. Zeile entfernen."],
        effort="prüfen", alarm=True)),
    (r"^baseline\|Neu aktivierte systemd", dict(
        why="Neu aktivierte Dienste starten automatisch beim Booten.",
        steps=["$ systemctl cat <dienst>", "Unbekannt: sudo systemctl disable --now <dienst>"], effort="prüfen")),
    (r"^baseline\|Neue SUID/SGID-Dateien", dict(
        why="Neue SUID-Dateien können Root-Rechte verschaffen.",
        steps=["$ ls -l <datei> && dpkg -S <datei>", "Unbekannt: sudo chmod u-s,g-s <datei>"],
        effort="prüfen", alarm=True)),

    # ------------------------------------------------------------- rootkit ---
    (r"^rootkit\|rkhunter: .*(file properties|Dateieigenschaften)", dict(
        why="rkhunter hat eine geänderte Systemdatei gefunden. Direkt nach Updates ist das meist harmlos.",
        steps=["Gab es kurz zuvor ein Update? Dann Referenz aktualisieren: sudo rkhunter --propupd",
               "Kein Update: Datei mit dpkg --verify <paket> gegenprüfen."], effort="prüfen")),
    (r"^rootkit\|rkhunter:", dict(
        why="rkhunter meldet eine Auffälligkeit. Einige Meldungen sind auf Ubuntu bekannte Fehlalarme.",
        steps=["Details im rkhunter-Log nachlesen (Rohdaten).",
               "Erklärbarer Fehlalarm: als Fehlalarm ausblenden.",
               "Rootkit-Meldung: Notfall-Hinweise befolgen."], effort="prüfen")),
    (r"^rootkit\|chkrootkit „Linux\.Xor\.DDoS“: Programmdateien in /tmp", dict(
        why="chkrootkit meldet unter diesem Namen jede ausführbare Datei in /tmp, die nicht aus einem Ubuntu-Paket stammt. "
            "Collabora Online und manche Installationsprogramme legen dort legitim Programme ab – Schadsoftware aber auch.",
        steps=["Unten „Jetzt prüfen“: zeigt Besitzer, Datum, Paket und welcher Prozess die Datei nutzt.",
               "Gehört der Ordner zu einem laufenden Programm, das du kennst (z. B. Collabora, ein Installer)? Dann harmlos.",
               "Unbekannt, als root ausgeführt oder aus /dev/shm: nicht löschen, sondern Notfall-Hinweise befolgen."],
        effort="10 Min")),
    (r"^rootkit\|chkrootkit „(BPFDoor|Packet Sniffer)“: (Prozess|Programm) genauer prüfen", dict(
        why="chkrootkit hat einen Prozess mit Rohzugriff aufs Netzwerk gefunden. Das tun auch normale Dienste (DHCP, "
            "Netzwerkverwaltung); ubusec konnte das Programm aber nicht eindeutig mit dem Original-Paket abgleichen.",
        steps=["Unten „Jetzt prüfen“: vergleicht das Programm byte-genau mit dem frisch geladenen Ubuntu-Paket.",
               "Identisch: Fehlalarm. Abweichend oder ohne Paket: Notfall-Hinweise befolgen."], effort="5 Min")),
    (r"^rootkit\|chkrootkit: versteckte Dateien, die zu keinem Paket gehören", dict(
        why="Versteckte Dateien (Name beginnt mit Punkt) außerhalb von Paketen – oft eigene Konfiguration oder Reste "
            "von Programmen, manchmal ein Versteck.",
        steps=["Unten „Jetzt prüfen“ zeigt Art, Besitzer und Datum.", "Erklärbar? Als Fehlalarm ausblenden."],
        effort="5 Min")),
    (r"^rootkit\|chkrootkit: .*bindshell", dict(
        why="chkrootkit erkennt eine „Bindshell“ (Hintertür, die auf einem Port auf Befehle wartet) nur an der Portnummer. "
            "Auf diesem Port lauscht ein Programm, das ubusec nicht als normalen Dienst kennt – oder gar keines mehr.",
        steps=["Wer lauscht dort? $ sudo ss -tlnp | grep ':PORT'",
               "Woher stammt das Programm? $ sudo ls -l /proc/PID/exe   und   dpkg -S $(readlink /proc/PID/exe)",
               "Gehört es zu einem Paket und ist bekannt (z. B. ein eigener Dienst): als Fehlalarm ausblenden.",
               "Unbekanntes Programm aus /tmp, /dev/shm oder einem versteckten Ordner: Server vom Netz nehmen und genau prüfen."],
        effort="15 Min")),
    (r"^rootkit\|chkrootkit: .*INFECTED", dict(
        why="chkrootkit hat Spuren eines bekannten Rootkits gefunden.",
        steps=["Gegenprüfen mit rkhunter und einem zweiten Scan.", "Bestätigt: Notfall-Hinweise befolgen."],
        effort="prüfen", alarm=True)),
    (r"^rootkit\|chkrootkit meldet", dict(
        why="Oft harmlos (z. B. versteckte Dateien von Programmen), aber jede Zeile sollte erklärbar sein.",
        steps=["Meldungen im chkrootkit-Log prüfen.", "Bekannte Fehlalarme ausblenden."], effort="prüfen")),
    (r"^rootkit\|unhide", dict(
        why="Ein Prozess oder Port, der in den normalen Systemlisten nicht auftaucht, deutet auf ein Kernel-Rootkit hin. "
            "Sehr kurzlebige Prozesse können Fehlalarme auslösen.",
        steps=["Scan wiederholen. Tritt die Meldung erneut auf: Notfall-Hinweise befolgen."],
        effort="prüfen", alarm=True)),
    (r"^rootkit\|/etc/ld.so.preload", dict(
        why="Diese Datei lädt eine Bibliothek in jedes Programm. Rootkits nutzen das, um Prozesse und Dateien zu verstecken.",
        steps=["Inhalt und genannte Bibliothek sichern: sudo cp /etc/ld.so.preload <bibliothek> /root/ubusec/beweise/",
               "Ohne bekannte Ursache (z. B. Sicherheitssoftware): Notfall-Hinweise befolgen."],
        effort="prüfen", alarm=True)),
    (r"^rootkit\|Prozesse laufen aus temporären", dict(
        why="Legitime Programme laufen praktisch nie aus /tmp oder /dev/shm. Malware nutzt diese Ordner, weil sie "
            "überall beschreibbar sind.",
        steps=["Prozess untersuchen: ls -l /proc/<PID>/exe; cat /proc/<PID>/cmdline; sudo ss -tp | grep <PID>",
               "Programm sichern: sudo cp /proc/<PID>/exe /root/ubusec/beweise/",
               "Beenden: sudo kill -9 <PID>", "Herkunft suchen (Cron, Dienste, Webanwendungen)."],
        effort="sofort", alarm=True)),
    (r"^rootkit\|Prozesse laufen aus gelöschten", dict(
        why="Malware löscht oft ihre eigene Datei, um nicht gefunden zu werden, und läuft im Speicher weiter.",
        steps=["$ ls -l /proc/<PID>/exe", "Bekanntes Programm nach Update? Dienst neu starten. Sonst: wie oben untersuchen."],
        effort="prüfen", alarm=True)),
    (r"^rootkit\|Nextcloud-Hilfsprogramm läuft nach einem App-Update", dict(
        why="Einige Nextcloud-Apps bringen ein eigenes Programm mit, z. B. notify_push (Push-Benachrichtigungen). Ein App-Update "
            "ersetzt die Datei, das laufende Programm nutzt aber weiter die alte, gelöschte Version. ubusec hat geprüft: Am selben "
            "Ort liegt eine neue Datei desselben Benutzers – kein Hinweis auf Schadsoftware.",
        steps=["Dienst neu starten (Name steht in den Details): sudo systemctl restart <Dienst>",
               "$ ps -o pid,unit,cmd -C notify_push",
               "Prüfen: sudo ls -l /proc/$(pgrep -f apps/notify_push/bin | head -1)/exe – ohne „(deleted)“ ist es erledigt"],
        effort="2 Min")),
    (r"^rootkit\|Collabora Online läuft nach einem App-Update", dict(
        why="Nextcloud hat den Built-in CODE Server aktualisiert, die alte Version läuft aber weiter aus ihrem /tmp-Ordner. "
            "Kein Sicherheitsproblem durch Fremde – nur die Sicherheitskorrekturen der neuen Version wirken noch nicht.",
        steps=["Alte Version beenden (ohne -9, damit das AppImage seinen Ordner aufräumt): "
               "sudo pkill -u <benutzer> -f 'appimage_extracted_|Collabora_Online.AppImage'",
               "In Nextcloud ein Dokument öffnen – Collabora startet in der neuen Version.",
               "$ ls -d /tmp/appimage_extracted_*",
               "Bleibt der alte Ordner liegen und läuft nichts mehr daraus: sudo rm -rf /tmp/appimage_extracted_<alte-prüfsumme>"],
        effort="5 Min")),
    (r"^rootkit\|Prozesse mit Namen bekannter Cryptominer", dict(
        why="Cryptominer sind die häufigste Malware auf gehackten Linux-Servern. Ihr Fund bedeutet fast immer einen Einbruch.",
        steps=["Prozess sichern und beenden (siehe Details).",
               "Persistenz suchen: crontab -l -u <benutzer>, /etc/cron.d, systemd-Dienste, ~/.ssh/authorized_keys",
               "Einfallstor finden: veraltete Webanwendung, schwaches Passwort, offener Dienst."],
        effort="sofort", alarm=True)),
    (r"^rootkit\|Ausgehende Verbindungen zu typischen Mining", dict(
        why="Verbindungen zu typischen Mining-Pool-Ports deuten auf einen Cryptominer hin.",
        steps=["Prozess zur Verbindung finden: sudo ss -tnp | grep <ziel>", "Weiter wie bei Cryptominern."],
        effort="sofort", alarm=True)),
    (r"^rootkit\|Netzwerkschnittstellen im Promiscuous", dict(
        why="Im Promiscuous-Mode liest eine Netzwerkkarte fremden Verkehr mit (Sniffer). Bei Docker/VM-Bridges kann das normal sein.",
        steps=["$ ip link", "Unerwartet: Prozess suchen mit sudo lsof -i"], effort="prüfen")),
    (r"^rootkit\|Programmdateien \(ELF\) in temporären", dict(
        why="Programme in /tmp oder /dev/shm sind typisch für heruntergeladene Malware.",
        steps=["$ file <datei>; sha256sum <datei>", "Hash bei VirusTotal prüfen, dann löschen."],
        effort="prüfen", alarm=True)),
    (r"^rootkit\|Ausführbare Skripte in temporären", dict(
        why="Meist harmlose Installationsreste, gelegentlich Malware-Dropper.",
        steps=["Inhalt ansehen: less <datei>", "Nicht benötigt: löschen."], effort="5 Min")),
    (r"^rootkit\|Versteckte Dateien", dict(
        why="Malware versteckt sich gern in Punkt-Ordnern in /tmp oder /dev/shm.",
        steps=["$ ls -la <pfad>", "Unbekannt: Inhalt prüfen, dann löschen."], effort="5 Min")),
    (r"^rootkit\|Verdächtige Befehle in Autostart", dict(
        why="Befehle, die Code aus dem Internet laden und direkt ausführen, sind ein typisches Muster von Malware-Persistenz.",
        steps=["Zeile prüfen: Hast du sie selbst eingerichtet?", "Unbekannt: Zeile/Datei entfernen und Notfall-Hinweise befolgen."],
        effort="prüfen", alarm=True)),

    # ------------------------------------------------------------- malware ---
    (r"^malware\|ClamAV: \d+ infizierte", dict(
        why="ClamAV hat Dateien mit bekannter Schadsoftware gefunden.",
        steps=["In Quarantäne verschieben: sudo mkdir -p /root/ubusec/quarantaene && sudo mv <datei> /root/ubusec/quarantaene/",
               "Webseiten-Funde: CMS, Plugins und Themes aktualisieren, Admin-Passwörter ändern.",
               "Herausfinden, wie die Datei auf den Server kam (Upload, FTP, Webanwendung)."],
        effort="1 Std", alarm=True)),
    (r"^malware\|ClamAV-Signatur", dict(
        why="Mit veralteten Signaturen erkennt ClamAV neue Schadsoftware nicht.",
        steps=["$ sudo systemctl restart clamav-freshclam", "$ sudo freshclam"], effort="5 Min")),

    # ----------------------------------------------------------------- web ---
    (r"^web\|PHP-Dateien in Upload-/Medienordnern", dict(
        why="In Upload-Ordnern haben PHP-Dateien nichts zu suchen. Angreifer laden dort Webshells über unsichere "
            "Upload-Formulare hoch.",
        steps=["1. Unten „Jetzt prüfen“: ubusec sucht in jeder Datei nach Webshell-Befehlen und lässt den Virenscanner laufen.",
               "2. Gehört die Datei erkennbar zu einem Plugin (Pfad wie uploads/<pluginname>/…, harmloser Inhalt)? Dann "
               "„PHP-Ausführung im Upload-Ordner sperren“ – Plugins lesen solche Dateien intern ein, die Sperre stört sie nicht.",
               "3. Verdächtig oder unbekannt: „In die Sicherung verschieben“ (lässt sich rückgängig machen), danach Website testen.",
               "4. Bei einem Treffer: WordPress, Plugins und Themes aktualisieren, Admin-Passwörter ändern, Zugriffsprotokoll "
               "nach dem Dateinamen durchsuchen: sudo grep '<dateiname>' /var/log/virtualmin/*access_log"],
        effort="15 Min", alarm=True)),
    (r"^web\|PHP-Dateien in Upload-Ordnern \(Ausführung per .htaccess gesperrt\)", dict(
        why="Die PHP-Ausführung ist dort gesperrt – über den Browser lassen sich die Dateien nicht starten. Woher sie "
            "stammen, sollte trotzdem klar sein.",
        steps=["„Jetzt prüfen“ zeigt Inhalt und Herkunftshinweise; unbekannte Dateien in die Sicherung verschieben."],
        effort="5 Min")),
    (r"^web\|\d+ PHP-Testdateien von Anwendungen", dict(
        why="Automatische Tests einer Anwendung prüfen oft gezielt gefährliche Eingaben – dafür stehen solche Muster als "
            "Testdaten im Code. Echte Webshells verstecken sich selten in Test-Ordnern, ausgeschlossen ist es aber nicht.",
        steps=["„Jetzt prüfen“ vergleicht die Datei automatisch mit dem Original derselben Version (Mautic auf GitHub, "
               "WordPress-Kern und -Plugins auf wordpress.org). Identisch → Fehlalarm, „Als Fehlalarm ausblenden“.",
               "Weicht sie ab oder ist das Original nicht abrufbar: die gefundenen Zeilen ansehen und mit dem Original vergleichen.",
               "Test-Ordner werden im Betrieb nicht gebraucht; viele Anwendungen liefern sie in Produktionspaketen gar nicht aus."],
        effort="5 Min")),
    (r"^web\|\d+ PHP-Dateien mit typischen Webshell", dict(
        why="Diese Dateien enthalten Muster, die typisch für Webshells (Fernsteuerungen über den Browser) sind. "
            "Einzelne Plugins nutzen ähnlichen Code legitim.",
        steps=["Datei ansehen: Ist sie Teil eines bekannten Plugins (Original vergleichen)?",
               "Unbekannt: löschen, Website-Zugänge ändern, CMS aktualisieren."], effort="prüfen", alarm=True)),
    (r"^web\|Linux Malware Detect hat sein Zeitbudget", dict(
        why="Linux Malware Detect prüft jede Datei mit einer eigenen, langsamen Routine. Sehr große Webordner (z. B. "
            "Galerien oder Nextcloud-Programmordner) brauchen dafür Stunden. Was nicht mehr drankam, ist nicht unsicher – es "
            "wurde nur in diesem Durchlauf nicht von maldet geprüft; ClamAV hat die Ordner trotzdem durchsucht.",
        steps=["Nichts tun: Beim nächsten Vollscan kommen die nicht geprüften Ordner zuerst dran – über zwei, drei Wochen "
               "ist so alles einmal geprüft.",
               "Großen Ordner finden: sudo du -sh /home/*/public_html /home/*/domains/*/public_html | sort -h | tail",
               "Viele Dateien eines Typs? sudo find <ordner> -type f | sed 's/.*\\.//' | sort | uniq -c | sort -rn | head",
               "Mehr Zeit geben: Einstellungen → Scan-Einstellungen → Linux Malware Detect → Höchstdauer",
               "Dort auch: „Bilder, Videos, Audio, PDFs und Schriften überspringen“ (Standard: an; ClamAV prüft sie weiter)."],
        effort="5 Min")),
    (r"^web\|Linux Malware Detect: \d+ Funde", dict(
        why="Linux Malware Detect hat bekannte Web-Malware gefunden.",
        steps=["Bericht anzeigen: sudo maldet --report <ID>",
               "In Quarantäne: sudo maldet -q <ID>", "Einfallstor schließen (CMS-Updates, Passwörter)."],
        effort="1 Std", alarm=True)),

    # --------------------------------------------------------------- sites ---
    (r"^sites\|TLS-Zertifikat abgelaufen", dict(
        why="Besucher sehen eine Sicherheitswarnung, Browser blockieren die Seite, E-Mail-Programme verweigern die Verbindung.",
        steps=["Virtualmin: Domain wählen → Server Configuration → SSL Certificate → Let's Encrypt → Request Certificate",
               "Automatische Verlängerung prüfen: Virtualmin → System Settings → Virtualmin Configuration → SSL settings"],
        effort="5 Min")),
    (r"^sites\|TLS-Zertifikat läuft bald ab", dict(
        why="Let's-Encrypt-Zertifikate verlängern sich normalerweise 30 Tage vor Ablauf von selbst. Wird es knapp, ist die "
            "automatische Verlängerung meist gescheitert (z. B. DNS zeigt nicht auf den Server).",
        steps=["Virtualmin: Domain → Server Configuration → SSL Certificate → Let's Encrypt → Request Certificate",
               "Fehlermeldung beachten – häufigste Ursache: eine Alias-Domain zeigt nicht mehr auf diesen Server."],
        effort="15 Min")),
    (r"^sites\|TLS-Zertifikat ungültig", dict(
        why="Das Zertifikat passt nicht zum Domainnamen oder stammt nicht von einer anerkannten Stelle. Besucher bekommen eine Warnung.",
        steps=["Virtualmin: Domain → Server Configuration → SSL Certificate → Let's Encrypt für alle Namen (mit und ohne www) anfordern."],
        effort="15 Min")),
    (r"^sites\|Startseite antwortet über HTTPS nicht", dict(
        why="Die verschlüsselte Verbindung klappt (Zertifikat in Ordnung), aber die Startseite hat auch nach 45 Sekunden "
            "nicht geantwortet. Meist ist die Seite selbst zu langsam (großes WordPress, leerer Cache, ausgelastetes "
            "PHP-FPM) – oder ein Sicherheits-Plugin bzw. fail2ban sperrt die Anfragen, die ubusec vom Server selbst aus stellt.",
        steps=["Auf dem Server messen, wie lange die Seite braucht (Domain einsetzen):",
               "$ curl -o /dev/null -s -w '%{http_code} in %{time_total} s\\n' https://DOMAIN/",
               "Kommt schnell „200“ oder „301“: Wahrscheinlich sperrt Wordfence/fail2ban die IP des Servers nach den "
               "Prüfanfragen von ubusec – die eigene Server-IP in Wordfence (Firewall → Allowlisted IPs) bzw. in fail2ban "
               "(ignoreip) eintragen.",
               "Dauert es lange: Seiten-Cache aktivieren (z. B. WP Super Cache) und PHP-FPM-Auslastung prüfen."],
        effort="15 Min")),
    (r"^sites\|Startseite antwortet sehr langsam", dict(
        why="Die Startseite antwortet, braucht aber deutlich länger als 8 Sekunden. Besucher springen ab, und "
            "Angreifer können so eine Seite mit wenigen Anfragen lahmlegen.",
        steps=["Seiten-Cache aktivieren (WordPress z. B. WP Super Cache oder der Cache des Themes).",
               "Auf dem Server messen (Domain einsetzen):",
               "$ curl -o /dev/null -s -w '%{time_total} s\\n' https://DOMAIN/"], effort="30 Min")),
    (r"^sites\|HTTPS nicht erreichbar", dict(
        why="Die Seite ist nicht verschlüsselt erreichbar – Anmeldedaten und Formulare gehen im Klartext durchs Netz.",
        steps=["Virtualmin: Domain → Edit Virtual Server → Enabled features → SSL website aktivieren",
               "Danach Let's-Encrypt-Zertifikat anfordern."], effort="15 Min")),
    (r"^sites\|Veraltete TLS-Versionen", dict(
        why="TLS 1.0 und 1.1 gelten als unsicher und werden von aktuellen Browsern nicht mehr verwendet.",
        steps=["In /etc/apache2/mods-available/ssl.conf: SSLProtocol all -SSLv3 -TLSv1 -TLSv1.1",
               "$ sudo apache2ctl configtest && sudo systemctl reload apache2"], effort="5 Min")),
    (r"^sites\|HTTP leitet nicht auf HTTPS um – Hostname des Server-Anbieters", dict(
        why="Der Server-Hostname aus der Zone des Anbieters (z. B. v22….ultrasrv.de) liefert eine Seite über HTTP aus. "
            "Wird er nicht als Website genutzt, ist das unkritisch.",
        steps=["Nichts zu tun, wenn unter diesem Namen keine Inhalte liegen.",
               "Sonst wie bei jeder Domain umleiten: sudo virtualmin create-redirect --domain HOSTNAME --path / "
               "--redirect https://HOSTNAME/ --http --code 301"],
        effort="—")),
    (r"^sites\|HTTP→HTTPS-Weiterleitung verwirft Unterseiten", dict(
        why="Die Weiterleitung auf https:// schickt jede Adresse auf die Startseite: Wer http://DOMAIN/kontakt aus einem "
            "alten Link oder Lesezeichen aufruft, landet nicht auf „Kontakt“. Suchmaschinen werten das als kaputte Links.",
        steps=["Der Knopf „HTTP auf HTTPS umleiten“ ersetzt die Weiterleitung durch eine, die Unterseiten mitnimmt.",
               "Von Hand: alte Weiterleitung ansehen und löschen: sudo virtualmin list-redirects --domain DOMAIN --multiline, "
               "dann sudo virtualmin delete-redirect --domain DOMAIN --path '<Pfad aus der Liste>'",
               "Neu anlegen: sudo virtualmin create-redirect --domain DOMAIN --path '^/(?!\\.well-known)(.*)$' "
               "--redirect 'https://DOMAIN/$1' --regexp --http --code 301"],
        effort="5 Min")),
    (r"^sites\|HTTP leitet nicht auf HTTPS um", dict(
        why="Wer die Adresse ohne https:// eintippt, landet auf der unverschlüsselten Seite.",
        steps=["Am einfachsten: der Knopf „HTTP auf HTTPS umleiten“ unten – er prüft das Ergebnis selbst.",
               "$ sudo virtualmin create-redirect --domain DOMAIN --path '^/(?!\\.well-known)(.*)$' --redirect 'https://DOMAIN/$1' --regexp --http --code 301",
               "--http: gilt nur für die unverschlüsselte Seite (sonst Endlosschleife); der Ausdruck lässt /.well-known für "
               "Let's Encrypt frei und nimmt Unterseiten mit (/kontakt → https://DOMAIN/kontakt).",
               "Nicht --fix-wellknown verwenden: Virtualmin legt die Weiterleitung damit so an, dass Unterseiten auf der "
               "Startseite landen.",
               "Einfachere Alternative: --path / --redirect https://DOMAIN/ --http --code 301 (Let's Encrypt folgt der Weiterleitung).",
               "Prüfen: curl -sI http://DOMAIN/kontakt | head -3 – erwartet: 301 und „Location: https://DOMAIN/kontakt“",
               "In der Oberfläche: Domain wählen → Web Configuration → Website Redirects → „Add a new website redirect“: "
               "Quelle /, Ziel https://DOMAIN/, nur für die Nicht-SSL-Website.",
               "Ansehen und zurück: sudo virtualmin list-redirects --domain DOMAIN; "
               "sudo virtualmin delete-redirect --domain DOMAIN --path /"],
        effort="5 Min")),
    (r"^sites\|(HSTS|X-Content-Type-Options|Schutz vor Einbettung|Referrer-Policy|Permissions-Policy)", dict(
        why="Sicherheits-Header weisen den Browser an, sich besser zu schützen: nur HTTPS verwenden (HSTS), Dateitypen nicht "
            "zu erraten (nosniff), die Seite nicht in fremde Seiten einbetten zu lassen (Clickjacking) und weniger über "
            "Besucher preiszugeben. Sie lassen sich für alle Domains auf einmal setzen.",
        steps=["Datei /etc/apache2/conf-available/ubusec-headers.conf anlegen mit:",
               "$ <IfModule mod_headers.c>\n  Header always set Strict-Transport-Security \"max-age=31536000\" env=HTTPS\n"
               "  Header always set X-Content-Type-Options \"nosniff\"\n  Header always set X-Frame-Options \"SAMEORIGIN\"\n"
               "  Header always set Referrer-Policy \"strict-origin-when-cross-origin\"\n"
               "  Header always set Permissions-Policy \"camera=(), microphone=(), geolocation=()\"\n</IfModule>",
               "$ sudo a2enmod headers && sudo a2enconf ubusec-headers",
               "$ sudo apache2ctl configtest && sudo systemctl reload apache2",
               "Nextcloud danach unter Verwaltung → Übersicht prüfen; es erwartet teils eigene Werte (z. B. Referrer-Policy no-referrer).",
               "Content-Security-Policy nicht pauschal setzen – siehe eigener Hinweis."], effort="15 Min")),
    (r"^sites\|Content-Security-Policy (fehlt|nur im Testmodus)", dict(
        why="Eine CSP legt fest, von wo eine Seite Skripte laden darf, und entschärft so eingeschleusten Code (XSS). "
            "Bei WordPress mit vielen Plugins ist eine strenge CSP aufwendig – eine falsche legt die Seite lahm.",
        steps=["Zuerst nur beobachten (bricht nichts): Header always set Content-Security-Policy-Report-Only "
               "\"default-src 'self'; img-src 'self' data: https:; script-src 'self' 'unsafe-inline'; style-src 'self' 'unsafe-inline'\"",
               "In der Browser-Konsole (F12) prüfen, was blockiert würde, Regeln ergänzen.",
               "Erst dann „-Report-Only“ entfernen. Minimalvariante ohne Risiko: Content-Security-Policy \"frame-ancestors 'self'\""],
        effort="1 Std")),
    (r"^sites\|HSTS gilt zu kurz", dict(
        why="HSTS wirkt erst richtig, wenn der Browser es lange speichert (empfohlen: ein Jahr).",
        steps=["max-age auf 31536000 setzen."], effort="5 Min")),
    (r"^sites\|Softwareversionen im HTTP-Header", dict(
        why="Versionsnummern helfen Angreifern, gezielt passende Lücken zu suchen.",
        steps=["In /etc/apache2/conf-enabled/security.conf: ServerTokens Prod und ServerSignature Off",
               "In der php.ini (auch Virtualmin-Domains unter ~/etc/php*/php.ini): expose_php = Off",
               "$ sudo systemctl reload apache2"], effort="5 Min")),
    (r"^sites\|Apache verrät Versionsdetails", dict(
        why="Apache zeigt seine genaue Version in Headern und auf Fehlerseiten.",
        steps=["In /etc/apache2/conf-enabled/security.conf: ServerTokens Prod und ServerSignature Off",
               "$ sudo apache2ctl configtest && sudo systemctl reload apache2"], effort="5 Min")),
    (r"^sites\|Apache: HTTP-Methode TRACE", dict(
        why="TRACE wird nicht gebraucht und war früher Baustein für Angriffe auf Cookies.",
        steps=["In /etc/apache2/conf-enabled/security.conf: TraceEnable Off", "$ sudo systemctl reload apache2"], effort="5 Min")),
    (r"^sites\|(Git-Repository|SVN-Daten) öffentlich", dict(
        why="Über das öffentliche Repository lässt sich der komplette Quellcode samt Verlauf herunterladen – oft mit Passwörtern.",
        steps=["Zugriff sperren, z. B. in der .htaccess der Website: RedirectMatch 404 /\\.(git|svn)",
               "Besser: Repository außerhalb des Webverzeichnisses ablegen und nur die Dateien veröffentlichen.",
               "Im Repository enthaltene Passwörter ändern."], effort="15 Min", alarm=True)),
    (r"^sites\|(\.env-Datei|Sicherungskopie der WordPress|Sicherungskopie einer PHP|Datenbank-Dump|Backup-Archiv) ", dict(
        why="Diese Datei kann jeder herunterladen. Sie enthält Zugangsdaten oder ganze Datenbanken.",
        steps=["Datei sofort aus dem Webverzeichnis entfernen (nicht nur umbenennen).",
               "Enthaltene Passwörter (Datenbank, API-Schlüssel) ändern – man muss davon ausgehen, dass sie bereits abgerufen wurden.",
               "Zugriffsprotokoll prüfen: sudo grep '<dateiname>' /var/log/virtualmin/*access_log"],
        effort="sofort", alarm=True)),
    (r"^sites\|phpinfo\(\)", dict(
        why="phpinfo() verrät Pfade, Versionen, Module und Umgebungsvariablen – eine Bauanleitung für Angreifer.",
        steps=["Datei löschen."], effort="5 Min")),
    (r"^sites\|Apache-(Status|Info)seite", dict(
        why="Die Statusseite zeigt aufgerufene Adressen und Besucher-IPs in Echtzeit.",
        steps=["Zugriff auf localhost beschränken (Standard in /etc/apache2/mods-enabled/status.conf: Require local)",
               "Oder Modul abschalten: sudo a2dismod status && sudo systemctl reload apache2"], effort="5 Min")),
    (r"^sites\|WordPress-Fehlerprotokoll öffentlich", dict(
        why="debug.log enthält Pfade, Fehlermeldungen und manchmal Daten von Besuchern.",
        steps=["Datei löschen und in wp-config.php: define('WP_DEBUG_LOG', '/home/<benutzer>/logs/wp-debug.log'); oder Debug abschalten."],
        effort="5 Min")),
    (r"^sites\|Adminer", dict(
        why="Adminer gibt über den Browser Zugriff auf Datenbanken; öffentlich erreichbar ist es ein beliebtes Angriffsziel.",
        steps=["Datei löschen, wenn nicht gebraucht. Sonst per .htaccess auf eigene IP beschränken (Require ip …)."], effort="5 Min")),
    (r"^sites\|(\.DS_Store|composer\.lock|PHP-Fehlerprotokoll)", dict(
        why="Verrät Dateinamen, Bibliotheksversionen oder Fehlerdetails.",
        steps=["Datei löschen oder per .htaccess sperren: <FilesMatch \"^(\\.DS_Store|composer\\.(json|lock)|error_log)$\"> Require all denied </FilesMatch>"],
        effort="5 Min")),
    (r"^sites\|Verzeichnisauflistung aktiv", dict(
        why="Jeder kann alle Dateien des Ordners sehen und herunterladen, auch solche, die nirgends verlinkt sind.",
        steps=["Für alle Seiten abschalten: in /etc/apache2/apache2.conf bei <Directory /home> die Option -Indexes setzen",
               "Oder pro Website in der .htaccess: Options -Indexes"], effort="5 Min")),
    (r"^sites\|Source-Maps", dict(
        why="Source-Maps machen den lesbaren Original-Quellcode der Skripte sichtbar. Das ist meist unkritisch (der Code wird "
            "ohnehin an den Browser geschickt), verrät aber Kommentare, Dateistruktur und manchmal interne Hinweise.",
        steps=["Bei eigenen Projekten: Source-Maps beim Bauen für die Produktion abschalten.",
               "Bei Plugins: in der Regel unkritisch; bei Bedarf per .htaccess sperren: <FilesMatch \"\\.map$\"> Require all denied </FilesMatch>"],
        effort="5 Min")),
    (r"^sites\|Kein SPF-Eintrag", dict(
        why="Ohne SPF kann jeder E-Mails mit deiner Domain als Absender verschicken, und deine echten Mails landen eher im Spam.",
        steps=["ubusec prüft die Einträge, die im Internet sichtbar sind (abgefragt über einen öffentlichen DNS-Resolver), nicht die Virtualmin-Zone. Liegt das DNS der Domain beim Anbieter (z. B. netcup), den Eintrag dort anlegen – die Virtualmin-Zone gilt nur, wenn die Nameserver der Domain auf diesen Server zeigen.",
               "DNS-TXT-Eintrag für die Domain anlegen, z. B.: v=spf1 mx a -all",
               "Liegt das DNS auf diesem Server: Virtualmin → Domain → DNS Settings → SPF Record (erzeugt den Eintrag automatisch)",
               "Externe Absender (Newsletter, Mailprovider) mit include: ergänzen."], effort="15 Min")),
    (r"^sites\|Mehrere SPF-Einträge", dict(
        why="Mehrere SPF-Einträge machen SPF komplett ungültig – Empfänger werten ihn als Fehler.",
        steps=["Alle Einträge zu einem einzigen v=spf1 … zusammenführen."], effort="15 Min")),
    (r"^sites\|SPF erlaubt jedem Server", dict(
        why="+all bedeutet: jeder Server der Welt darf im Namen der Domain senden – SPF ist damit wirkungslos.",
        steps=["Abschluss auf -all (oder ~all mit DMARC p=reject) ändern."], effort="5 Min")),
    (r"^sites\|SPF ohne verbindlichen Abschluss", dict(
        why="Ohne -all oder ~all am Ende macht SPF keine klare Aussage über fremde Absender.",
        steps=["SPF-Eintrag mit -all beenden, wenn alle Absender aufgeführt sind, sonst ~all und DMARC p=quarantine/reject."],
        effort="5 Min")),
    (r"^sites\|SPF nur mit ~all", dict(
        why="~all (Softfail) markiert fremde Absender nur als verdächtig. Erst zusammen mit einer strengen DMARC-Richtlinie "
            "werden gefälschte Mails tatsächlich abgewiesen. Das meldete auch dein externer Scan als „SPF ohne Ablehnung“.",
        steps=["Empfohlener Weg: DMARC von p=none über p=quarantine auf p=reject anheben (siehe DMARC-Hinweis).",
               "Alternativ SPF auf -all ändern – aber nur, wenn wirklich alle sendenden Dienste (Server, Mautic, Mailprovider) eingetragen sind."],
        effort="15 Min")),
    (r"^sites\|Kein DMARC-Eintrag", dict(
        why="DMARC sagt Empfängern, was mit Mails passieren soll, die SPF/DKIM nicht bestehen, und liefert dir Berichte über Missbrauch.",
        steps=["ubusec prüft die Einträge, die im Internet sichtbar sind (abgefragt über einen öffentlichen DNS-Resolver), nicht die Virtualmin-Zone. Liegt das DNS der Domain beim Anbieter (z. B. netcup), den Eintrag dort anlegen – die Virtualmin-Zone gilt nur, wenn die Nameserver der Domain auf diesen Server zeigen.",
               "DNS-TXT-Eintrag _dmarc.<domain> anlegen: v=DMARC1; p=none; rua=mailto:dmarc@<domain>",
               "Nach zwei bis vier Wochen Berichte prüfen, dann p=quarantine und später p=reject."], effort="15 Min")),
    (r"^sites\|DMARC nur im Beobachtungsmodus", dict(
        why="Mit p=none werden gefälschte Mails nur gemeldet, aber zugestellt.",
        steps=["Wenn die DMARC-Berichte keine legitimen Fehlschläge zeigen: p=quarantine, später p=reject."], effort="15 Min")),
    (r"^sites\|Kein CAA-Eintrag", dict(
        why="Ein CAA-Eintrag legt fest, welche Zertifizierungsstellen Zertifikate für die Domain ausstellen dürfen.",
        steps=["ubusec prüft die Einträge, die im Internet sichtbar sind (abgefragt über einen öffentlichen DNS-Resolver), nicht die Virtualmin-Zone. Liegt das DNS der Domain beim Anbieter (z. B. netcup), den Eintrag dort anlegen – die Virtualmin-Zone gilt nur, wenn die Nameserver der Domain auf diesen Server zeigen.",
               "DNS-Eintrag vom Typ CAA anlegen: 0 issue \"letsencrypt.org\"",
               "Gilt automatisch auch für Subdomains."], effort="5 Min")),
    (r"^sites\|Domain nicht auflösbar", dict(
        why="Die Domain ist in Virtualmin angelegt, zeigt aber nicht (mehr) auf diesen Server.",
        steps=["Nicht mehr genutzte Domains in Virtualmin deaktivieren oder unter Einstellungen → Scan-Einstellungen ausschließen."],
        effort="5 Min")),
    (r"^sites\|testssl\.sh", dict(
        why="testssl.sh hat Schwächen in der TLS-Konfiguration gefunden (z. B. schwache Verschlüsselung).",
        steps=["Empfohlene Apache-Einstellungen: https://ssl-config.mozilla.org (Profil „Intermediate“)"], effort="15 Min")),

    # ---------------------------------------------------------------- apps ---
    (r"^apps\|WordPress-Version mit bekannten Sicherheitslücken", dict(
        why="Für diese WordPress-Version sind Sicherheitslücken öffentlich bekannt. Veraltete WordPress-Installationen werden "
            "automatisiert angegriffen.",
        steps=["Backup anlegen, dann im WordPress-Backend: Dashboard → Aktualisierungen",
               "Automatische Hintergrund-Updates für Sicherheitsversionen nicht abschalten."], effort="15 Min")),
    (r"^apps\|WordPress nicht aktuell", dict(
        why="Es gibt eine neuere WordPress-Version. Die installierte hat keine bekannten Lücken, bekommt aber bald keine Korrekturen mehr.",
        steps=["Backup anlegen, dann Dashboard → Aktualisierungen."], effort="15 Min")),
    (r"^apps\|WordPress-Plugins mit bekannten Sicherheitslücken", dict(
        why="Für diese Plugin-Versionen sind Lücken dokumentiert. Plugins sind das häufigste Einfallstor bei WordPress.",
        steps=["Plugin sofort aktualisieren; gibt es keinen Fix, deaktivieren und löschen."], effort="15 Min", alarm=True)),
    (r"^apps\|WordPress-(Plugins|Themes) mit verfügbaren Updates", dict(
        why="Updates schließen oft Sicherheitslücken, auch wenn das nicht dabeisteht.",
        steps=["WordPress-Backend → Plugins bzw. Design → Themes → aktualisieren",
               "Automatische Updates für vertrauenswürdige Plugins aktivieren (Plugins → „Automatische Aktualisierungen aktivieren“).",
               "Nicht genutzte Plugins und Themes löschen – auch deaktivierte können angreifbar sein."], effort="15 Min")),
    (r"^apps\|Plugins ohne Eintrag im WordPress-Verzeichnis", dict(
        why="Diese Plugins stammen nicht aus dem offiziellen Verzeichnis (Premium-Plugins oder eigene). ubusec kann ihre Aktualität "
            "nicht prüfen.",
        steps=["Beim Hersteller prüfen, ob Updates vorliegen; Lizenz für automatische Updates hinterlegen."], effort="prüfen")),
    (r"^apps\|WordPress: Debug-Modus", dict(
        why="Fehlermeldungen mit Pfaden und Details werden Besuchern angezeigt.",
        steps=["In wp-config.php: define('WP_DEBUG', false); oder zusätzlich define('WP_DEBUG_DISPLAY', false);"], effort="5 Min")),
    (r"^apps\|WordPress: Datei-Editor", dict(
        why="Wer ein Admin-Konto übernimmt, kann über den eingebauten Editor direkt PHP-Code auf dem Server ändern.",
        steps=["In wp-config.php ergänzen: define('DISALLOW_FILE_EDIT', true);"], effort="5 Min")),
    (r"^apps\|WordPress: wp-config.php für alle", dict(
        why="Andere Benutzer und Dienste auf dem Server können die Datenbank-Zugangsdaten lesen.",
        steps=["$ chmod 640 <pfad>/wp-config.php"], effort="5 Min")),
    (r"^apps\|WordPress: PHP-Ausführung im Upload-Ordner", dict(
        why="Gelingt es einem Angreifer, eine PHP-Datei hochzuladen, kann er sie im Upload-Ordner direkt ausführen.",
        steps=["Datei wp-content/uploads/.htaccess anlegen mit:",
               "$ <FilesMatch \"\\.(php|phtml|php[0-9])$\">\n  Require all denied\n</FilesMatch>"], effort="5 Min")),
    (r"^apps\|WordPress: xmlrpc.php", dict(
        why="Über xmlrpc.php lassen sich in einer Anfrage hunderte Passwörter durchprobieren. Gebraucht wird es kaum noch "
            "(Ausnahme: alte Apps, Jetpack).",
        steps=["In der .htaccess der Website: <Files xmlrpc.php> Require all denied </Files>",
               "Oder ein Sicherheits-Plugin nutzen, das XML-RPC abschaltet."], effort="5 Min")),
    (r"^apps\|WordPress: Benutzernamen öffentlich", dict(
        why="Mit bekannten Benutzernamen muss ein Angreifer nur noch das Passwort raten. WordPress verrät sie über die "
            "REST-Schnittstelle (/wp-json/wp/v2/users) und über die Autorenseiten (/?author=1 leitet auf /author/<name>/ weiter).",
        steps=["Starke Passwörter und Zwei-Faktor-Anmeldung für alle Admins (z. B. Plugin „Two Factor“).",
               "Autorenscan sperren – in der .htaccess der Website oberhalb von „# BEGIN WordPress“:",
               "$ RewriteEngine On\nRewriteCond %{QUERY_STRING} (^|&)author=\\d+ [NC]\nRewriteRule ^ - [F,L]",
               "REST-Endpunkt für Gäste sperren, z. B. mit einem Sicherheits-Plugin.",
               "Prüfen: curl -sI https://DOMAIN/?author=1 | head -1 – erwartet: 403"], effort="15 Min")),
    (r"^apps\|WordPress: Sicherheitsschlüssel", dict(
        why="Die acht Schlüssel in wp-config.php (AUTH_KEY … NONCE_SALT) signieren die Anmelde-Cookies. Fehlen sie oder "
            "stehen noch die Platzhalter darin, lassen sich Anmeldungen leichter fälschen.",
        steps=["Neue Schlüssel holen: https://api.wordpress.org/secret-key/1.1/salt/ (jeder Aufruf liefert neue Zufallswerte).",
               "In wp-config.php die acht define(...)-Zeilen durch die neuen ersetzen. Mit wp-cli geht es in einem Schritt:",
               "$ sudo -u <benutzer> wp config shuffle-salts --path=<pfad>",
               "Folge: Alle angemeldeten Benutzer werden einmal abgemeldet – das ist gewollt."], effort="5 Min")),
    (r"^apps\|WordPress: PHP-Ausführung im Cache-Ordner", dict(
        why="Cache-Plugins schreiben Dateien nach wp-content/cache. Gelingt es dort, eine PHP-Datei abzulegen, darf sie "
            "nicht ausführbar sein – wie beim Upload-Ordner.",
        steps=["Den Befehl aus den Details ausführen (legt wp-content/cache/.htaccess an).",
               "Danach die Website und ein paar Unterseiten aufrufen – Cache-Plugins liefern dort HTML, CSS und JS, kein PHP."],
        effort="5 Min")),
    (r"^apps\|WordPress: PHP-Dateien in wp-includes", dict(
        why="Die PHP-Dateien in wp-includes sind nur zum Einbinden gedacht. Direkt aufgerufen verraten sie Pfade oder "
            "laufen ohne die üblichen Prüfungen – Angreifer nutzen das bei bekannten Lücken.",
        steps=["In der .htaccess der Website oberhalb von „# BEGIN WordPress“ einfügen:",
               "$ <IfModule mod_rewrite.c>\nRewriteEngine On\nRewriteBase /\nRewriteRule ^wp-admin/includes/ - [F,L]\n"
               "RewriteRule !^wp-includes/ - [S=3]\nRewriteRule ^wp-includes/[^/]+\\.php$ - [F,L]\n"
               "RewriteRule ^wp-includes/js/tinymce/langs/.+\\.php - [F,L]\nRewriteRule ^wp-includes/theme-compat/ - [F,L]\n</IfModule>",
               "Bei WordPress in einem Unterordner RewriteBase anpassen (z. B. /wordpress/). Nicht bei Multisite verwenden.",
               "Prüfen: curl -sI https://DOMAIN/wp-includes/version.php | head -1 – erwartet: 403; danach Website und Backend testen."],
        effort="10 Min")),
    (r"^apps\|WordPress: wp-cron läuft nur bei Seitenaufrufen", dict(
        why="WordPress erledigt geplante Aufgaben (Mails, geplante Beiträge, Updates, Shop-Benachrichtigungen) über wp-cron. "
            "Standardmäßig wird das nur bei einem Seitenaufruf angestoßen: Bei wenig Besuchern verspäten sich die Aufgaben "
            "um Stunden, bei vielen kostet jeder Aufruf zusätzliche Last. Ein echter Cronjob läuft pünktlich alle 5 Minuten.",
        steps=["Am einfachsten: Knopf „wp-cron über einen Cronjob ausführen“ unten. ubusec legt den Cronjob an, testet ihn "
               "einmal und schaltet erst danach wp-cron in wp-config.php ab.",
               "Von Hand – 1. Cronjob für den Website-Benutzer anlegen (Zeile steht in den Details): sudo crontab -u <benutzer> -e",
               "2. Erst wenn der Cronjob läuft, in wp-config.php vor „That's all, stop editing“ einfügen:",
               "$ define('DISABLE_WP_CRON', true);",
               "Prüfen: sudo -u <benutzer> wp cron event list --path=<pfad> – „next_run“ darf nicht weit in der Vergangenheit liegen.",
               "Optional danach: wp-cron.php von außen sperren – in der .htaccess oberhalb von „# BEGIN WordPress“: "
               "<Files wp-cron.php> Require local </Files>",
               "Nie nur Schritt 2 ohne Schritt 1: dann laufen gar keine geplanten Aufgaben mehr."],
        effort="5 Min")),
    (r"^apps\|WordPress: wp-cron abgeschaltet, aber kein Cronjob", dict(
        why="In wp-config.php ist DISABLE_WP_CRON gesetzt, aber kein Cronjob ruft wp-cron auf. Dann laufen keine geplanten "
            "Aufgaben: keine Mails aus Shop oder Formularen, keine geplanten Beiträge, keine automatischen Updates.",
        steps=["Am einfachsten: Knopf „wp-cron über einen Cronjob ausführen“ unten – legt den Cronjob an und testet ihn.",
               "Von Hand: sudo crontab -u <benutzer> -e und die Zeile aus den Details eintragen.",
               "Oder die Zeile define('DISABLE_WP_CRON', true); aus wp-config.php entfernen – dann läuft wp-cron wieder bei Seitenaufrufen.",
               "Prüfen: sudo -u <benutzer> wp cron event list --path=<pfad>"],
        effort="5 Min")),
    (r"^apps\|WordPress: Administrator mit dem Standardnamen", dict(
        why="„admin“ ist der erste Name, den Angreifer beim Passwort-Raten probieren. Den Anmeldenamen kann WordPress "
            "nicht ändern – man legt ein neues Konto an und überträgt die Inhalte.",
        steps=["$ sudo -u <benutzer> wp user create <neuer-name> <e-mail> --role=administrator --path=<pfad>",
               "Mit dem neuen Konto anmelden und prüfen, dass alles geht.",
               "Nummer des neuen Kontos: sudo -u <benutzer> wp user get <neuer-name> --field=ID --path=<pfad>",
               "$ sudo -u <benutzer> wp user delete admin --reassign=<nummer> --path=<pfad>",
               "--reassign überträgt Beiträge und Seiten auf das neue Konto, damit nichts verloren geht."],
        effort="10 Min")),
    (r"^apps\|Nextcloud: Built-in CODE Server mit aktiv ausgenutzter", dict(
        why="Über proxy.php des Built-in CODE Servers lassen sich ohne Anmeldung Befehle auf dem Server ausführen. "
            "Angreifer legen damit eine Hintertür (PHP-Datei) im App-Ordner an und suchen danach Passwörter und Schlüssel.",
        steps=["Sofort aktualisieren: sudo -u <benutzer> php occ app:update richdocumentscode",
               "Klappt das nicht oder wird Nextcloud Office nicht gebraucht: sudo -u <benutzer> php occ app:disable richdocumentscode",
               "Danach auf Hintertüren prüfen – ubusec meldet sie beim nächsten Scan; oder: ls -la <nextcloud>/apps/richdocumentscode/*.php",
               "Ein Update entfernt eine schon angelegte Hintertür nicht."],
        effort="10 Min", alarm=True)),
    (r"^apps\|Nextcloud: Hintertür \(Webshell\)", dict(
        why="Diese PHP-Datei gehört nicht zur App. Über sie kann jeder Befehle als Benutzer der Website ausführen – "
            "mit Zugriff auf alle Nextcloud-Daten, config.php (Datenbank-Passwort) und weitere Dateien dieses Benutzers.",
        steps=["Datei NICHT einfach löschen, sondern sichern: sudo mkdir -p /root/ubusec/beweise && sudo cp -p <datei> /root/ubusec/beweise/",
               "Website sofort sperren: sudo -u <benutzer> php occ maintenance:mode --on",
               "Zugriffsprotokoll prüfen, ob sie aufgerufen wurde: grep -h '<dateiname>' /var/log/virtualmin/*_access_log*",
               "Wurde sie aufgerufen (Status 200): Datenbank-Passwort, Nextcloud-Admin-Passwörter, App-Passwörter und "
               "SSH-Schlüssel dieses Benutzers wechseln; nach weiteren neuen Dateien suchen: "
               "sudo find /home/<benutzer> -newer <datei> -type f -name '*.php'",
               "App aktualisieren, Datei entfernen, Wartungsmodus aus."],
        effort="2 Std", alarm=True)),
    (r"^apps\|Hintertür im Built-in CODE Server wurde erfolgreich", dict(
        why="Eine Hintertür hat mit Status 200 geantwortet – Befehle wurden sehr wahrscheinlich ausgeführt.",
        steps=["Website sperren (occ maintenance:mode --on), Spuren sichern, Notfall-Hinweise in ubusec befolgen.",
               "Alle Passwörter und Schlüssel wechseln, auf die der Website-Benutzer Zugriff hatte."],
        effort="halber Tag", alarm=True)),
    (r"^apps\|Angriffsversuche auf die Lücke im Built-in CODE Server", dict(
        why="Automatisierte Angriffe suchen nach Nextcloud-Servern mit dem Built-in CODE Server. Solange die App aktuell ist "
            "(ab 26.4.303) und keine Hintertür gefunden wurde, liefen sie ins Leere – sie belasten aber den Server.",
        steps=["Angreifer sperren (firewalld): sudo firewall-cmd --permanent --add-rich-rule='rule family=\"ipv4\" source address=\"<IP>\" drop' && sudo firewall-cmd --reload",
               "Mit ufw: sudo ufw insert 1 deny from <IP>",
               "Dauerhaft und automatisch mit fail2ban – Filter /etc/fail2ban/filter.d/collabora-proxy.conf:",
               "$ [Definition]",
               "$ failregex = ^<HOST> \\S+ \\S+ \\[[^\\]]*\\] \"(?=[^\"]*richdocumentscode/proxy\\.php)(?=[^\"]*(?:\\$\\(|\\$\\{IFS\\}|%%24%%28|\\.\\./|%%2e%%2e))[A-Z]+ ",
               "$             ^<HOST> \\S+ \\S+ \\[[^\\]]*\\] \"[A-Z]+ [^\"]*richdocumentscode/(?:CyRoute_|shx|shrf)[^\"/]*\\.php",
               "$ ignoreregex =",
               "Jail /etc/fail2ban/jail.d/collabora-proxy.conf: [collabora-proxy] enabled = true, port = http,https, "
               "filter = collabora-proxy, logpath = /var/log/virtualmin/*_access_log, backend = auto, maxretry = 1, findtime = 1d, bantime = 1w – "
               "bei firewalld zusätzlich banaction = firewallcmd-rich-rules. backend = auto ist nötig: neuere Ubuntu-Versionen "
               "lesen sonst nur das systemd-Journal, und die Jail sieht die Apache-Protokolle nicht (Status zeigt dann „Journal matches“ statt „File list“).",
               "Testen: sudo fail2ban-regex /var/log/virtualmin/<domain>_access_log /etc/fail2ban/filter.d/collabora-proxy.conf – "
               "dann sudo systemctl reload fail2ban; sudo fail2ban-client status collabora-proxy",
               "Ältere Angriffe liest fail2ban nicht nach – die oben genannten Adressen einmal von Hand sperren: "
               "sudo fail2ban-client set collabora-proxy banip <IP>",
               "Prüfen, dass die App aktuell ist: sudo -u <benutzer> php occ app:list | grep richdocumentscode"],
        effort="10 Min")),
    (r"^apps\|Nextcloud-Version erhält keine", dict(
        why="Diese Nextcloud-Version bekommt keine Sicherheitsupdates mehr.",
        steps=["Backup anlegen, dann schrittweise je eine Hauptversion aktualisieren (Verwaltung → Übersicht → Updater).",
               "Kommandozeile: sudo -u <benutzer> php updater/updater.phar"], effort="1 Std")),
    (r"^apps\|Nextcloud-(Wartungsupdate|Update) verfügbar", dict(
        why="Wartungsupdates enthalten Sicherheitskorrekturen.",
        steps=["Nextcloud → Verwaltung → Übersicht → „Updater öffnen“", "Oder: sudo -u <benutzer> php updater/updater.phar"],
        effort="15 Min")),
    (r"^apps\|Nextcloud-App-Updates", dict(
        why="Auch Apps in Nextcloud können Sicherheitslücken haben.",
        steps=["$ sudo -u <benutzer> php occ app:update --all"], effort="5 Min")),
    (r"^apps\|Nextcloud: Datenverzeichnis öffentlich", dict(
        why="Die Dateien aller Nextcloud-Benutzer sind direkt über den Browser abrufbar.",
        steps=["Sofort sperren: Datenverzeichnis außerhalb des Webverzeichnisses verschieben (occ maintenance:mode --on, "
               "verschieben, 'datadirectory' in config.php anpassen) oder per Apache-Regel sperren.",
               "Prüfen, ob die .htaccess im Datenverzeichnis gelesen wird (AllowOverride All)."], effort="sofort", alarm=True)),
    (r"^apps\|Nextcloud: (Debug-Modus|config\.php)", dict(
        why="Debug-Modus verrät interne Details; eine für alle lesbare config.php gibt Datenbank-Zugangsdaten preis.",
        steps=["In config/config.php: 'debug' => false,", "$ chmod 640 <pfad>/config/config.php"], effort="5 Min")),
    (r"^apps\|Mautic-Hauptversion veraltet", dict(
        why="Ältere Mautic-Hauptversionen erhalten keine Sicherheitsupdates mehr.",
        steps=["Backup (Dateien + Datenbank), dann nach der offiziellen Anleitung aktualisieren: https://docs.mautic.org (Upgrading)"],
        effort="1 Std")),
    (r"^apps\|Mautic-Update verfügbar", dict(
        why="Neuere Mautic-Versionen enthalten Fehler- und Sicherheitskorrekturen.",
        steps=["$ sudo -u <benutzer> php bin/console mautic:update:find", "$ sudo -u <benutzer> php bin/console mautic:update:apply"],
        effort="15 Min")),
    (r"^apps\|Mautic: (interne Verzeichnisse|local\.php)", dict(
        why="Interne Ordner enthalten Konfiguration, Protokolle und Zugangsdaten.",
        steps=["Mautic so einrichten, dass nur der Ordner docroot/ (Mautic 5) öffentlich ist.",
               "Verzeichnisauflistung abschalten (Options -Indexes); local.php: chmod 640"], effort="15 Min")),
    (r"^apps\|Roundcube-(Sicherheitsupdate|Version erhält)", dict(
        why="Roundcube hatte mehrfach schwere, aktiv ausgenutzte Lücken (z. B. Zugriff auf Postfächer über manipulierte Mails). "
            "Als öffentlich erreichbare Webmail muss es aktuell sein.",
        steps=["Backup, dann: aktuelle Version von https://roundcube.net/download laden und mit bin/installto.sh <pfad> einspielen.",
               "Wenn Roundcube aus Virtualmin/Paketen stammt: sudo apt update && sudo apt upgrade"], effort="15 Min")),
    (r"^apps\|Neuere Roundcube-Versionslinie", dict(
        why="Die installierte Versionslinie wird noch gepflegt, eine neuere ist verfügbar.",
        steps=["Bei Gelegenheit auf die neue Versionslinie wechseln (bin/installto.sh)."], effort="1 Std")),
    (r"^apps\|Roundcube: (Installer|Protokolldateien)", dict(
        why="Der Installer erlaubt das Auslesen und Ändern der Konfiguration; Protokolle enthalten E-Mail-Adressen und Fehlerdetails.",
        steps=["Installer-Verzeichnis löschen: rm -r <pfad>/installer und in config.inc.php enable_installer entfernen",
               "logs/ und temp/ dürfen nicht öffentlich sein (.htaccess mit Require all denied, AllowOverride prüfen)."],
        effort="5 Min")),
    (r"^apps\|(Datenbank-Dumps|Schlüssel- oder Zugangsdateien|Sicherungskopien|Archive/Backups) .*öffentlich", dict(
        why="Diese Dateien liegen im Webverzeichnis und können heruntergeladen werden.",
        steps=["Dateien sofort aus dem Webverzeichnis entfernen (z. B. nach /home/<benutzer>/backups).",
               "Enthaltene Zugangsdaten ändern."], effort="sofort", alarm=True)),
    (r"^apps\|Sensible Dateien im Webverzeichnis \(gesperrt", dict(
        why="Die Dateien sind derzeit nicht abrufbar, gehören aber nicht ins Webverzeichnis – eine Konfigurationsänderung kann sie freilegen.",
        steps=["Außerhalb des Webverzeichnisses ablegen, z. B. /home/<benutzer>/backups/"], effort="5 Min")),
    (r"^apps\|phpinfo\(\)-Dateien", dict(
        why="phpinfo() verrät Serverdetails.", steps=["Datei löschen."], effort="5 Min")),
    (r"^apps\|PHP-Anwendung verbindet sich als MySQL-root", dict(
        why="Wird die Anwendung übernommen (z. B. per SQL-Injection), hat der Angreifer Zugriff auf alle Datenbanken des Servers.",
        steps=["Eigenen Datenbankbenutzer nur für diese Datenbank anlegen:",
               "$ CREATE USER 'app'@'localhost' IDENTIFIED BY '<passwort>'; GRANT SELECT,INSERT,UPDATE,DELETE ON appdb.* TO 'app'@'localhost';",
               "Zugangsdaten in der Anwendung umstellen."], effort="15 Min")),
    (r"^apps\|SQL-Injection möglich", dict(
        why="Benutzereingaben ($_GET, $_POST, $_REQUEST, $_COOKIE oder daraus abgeleitete Variablen) gelangen in den SQL-Text "
            "selbst – verkettet, in den String eingesetzt oder über eine Variable. Damit lassen sich oft beliebige Abfragen "
            "ausführen. Hinter jeder Stelle steht, warum sie gemeldet wird. Werte, die getrennt über execute(), bindValue(), "
            "bindParam(), bind_param() oder $wpdb->prepare() übergeben werden, meldet ubusec nicht.",
        steps=["Fester SQL-Text mit Platzhalter, Wert getrennt übergeben:",
               "$ $st = $pdo->prepare('SELECT * FROM schueler WHERE id = ?'); $st->execute([$_GET['id']]);",
               "Bei mysqli: $st = $db->prepare('… WHERE id = ?'); $st->bind_param('i', $id); $st->execute();",
               "prepare() schützt nur, wenn der SQL-Text darin keine Variablen enthält – prepare(\"… id=\" . $id) ist genauso unsicher.",
               "Maskieren (mysqli_real_escape_string, esc_sql) hilft nur innerhalb von Anführungszeichen, nie bei Zahlen."],
        effort="1 Std")),
    (r"^apps\|SQL: Spalten- oder Tabellenname aus Benutzereingabe", dict(
        why="Spalten-, Tabellennamen und ORDER BY/ASC/DESC lassen sich nicht über Platzhalter übergeben. Kommt der Wert aus "
            "einer Eingabe, muss er gegen eine feste Liste erlaubter Werte geprüft werden – das kann ubusec nicht sicher erkennen.",
        steps=["Nur Werte aus einer festen Liste zulassen:",
               "$ $sort = match ($_GET['sort'] ?? '') { 'name' => 'name', 'datum' => 'created', default => 'id' };",
               "$ $dir = ($_GET['dir'] ?? '') === 'desc' ? 'DESC' : 'ASC';",
               "Wird schon so geprüft (z. B. mit in_array(..., true)), ist die Meldung ein Fehlalarm."],
        effort="15 Min")),
    (r"^apps\|Ungefilterte Ausgabe von Benutzereingaben", dict(
        why="Eingaben werden ungefiltert ausgegeben – damit lässt sich fremdes JavaScript in die Seite schleusen (XSS).",
        steps=["Ausgaben immer maskieren:", "$ echo htmlspecialchars($_GET['name'], ENT_QUOTES, 'UTF-8');"], effort="15 Min")),
    (r"^apps\|PHP-Version ohne Sicherheitsupdates", dict(
        why="Diese PHP-Version (nicht aus dem Ubuntu-Archiv, z. B. aus einem PPA) bekommt keine Sicherheitsupdates mehr.",
        steps=["Betroffene Domains in Virtualmin auf eine aktuelle PHP-Version umstellen (Domain → Web Configuration → PHP Options).",
               "Danach die alte Version entfernen: sudo apt purge phpX.Y-*"], effort="1 Std")),
    (r"^apps\|PHP: display_errors", dict(
        why="Fehlermeldungen mit Pfaden und Code-Details werden Besuchern angezeigt.",
        steps=["In der genannten php.ini: display_errors = Off und log_errors = On"], effort="5 Min")),
    (r"^apps\|PHP: allow_url_include", dict(
        why="Erlaubt das Einbinden von Code über das Internet – ein klassischer Weg für Angriffe.",
        steps=["In der php.ini: allow_url_include = Off"], effort="5 Min")),
    (r"^apps\|PHP: (expose_php|Session-Cookies)", dict(
        why="expose_php verrät die PHP-Version; Session-Cookies ohne HttpOnly können per JavaScript gestohlen werden.",
        steps=["In der php.ini: expose_php = Off und session.cookie_httponly = 1"], effort="5 Min")),
    (r"^apps\|MySQL/MariaDB: (anonyme|Benutzer ohne Passwort)", dict(
        why="Ohne Passwort kann sich jeder lokale Prozess (z. B. eine gehackte Website) mit der Datenbank verbinden.",
        steps=["$ sudo mariadb-secure-installation", "Oder gezielt: DROP USER ''@'localhost'; bzw. ALTER USER … IDENTIFIED BY '…';"],
        effort="15 Min")),
    (r"^apps\|MySQL/MariaDB: root darf sich von außen", dict(
        why="root ist der wichtigste Datenbank-Zugang und sollte nur lokal nutzbar sein.",
        steps=["$ DROP USER 'root'@'%';  (oder den betroffenen Host)", "Firewall: Port 3306 nicht öffentlich freigeben."],
        effort="5 Min")),
    (r"^apps\|MySQL/MariaDB: Benutzer dürfen sich von beliebigen", dict(
        why="Webanwendungen auf demselben Server brauchen nur Zugriff von localhost.",
        steps=["Benutzer auf localhost beschränken: RENAME USER 'app'@'%' TO 'app'@'localhost';"], effort="15 Min")),
    (r"^apps\|MySQL/MariaDB: Testdatenbank", dict(
        why="Die Testdatenbank ist für alle Benutzer beschreibbar und wird nicht gebraucht.",
        steps=["$ sudo mariadb -e 'DROP DATABASE test;'"], effort="5 Min")),
    (r"^apps\|(MariaDB|MySQL)-Version erhält keine", dict(
        why="Für diese Datenbankversion gibt es keine Sicherheitsupdates mehr.",
        steps=["Auf eine unterstützte Version aktualisieren (vorher alle Datenbanken sichern)."], effort="1 Std")),

    # --------------------------------------------------------------- tools ---
    (r"^tools\|Updates für Prüfwerkzeuge", dict(
        why="Neuere Versionen der Prüfwerkzeuge erkennen neue Bedrohungen und haben weniger Fehlalarme. Ein veralteter "
            "Scanner meldet „alles in Ordnung“, weil er Neues schlicht nicht kennt.",
        steps=["Weboberfläche → Werkzeuge → „Werkzeuge aktualisieren“", "Oder auf dem Server: sudo ubusec --update-tools"],
        effort="5 Min")),
    (r"^tools\|ClamAV-Virensignaturen", dict(
        why="Ohne aktuelle Signaturen erkennt ClamAV keine neue Schadsoftware. Täglich kommen tausende neue Signaturen dazu.",
        steps=["$ sudo systemctl enable --now clamav-freshclam", "Prüfen: sudo journalctl -u clamav-freshclam -n 20",
               "Häufige Ursache: der Server erreicht database.clamav.net nicht (Firewall, DNS)."], effort="5 Min")),
    (r"^tools\|ClamAV-Signaturdienst", dict(
        why="Der Dienst clamav-freshclam holt mehrmals täglich neue Signaturen. Ohne ihn sind sie nur nach einem Scan aktuell.",
        steps=["$ sudo systemctl enable --now clamav-freshclam"], effort="5 Min")),
    (r"^tools\|CVE-Daten", dict(
        why="Die Schwachstellen-Datenbank von Canonical wird mehrmals täglich ergänzt. Veraltete Daten übersehen neue Lücken.",
        steps=["$ curl -I https://security-metadata.canonical.com/oval/", "Firewall- und DNS-Einstellungen für ausgehende Verbindungen prüfen."],
        effort="15 Min")),
    (r"^tools\|Lynis veraltet", dict(
        why="Ubuntu liefert Lynis oft in einer Version aus, die ein bis zwei Jahre alt ist. Neue Prüfungen und Korrekturen fehlen dann.",
        steps=["Weboberfläche → Werkzeuge → „Lynis-Paketquelle des Herstellers einrichten“",
               "Oder auf dem Server: sudo ubusec --lynis-upstream",
               "Danach kommen Lynis-Updates direkt vom Hersteller (CISOfy) über apt."], effort="5 Min")),
    (r"^tools\|Neue ubusec-Version", dict(
        why="Eine neue ubusec-Version ist auf GitHub erschienen – mit neuen Prüfungen oder Korrekturen.",
        steps=["Weboberfläche → Werkzeuge → „Jetzt auf … aktualisieren“ (zeigt auch die Änderungen)", "Oder auf dem Server: $ sudo ubusec --update"], effort="5 Min")),

    (r"^apps\|PHP: Einstellungen für nicht mehr installierte PHP-Versionen", dict(
        why="Diese Ordner gehören zu PHP-Versionen, die auf dem Server nicht mehr installiert sind. Virtualmin lässt "
            "beim Wechsel der PHP-Version die alten Einstellungen je Domain liegen (etc/php7.4 …), apt lässt nach dem "
            "Entfernen /etc/php/7.4 liegen. Sie werden nicht benutzt – ein Risiko sind sie nicht, sie verwirren nur. "
            "ubusec prüft die Einstellungen darin deshalb nicht mehr.",
        steps=["Zuerst in Virtualmin bei jeder betroffenen Domain nachsehen, dass sie eine installierte PHP-Version "
               "verwendet (PHP-Einstellungen der Domain) – die installierten Versionen stehen in der ersten Zeile oben.",
               "Danach die genannten Ordner unter /home löschen, z. B.:",
               "$ sudo rm -r /home/BENUTZER/domains/DOMAIN/etc/php7.4",
               "Reste unter /etc/php/X.Y entfernt apt vollständig:",
               "$ sudo apt purge 'php7.4-*'",
               "Danach „Bereich neu scannen“."], effort="10 Min")),
    (r"^apps\|Archive in Plugin-/App-Ordnern öffentlich abrufbar", dict(
        why="Das Archiv gehört zu einem Plugin oder einer App (z. B. mitgelieferte Programme) und enthält meist keine "
            "Zugangsdaten. Abrufbar sollte es trotzdem nicht sein – es verrät Versionen und kostet Bandbreite.",
        steps=["WordPress: Knopf „Archive in diesem Ordner für das Web sperren“ unten – die Datei bleibt liegen, ist aber "
               "nicht mehr abrufbar. Nicht löschen: Themes wie Impreza installieren ihre Zusatz-Plugins aus solchen ZIP-Dateien.",
               "Nach einem Theme-/Plugin-Update kann die Sperre fehlen – dann erscheint die Meldung wieder; einfach erneut sperren.",
               "Nextcloud-Apps (z. B. recognize/bin): nicht löschen, die App braucht es. Optional per Webserver sperren."],
        effort="5 Min")),
    (r"^rootkit\|rkhunter: [0-9]+ versteckte Dateien", dict(
        why="Versteckte Dateien in Systemordnern sind ein klassisches Versteck für Schadsoftware – meist aber "
            "Sicherungskopien von Konfigurationsdateien oder Arbeitsdateien von Programmen.",
        steps=["Jede Datei ansehen: ls -la <pfad>; sudo head <pfad>",
               "Erklärbar? In /etc/rkhunter.conf.local freigeben: ALLOWHIDDENFILE=<pfad> bzw. ALLOWHIDDENDIR=<pfad>",
               "Nicht erklärbar: nicht löschen, sondern Notfall-Hinweise befolgen."], effort="10 Min")),

    # ------------------------------------------------------------ allgemein ---
    (r"\|.* nicht installiert – Teilprüfung übersprungen", dict(
        why="Ohne dieses Werkzeug fehlt ein Teil der Prüfung.",
        steps=["$ sudo ubusec --install"], effort="5 Min")),

    (r"^malware\|ClamAV-Dienst antwortet nicht", dict(
        why="Virtualmin prüft eingehende Mails (und Nextcloud ggf. Uploads) über den ClamAV-Dienst. Antwortet er nicht, "
            "bleibt jede Mail in der Zustellung hängen – sie liegt in der Warteschlange und kommt erst an, wenn der Dienst "
            "wieder läuft. Häufige Ursache: eine kaputte oder unlesbare Signaturdatei, an der clamd beim Start abbricht "
            "und von systemd endlos neu gestartet wird.",
        steps=["Fehler ansehen: journalctl -u clamav-daemon -n 30 --no-pager",
               "Bei „Can't open file … rfxn.*“ (Signaturen von Linux Malware Detect): sudo rm -f /var/lib/clamav/rfxn.* /var/lib/clamav/lmd.user.*",
               "$ sudo systemctl reset-failed clamav-daemon && sudo systemctl restart clamav-daemon",
               "Nach 30–60 Sekunden prüfen: timeout 30 clamdscan /etc/os-release – muss „OK“ melden.",
               "ACHTUNG: hängende Prüfprozesse (clam-wrapper.pl, clamdscan) NICHT beenden – Virtualmin wertet den "
               "Abbruch als Virusfund und verwirft die Mail (procmail: „Program failure … Mode:Virus“).",
               "Stattdessen Postfix neu starten: sudo systemctl restart postfix – die gerade zugestellten Mails bleiben "
               "dabei in der Warteschlange und werden neu zugestellt (schlimmstenfalls doppelt, nie verloren).",
               "Vorbeugend in Virtualmin: Email Settings → Spam and Virus Delivery → Virus-Mails in einen Ordner "
               "(z. B. Maildir/.Virus/) statt löschen – Fehlalarme lassen sich dann zurückholen."],
        effort="15 Min")),
    (r"^apps\|Nextcloud-Update wird scheitern", dict(
        why="Der Nextcloud-Updater ersetzt alle Programmdateien und läuft als Besitzer der Installation. Gehört eine Datei "
            "einem anderen Benutzer (meist root, weil occ einmal ohne sudo -u ausgeführt wurde) oder ist sie schreibgeschützt, "
            "bricht er mit „Check for write permissions failed“ ab. Typisch: die App Recognize packt ihre TensorFlow-"
            "Bibliothek (libtensorflow…, tf_*.h) mit den Rechten 555 aus.",
        steps=["Die Befehle aus den Details ausführen – erst den chown-Befehl (fremder Besitzer), dann den chmod-Befehl "
               "(schreibgeschützt). Der Datenordner bleibt unberührt.",
               "Danach das Update erneut starten: sudo -u BENUTZER php PFAD/updater/updater.phar",
               "Vorbeugen: occ immer als Besitzer ausführen – sudo -u BENUTZER php PFAD/occ …, nie direkt als root.",
               "Nach einem Update von Recognize kann der Schreibschutz wiederkommen – ubusec meldet es dann erneut."],
        effort="5 Min")),
    (r"^rootkit\|chkrootkit \(chkwtmp\)", dict(
        why="/var/log/wtmp verzeichnet jede Anmeldung. chkwtmp findet Einträge, die mit Nullen überschrieben sind – das, was "
            "Werkzeuge zum Spurenverwischen hinterlassen. Viel häufiger ist die Ursache aber harmlos: ein Absturz oder Neustart "
            "während einer Anmeldung, oder Daten, die bei einem Umzug oder einer Wiederherstellung übernommen wurden. "
            "ubusec zeigt deshalb die Anmeldungen und Neustarts im selben Zeitraum und das Systemprotokoll dazu.",
        steps=["Unten „Anmeldeprotokoll ansehen“: Passt der Zeitraum zu einer Anmeldung von dir, einem Neustart oder Absturz "
               "(grün markiert) oder liegt er vor der Einrichtung des Servers, ist er harmlos. Ausblenden lässt sich die "
               "Meldung bewusst nicht – sie verschwindet, sobald das Anmeldeprotokoll rotiert wird (meist monatlich).",
               "Auf dem Server: last -F -x -f /var/log/wtmp (ältere Monate: -f /var/log/wtmp.1)",
               "Der Inhalt des gelöschten Eintrags (wer, von wo) lässt sich nicht wiederherstellen – nur das Umfeld.",
               "Gibt es in diesem Zeitraum eine Anmeldung, die nicht von dir stammt: Passwörter und SSH-Schlüssel prüfen, "
               "authorized_keys aller Benutzer ansehen, rkhunter und Datei-Integrität (AIDE) beachten."],
        effort="15 Min")),
    # ---------------------------------------------------------------- mail ---
    (r"^mail\|Server könnte als offenes Relay", dict(
        why="Ohne reject_unauth_destination nimmt Postfix womöglich Mails von jedem für jeden an und leitet sie weiter. "
            "Spammer finden solche Server innerhalb von Stunden; danach steht die IP auf allen Sperrlisten.",
        steps=["$ sudo postconf -e 'smtpd_relay_restrictions = permit_mynetworks, permit_sasl_authenticated, defer_unauth_destination'",
               "$ sudo postfix check && sudo systemctl reload postfix",
               "Testen (von einem anderen Rechner): swaks --to test@example.org --server DEIN-SERVER – muss mit "
               "„Relay access denied“ abgelehnt werden.",
               "Danach Warteschlange prüfen: mailq | tail -1"], effort="15 Min")),
    (r"^mail\|mynetworks erlaubt sehr großen Netzen", dict(
        why="Alles in mynetworks darf ohne Anmeldung Mails an beliebige Empfänger schicken – praktisch ein offenes Relay.",
        steps=["$ sudo postconf -e 'mynetworks = 127.0.0.0/8 [::ffff:127.0.0.0]/104 [::1]/128'",
               "$ sudo systemctl reload postfix",
               "Brauchen andere eigene Server den Versand, deren einzelne IPs ergänzen – nie ganze Netze."], effort="5 Min")),
    (r"^mail\|Empfang ohne Verschlüsselung", dict(
        why="Ohne STARTTLS gehen eingehende Mails im Klartext über das Netz. Viele große Anbieter werten das zudem negativ.",
        steps=["$ sudo postconf -e 'smtpd_tls_security_level = may'",
               "Zertifikat eintragen (Virtualmin: Webmin → Servers → Postfix → SMTP Authentication And Encryption, "
               "oder SSL-Zertifikat der Domain „Copy to Postfix“).",
               "$ sudo systemctl reload postfix"], effort="15 Min")),
    (r"^mail\|Versand an andere Server unverschlüsselt", dict(
        why="Postfix versucht beim Versand gar nicht erst, verschlüsselt zu übertragen.",
        steps=["$ sudo postconf -e 'smtp_tls_security_level = may'", "$ sudo systemctl reload postfix"], effort="5 Min")),
    (r"^mail\|Anmeldung \(SMTP-AUTH\) auch ohne Verschlüsselung", dict(
        why="Mailprogramme könnten das Postfach-Passwort unverschlüsselt senden – wer mithört, hat das Postfach.",
        steps=["$ sudo postconf -e 'smtpd_tls_auth_only = yes'", "$ sudo systemctl reload postfix",
               "Mailprogramme sollten ohnehin Port 587 mit STARTTLS oder 465 mit SSL/TLS nutzen."], effort="5 Min")),
    (r"^mail\|TLS-Zertifikat von Postfix ist abgelaufen|^mail\|TLS-Zertifikat von Postfix läuft bald ab", dict(
        why="Mailprogramme melden Zertifikatsfehler, und Server mit strenger Prüfung liefern nicht mehr zu.",
        steps=["Virtualmin: Domain des Servernamens → Manage SSL Certificate → Let's Encrypt erneuern, "
               "dann „Use this certificate for other services“ → Postfix und Dovecot.",
               "$ sudo systemctl reload postfix dovecot"], effort="15 Min")),
    (r"^mail\|TLS-Zertifikat von Postfix passt nicht", dict(
        why="Mailprogramme zeigen eine Zertifikatswarnung, wenn der Servername nicht im Zertifikat steht.",
        steps=["Zertifikat der Domain, auf die myhostname zeigt, für Postfix und Dovecot verwenden "
               "(Virtualmin: Manage SSL Certificate → Use this certificate for other services).",
               "Alternativ myhostname auf den Namen im Zertifikat setzen – muss zum Reverse-DNS passen."], effort="15 Min")),
    (r"^mail\|Dovecot \(IMAP/POP3\) ohne Verschlüsselung|^mail\|Dovecot erlaubt Passwörter ohne", dict(
        why="Postfach-Passwörter können beim Abrufen der Mails im Klartext übertragen werden.",
        steps=["Version ansehen: dovecot --version (Ubuntu 26.04: Dovecot 2.4; bis Ubuntu 24.04: 2.3)",
               "In /etc/dovecot/conf.d/10-ssl.conf: ssl = required",
               "Dovecot 2.4: auth_allow_cleartext = no – ist dort schon die Voreinstellung; die Stelle mit „yes“ finden: "
               "grep -rn auth_allow_cleartext /etc/dovecot/",
               "Dovecot 2.3: disable_plaintext_auth = yes in /etc/dovecot/conf.d/10-auth.conf (unter 2.4 unbekannt – "
               "Dovecot startet dann nicht)",
               "$ sudo doveconf -n >/dev/null && sudo systemctl reload dovecot"], effort="15 Min")),
    (r"^mail\|Kein Spamfilter", dict(
        why="Ohne Spamfilter landet jede Werbe- und Betrugsmail direkt im Posteingang der Nutzer.",
        steps=["Virtualmin: System Settings → Features and Plugins → „Spam filtering“ aktivieren "
               "(installiert SpamAssassin), dann je Domain einschalten.",
               "$ sudo virtualmin modify-domain --domain DOMAIN --spam"], effort="15 Min")),
    (r"^mail\|Spamfilter nicht für alle Domains", dict(
        why="Der Spamfilter läuft, ist aber für diese Domains abgeschaltet – deren Postfächer bekommen alles ungefiltert.",
        steps=["Virtualmin: Domain wählen → Edit Virtual Server → Enabled features → „Spam filtering“ anhaken.",
               "$ sudo virtualmin modify-domain --domain DOMAIN --spam",
               "Danach erkannter Spam: Virtualmin → Email Settings → Spam and Virus Delivery (z. B. in den Ordner „Junk“)."],
        effort="5 Min")),
    (r"^mail\|Greylisting \(postgrey\) läuft, ist aber nicht", dict(
        why="postgrey ist installiert, wird von Postfix aber nie gefragt. Greylisting weist Mails unbekannter Absender "
            "beim ersten Versuch vorübergehend ab; echte Mailserver versuchen es nach Minuten erneut, die meisten "
            "Spam-Programme nicht. Das fängt oft die Hälfte des Spams ab.",
        steps=["„Korrigieren“ hängt die Regel automatisch an – oder von Hand:",
               "$ sudo postconf -e \"smtpd_recipient_restrictions = $(postconf -h smtpd_recipient_restrictions), check_policy_service inet:127.0.0.1:10023\"",
               "$ sudo postfix check && sudo systemctl reload postfix",
               "Prüfen: grep postgrey /var/log/mail.log | tail (Zeilen mit „action=greylist“).",
               "Hinweis: erste Mails neuer Absender kommen 5 bis 15 Minuten später an – Bestätigungscodes können dann "
               "abgelaufen sein. Abhilfe: Wartezeit senken (--delay=60 in /etc/default/postgrey) oder nur verdächtige "
               "Server greylisten (ohne Reverse-DNS oder mit IP im Namen) über eine Restriction-Klasse und "
               "check_reverse_client_hostname_access. Achtung: Postfix sucht dabei auch nach der nackten IP-Adresse – "
               "IP-Schlüssel in der Liste zuerst mit DUNNO ausnehmen (/^[0-9.]+$/ DUNNO), sonst wird jeder Server gegreylistet."],
        effort="5 Min")),
    (r"^mail\|Kein Greylisting", dict(
        why="Greylisting weist Mails unbekannter Absender beim ersten Versuch vorübergehend ab. Echte Mailserver "
            "versuchen es wieder, die meisten Spam-Programme nicht.",
        steps=["Virtualmin: Email Settings → Greylisting → einschalten (installiert und bindet postgrey ein).",
               "Oder: sudo apt install postgrey, dann den Eintrag check_policy_service inet:127.0.0.1:10023 "
               "an smtpd_recipient_restrictions anhängen.",
               "Nachteil: erste Mails neuer Absender kommen einige Minuten später an."], effort="15 Min")),
    (r"^mail\|Spamhaus antwortet mit Fehlercode und die Sperrliste hat keinen Filter", dict(
        why="Spamhaus beantwortet Abfragen über öffentliche DNS-Resolver mit einem Fehlercode (127.255.255.254). "
            "Ohne Filter wertet Postfix das als Treffer und lehnt damit JEDE eingehende Mail ab.",
        steps=["Sofort den Filter anhängen:",
               "$ sudo postconf -e \"smtpd_recipient_restrictions = $(postconf -h smtpd_recipient_restrictions | sed 's/zen.spamhaus.org\\b[^,]*/zen.spamhaus.org=127.0.0.[2..11]/')\"",
               "$ sudo systemctl reload postfix",
               "Danach den eigenen Resolver einrichten (siehe Meldung „Spamhaus beantwortet keine Abfragen“)."],
        effort="5 Min")),
    (r"^mail\|Spamhaus beantwortet keine Abfragen", dict(
        why="Spamhaus beantwortet keine Abfragen, die über große öffentliche DNS-Resolver kommen (z. B. die des "
            "Server-Anbieters, Google, Cloudflare). Die Sperrliste ist eingetragen, filtert aber nichts.",
        steps=["Läuft BIND auf dem Server (bei Virtualmin üblich), ihn als Resolver für den Server selbst nutzen:",
               "$ sudo mkdir -p /etc/systemd/resolved.conf.d && printf '[Resolve]\\nDNS=\\nDNS=127.0.0.1\\nDomains=~.\\n' | sudo tee /etc/systemd/resolved.conf.d/lokal.conf",
               "$ sudo systemctl restart systemd-resolved",
               "Testen: dig +short 2.0.0.127.zen.spamhaus.org – erwartet sind Antworten 127.0.0.x, nicht 127.255.255.x.",
               "BIND muss rekursive Anfragen von localhost erlauben (allow-recursion { localhost; }; in named.conf.options).",
               "Ohne BIND: sudo apt install unbound – Unbound lauscht auf 127.0.0.1 und wird wie oben eingetragen.",
               "Zurück: sudo rm /etc/systemd/resolved.conf.d/lokal.conf && sudo systemctl restart systemd-resolved"],
        effort="15 Min")),
    (r"^mail\|Sperrliste ohne Ergebnisfilter", dict(
        why="Antwortet die Sperrliste mit einem Fehlercode (z. B. weil der Resolver blockiert ist), zählt Postfix "
            "das ohne Filter als Treffer und lehnt echte Mails ab.",
        steps=["Eintrag ändern auf: reject_rbl_client zen.spamhaus.org=127.0.0.[2..11]",
               "$ sudo postfix check && sudo systemctl reload postfix"], effort="5 Min")),
    (r"^mail\|Keine Sperrliste \(DNSBL\)", dict(
        why="Sperrlisten wie Spamhaus kennen Millionen Spam-Server. Mails von dort werden schon beim Verbindungsaufbau "
            "abgewiesen – bevor der Spamfilter überhaupt arbeiten muss.",
        steps=["Erst prüfen, ob Spamhaus diesem Server antwortet: dig +short 2.0.0.127.zen.spamhaus.org "
               "(127.0.0.x = gut; 127.255.255.x = blockiert, dann zuerst eigenen Resolver einrichten).",
               "$ sudo postconf -e \"smtpd_recipient_restrictions = $(postconf -h smtpd_recipient_restrictions | sed 's/reject_unauth_destination/reject_unauth_destination, reject_rbl_client zen.spamhaus.org=127.0.0.[2..11]/')\"",
               "$ sudo postfix check && sudo systemctl reload postfix",
               "Spamhaus ist für kleine, nicht-kommerzielle Server kostenlos."], effort="15 Min")),
    (r"^mail\|Keine Prüfung von Absenderdomain und HELO", dict(
        why="Viel Spam kommt mit erfundenen Absenderdomains oder unsinnigem HELO-Namen. Diese Prüfungen sind sicher "
            "und lehnen kaum echte Mails ab.",
        steps=["$ sudo postconf -e 'smtpd_helo_required = yes'",
               "In smtpd_recipient_restrictions nach reject_unauth_destination ergänzen: reject_invalid_helo_hostname, "
               "reject_non_fqdn_helo_hostname, reject_non_fqdn_sender, reject_non_fqdn_recipient, "
               "reject_unknown_sender_domain, reject_unknown_recipient_domain, reject_unauth_pipelining",
               "$ sudo postfix check && sudo systemctl reload postfix"], effort="15 Min")),
    (r"^mail\|Kein Reverse-DNS-Eintrag", dict(
        why="Große Anbieter (Gmail, Outlook, GMX) lehnen Mails von IPs ohne Reverse-DNS ab oder sortieren sie als Spam.",
        steps=["Im Kundenbereich des Server-Anbieters (bei netcup: SCP → Server → Netzwerk → rDNS) für die IP den "
               "Servernamen eintragen, z. B. mail.example.de.",
               "Der Name muss per A-Eintrag wieder auf dieselbe IP zeigen."], effort="15 Min")),
    (r"^mail\|Reverse-DNS passt nicht in beide Richtungen|^mail\|Reverse-DNS und Servername", dict(
        why="Empfangende Server prüfen, ob IP → Name → IP zusammenpasst und zum HELO-Namen passt. Abweichungen "
            "erhöhen die Spam-Bewertung.",
        steps=["Reverse-DNS beim Anbieter, A-Eintrag des Namens und Postfix-myhostname auf denselben Namen bringen.",
               "$ sudo postconf -e 'myhostname = mail.example.de' && sudo systemctl reload postfix"], effort="15 Min")),
    (r"^mail\|Server-IP steht auf Sperrlisten", dict(
        why="Andere Mailserver lehnen Mails dieses Servers ab oder stufen sie als Spam ein. Meist wurde vom Server "
            "Spam verschickt – über ein gekapertes Postfach, ein Kontaktformular oder eine gehackte Website.",
        steps=["Ursache zuerst: mailq | tail -1 und grep 'sasl_username' /var/log/mail.log | awk '{print $NF}' | sort | uniq -c | sort -rn | head",
               "Gefundenes Postfach: Passwort ändern, Warteschlange leeren (postsuper -d ALL deferred nach Prüfung).",
               "Danach austragen lassen: https://check.spamhaus.org, https://www.spamcop.net/bl.shtml, https://psbl.org"],
        effort="1 Std")),
    (r"^mail\|\d+ Mails in der Warteschlange", dict(
        why="Eine volle Warteschlange heißt meist: der Server verschickt gerade Spam (gekapertes Postfach, Formular, "
            "Website) – oder ein Zielserver nimmt dauerhaft nichts an.",
        steps=["$ mailq | head -40",
               "Absender mit den meisten Mails stehen oben in den Details. Ist es ein Postfach: Passwort sofort ändern.",
               "Mail ansehen: sudo postcat -q QUEUE-ID | head -60",
               "Spam löschen (nach Prüfung!): sudo postqueue -p | awk '/absender@domain/ {print $1}' | tr -d '*!' | sudo postsuper -d -"],
        effort="1 Std")),
    (r"^mail\|Keine DKIM-Signatur", dict(
        why="Ohne DKIM können Empfänger nicht prüfen, ob eine Mail wirklich von deinem Server kommt. Gmail und Outlook "
            "verlangen DKIM inzwischen für zuverlässige Zustellung.",
        steps=["Virtualmin: Email Settings → DomainKeys Identified Mail → Enabled, Domains auswählen, speichern.",
               "Liegt das DNS nicht auf dem Server, den angezeigten TXT-Eintrag beim DNS-Anbieter eintragen."],
        effort="15 Min")),
    (r"^mail\|DKIM-Schlüssel fehlt im DNS", dict(
        why="Der Server signiert die Mails, aber der öffentliche Schlüssel steht nicht im DNS – die Signatur gilt dann als "
            "ungültig, und DMARC schlägt fehl.",
        steps=["Zuerst je Domain entscheiden: Verschickt sie Mails? Hinter jeder Domain steht, wie viele Mails mit diesem "
               "Absender im Mail-Protokoll stehen. Auch Kontaktformulare von WordPress & Co. zählen als Versand.",
               "A) Domain verschickt Mails → DKIM einrichten: Virtualmin → Email Settings → DomainKeys Identified Mail → unten "
               "steht der DNS-Eintrag; beim DNS-Anbieter (bzw. Virtualmin → DNS Settings) einen TXT-Eintrag "
               "SELECTOR._domainkey mit diesem Wert anlegen. Prüfen: dig +short TXT SELECTOR._domainkey.DOMAIN",
               "B) Domain verschickt nie Mails → als „sendet nie“ kennzeichnen. Dann können Spammer sie nicht als Absender "
               "missbrauchen, und ubusec verlangt kein DKIM mehr. Den vorhandenen SPF-TXT-Eintrag (beginnt mit v=spf1) "
               "ersetzen durch:  v=spf1 -all",
               "Dazu für B passend: TXT-Eintrag _dmarc.DOMAIN mit  v=DMARC1; p=reject;  – und, wenn die Domain auch keine "
               "Mails empfängt (keine Postfächer), ein „Null-MX“: MX-Eintrag mit Priorität 0 und Ziel „.“.",
               "In Virtualmin: Domain wählen → DNS Settings → DNS Records → den TXT-Eintrag mit v=spf1 bearbeiten. Liegt das "
               "DNS beim Anbieter (z. B. netcup), dort im DNS-Bereich der Domain.",
               "Prüfen: dig +short TXT DOMAIN – danach meldet ubusec die Domain als „ohne Mailversand“ (Info)."],
        effort="15 Min")),
    (r"^mail\|fail2ban schützt die Mail-Anmeldung nicht", dict(
        why="Bots probieren rund um die Uhr Passwörter für Postfächer aus. Wird eins erraten, verschickt der Server Spam "
            "und landet auf Sperrlisten.",
        steps=["In /etc/fail2ban/jail.local ergänzen:",
               "[postfix-sasl]\\nenabled = true\\n\\n[dovecot]\\nenabled = true",
               "$ sudo systemctl reload fail2ban && sudo fail2ban-client status"], effort="15 Min")),
    (r"^sites\|DNSSEC-Fehler", dict(
        why="Bei der Registry ist ein DNSSEC-Schlüssel (DS-Eintrag) hinterlegt, der nicht zu den Signaturen der Zone passt. "
            "Prüfende Resolver (Google, Cloudflare, viele Provider und Mailserver) antworten dann mit SERVFAIL – "
            "Website und Mail sind für sie nicht erreichbar, für andere schon. Das wirkt oft zufällig.",
        steps=["Prüfen: dig @1.1.1.1 DOMAIN SOA (SERVFAIL) und dig @1.1.1.1 +cd DOMAIN SOA (Antwort) – und "
               "https://dnsviz.net/d/DOMAIN/dnssec/",
               "Beim DNS-Anbieter bzw. Registrar: DNSSEC entweder korrekt aktivieren oder den DS-Eintrag bei der Registry "
               "löschen lassen.",
               "Nach der Korrektur dauert es bis zur TTL des DS-Eintrags (oft 1 bis 24 Stunden), bis alle Resolver wieder antworten."],
        effort="prüfen")),
    (r"^sites\|Domain über öffentliche DNS-Resolver nicht auflösbar", dict(
        why="Öffentliche Resolver erhalten keine gültige Antwort für die Domain – sie ist für einen Teil der Besucher "
            "und Mailserver nicht erreichbar.",
        steps=["Nameserver prüfen: dig NS DOMAIN und whois DOMAIN | grep -i 'name server'",
               "https://dnsviz.net/d/DOMAIN/dnssec/ zeigt, wo die Kette bricht."], effort="prüfen")),
]

_COMPILED = [(re.compile(p), h) for p, h in _H]

GENERIC = dict(why="", steps=[], effort="prüfen")


def hint_for(module, message, details=()):
    key = f"{module}|{message}"
    for rx, h in _COMPILED:
        if rx.search(key):
            return h
    fix = [d.split(":", 1)[1].strip() for d in details if d.startswith("Beheben")]
    return dict(GENERIC, steps=[f"$ {f}" for f in fix])
