# Änderungen

Alle nennenswerten Änderungen an ubusec. Versionen folgen dem Schema MAJOR.MINOR.PATCH.

## 1.6.11 – unveröffentlicht

- **Anmeldeprotokoll erkennt deine Adressen.** „Anmeldeprotokoll ansehen“ ordnet jede Anmeldung ein: deine aktuelle
  Verbindung (erkannt über die SSH-Verbindung, über die auch der Tunnel zur Weboberfläche läuft), gemerkte Adressen
  und – bei wechselnder Heim-IP – Adressen desselben Anbieters (über den Rückwärts-Namen, z. B. kabelplus.at).
  Unbekannte Adressen sind gelb markiert und haben den Knopf „Das bin ich – merken“ (mit Bezeichnung, z. B.
  „Zuhause“). Neue Liste unter Einstellungen → Eigene Adressen, Einträge lassen sich dort entfernen.
- Weboberfläche: „--accept“ und andere Befehle mit zwei Bindestrichen werden nicht mehr zu einem langen Strich
  zusammengezogen (Schrift-Ligatur abgeschaltet).
- Befundzeile: „✓ behoben“ und „⚡ per Klick behebbar“ stehen direkt hinter der Meldung und schieben die Aufwandsangabe
  nicht mehr in eine eigene Zeile.
- chkwtmp: Hinweis und „Was jetzt?“ passen zum neuen Anmeldeprotokoll (statt „ausblenden“).
- Projektseite: neue Abschnitte und Bilder (Prüfen, Ändern, „Vorsicht eingebaut“), Prüfliste ergänzt.

## 1.6.10 – 2026-12-26

- **Baseline ansehen und Übernahmen zurücknehmen.**
  - Neue Seite Einstellungen → Baseline: zeigt je Bereich, was als „bekannt und gewollt“ gespeichert ist (Benutzer,
    sudo-Regeln, SSH-Schlüssel, Ports, Cronjobs, Dienste, SUID-Dateien), mit Datum der letzten Übernahme. Passwörter in
    Cronjob-Zeilen sind unkenntlich gemacht. Auf dem Server: `sudo ubusec --baseline-show [BEREICH]`.
  - Vor jeder Übernahme sichert ubusec den bisherigen Stand (`/root/ubusec/baseline/`, die letzten 10; bei „dateien“
    auch die rkhunter- und AIDE-Datenbank). Die Seite listet die letzten Übernahmen (wann, was, von wem) und bietet
    „Zurücknehmen“; auf dem Server `sudo ubusec --accept-undo [BEREICH]`. Danach meldet der nächste Scan die damals
    übernommenen Änderungen wieder.
  - Auch `--init-baseline` (kompletter Neuanfang) sichert vorher alle Bereiche; jeder lässt sich danach einzeln
    zurücknehmen.
- **Meldungen mit hohem Risiko lassen sich nicht mehr ausblenden.** Betroffen: alles der Stufen Hoch und Kritisch,
  alle Meldungen aus Baseline, Virenscan, Rootkit-Suche und Integritätsprüfung (außer Info) sowie Webshell-Verdacht,
  Prozesse aus temporären Verzeichnissen, öffentlich abrufbare Schlüsseldateien. Dort gibt es keinen Knopf
  „Als Fehlalarm ausblenden“ mehr, der Server lehnt es ab, und vorhandene Einträge in der Fehlalarm-Liste greifen bei
  ihnen nicht mehr (die Liste kennzeichnet sie mit „Wirkt nicht mehr“).
- **chkrootkit (chkwtmp):** neuer Knopf „Anmeldeprotokoll ansehen“ – zeigt die Einträge rund um den gelöschten Eintrag
  und die letzten 30 Anmeldungen, Neustarts und Abstürze (`last -x`) mit Lesehilfe direkt in der Weboberfläche.
- **Webmin/Usermin öffentlich erreichbar:** ubusec prüft jetzt, ob Zwei-Faktor-Anmeldung und Webmins eigene Sperre
  gegen Passwort-Rater eingerichtet sind – dann nur noch „niedrig“. Neuer Knopf „Sperre gegen Passwort-Rater schärfen“
  (Webmin und Usermin: 5 Fehlversuche → 1 Stunde gesperrt, Fehlversuche ins Systemprotokoll; strengere eigene Werte
  bleiben). Neuer Hinweis für Server ohne feste IP-Adresse: Zwei-Faktor, Sperre, Usermin abschalten, SSH-Tunnel.
- **DKIM-Schlüssel fehlt:** Hinter jeder Domain steht, wie viele Mails mit diesem Absender im Mail-Protokoll stehen.
  Domains, die per SPF `v=spf1 -all` als „sendet nie Mails“ gekennzeichnet sind, verlangen kein DKIM mehr (Info).
  Der Hinweis erklärt beide Wege (DKIM einrichten oder „sendet nie“ mit SPF, DMARC und Null-MX).
- **Baseline nur noch je Bereich übernehmen – „alles auf einmal“ gibt es nicht mehr.** Bisher bestätigte
  „Baseline übernehmen“ bzw. `ubusec --accept` alle sieben Bereiche gleichzeitig (Benutzer, sudo, SSH-Schlüssel, Ports,
  Cronjobs, Dienste, SUID) und dazu rkhunter und AIDE – wer nur einen neuen Port bestätigen wollte, segnete ein
  übersehenes fremdes Konto mit ab.
  - Weboberfläche: jeder Baseline-Befund hat seinen eigenen Knopf „Diesen Bereich übernehmen“; AIDE- und
    rkhunter-Dateiänderungen „Dateiänderungen übernehmen“. Der Sammelknopf in den Empfehlungen entfällt.
  - Kommandozeile: `ubusec --accept` **ohne Angabe übernimmt nichts** mehr, sondern zeigt die offenen Änderungen je
    Bereich. Übernehmen: `ubusec --accept ports` bzw. `--accept users,authkeys`; `--accept dateien` für rkhunter/AIDE.
  - Jeder Bereich merkt sich sein eigenes Datum („Neue Ports seit …“).
  - `--init-baseline` verlangt bei bestehender Baseline eine Bestätigung (Eingabe „ALLES“ bzw. `--yes`).
  - Behoben: `--install --with-aide` legte bei fehlender AIDE-Datenbank stillschweigend die ganze Baseline neu an –
    jetzt nur noch AIDE.
- **„Alle wieder anzeigen“** bei den ausgeblendeten Fehlalarmen (Einstellungen): blendet alle Meldungen auf einmal
  wieder ein. Die bisherige Liste wird vorher im Sicherungsordner unter `fehlalarme/` gesichert.
- Behoben: Nach „Wieder anzeigen“ bei einem ausgeblendeten Fehlalarm meldete die Einstellungsseite manchmal „Die Liste ist
  für die Weboberfläche nicht lesbar“ – die neu geschriebene Liste bekam ihre Rechte erst einen Moment zu spät.
- **CVE-Prüfung ohne Fehlalarme bei behobenen USNs:** Ist das Programm `pro` vorhanden, gleicht ubusec jede von
  OpenSCAP gefundene USN mit `pro fix --dry-run` ab. Meldet Ubuntu sie als behoben oder nicht betroffen, zählt sie
  nicht mehr als offen (eigene Info-Meldung). Typische Ursache der Abweichung: Reste entfernter Pakete (dpkg-Status
  „rc“) mit alter Versionsnummer – die Info-Meldung nennt sie samt Befehl zum Entfernen.
- Nach „Sicherheitsupdates jetzt einspielen“ wird neben den Updates auch die CVE-Prüfung automatisch wiederholt –
  erledigte USN-Meldungen verschwinden damit sofort.
- **Ubuntu-Sicherheitsmeldungen verständlich:** Jede USN-Nummer ist ein Link zur Beschreibung bei Ubuntu, jede
  CVE-Nummer ein Link zu cve.org. Hinter jeder USN steht kurz auf Deutsch, was das betroffene Paket ist und wie wichtig
  es auf einem Server ist (z. B. „GCC, der C-/C++-Compiler – auf Servern nur zum Übersetzen von Programmen nötig“).
  Neuer Hinweis für USN-Meldungen der Stufen Medium und Low (was eine USN ist, wie man sie behebt).
- Weboberfläche: 8 statt 4 Bearbeitungs-Threads; die harmlose Warnung „waitress.queue: Task queue depth is 1“ erscheint
  nicht mehr im Journal.
- Kernel-Parameter: Steht `fs.suid_dumpable` auf 2, weil apport es bei jedem Dienststart zurücksetzt, sagt die Meldung
  das jetzt dazu (mit Verweis auf „Absturzberichte (apport) aktiv“ und dessen Knopf).

## 1.6.9 – 2026-12-26

- **Behobene Punkte verschwinden von selbst.** Nach einer Korrektur auf Knopfdruck prüft ubusec den Bereich des
  Befunds automatisch neu (nach „Rückgängig machen“ ebenso). Bis dahin trägt der Befund sofort ein „✓ behoben“ und
  ist abgeblendet. „Als Fehlalarm ausblenden“ ist für erledigte Punkte nicht mehr nötig – und auch nicht gedacht:
  Es würde das Problem dauerhaft verstecken, falls es wiederkommt. Läuft gerade ein Scan, bestätigt der nächste
  Prüflauf das Ergebnis.
- **„⚡ per Klick behebbar“** steht jetzt schon in der zugeklappten Zeile jedes Befunds, für den es einen Knopf gibt.
  In den Empfehlungen und in Berichten zeigt der Filter „⚡ nur per Klick behebbare“ nur diese Punkte (wird gemerkt).
- **Knopf „HTTP auf HTTPS umleiten“ korrigiert.**
  - Mit `--fix-wellknown` legte Virtualmin die Weiterleitung so an, dass Unterseiten verloren gingen
    (`http://…/kontakt` → Startseite). Jetzt: `RedirectMatch ^/(?!\.well-known)(.*)$ → https://DOMAIN/$1` –
    Unterseiten bleiben erhalten, /.well-known bleibt für Let's Encrypt frei; kennt Virtualmin das nicht, eine einfache
    Weiterleitung von /.
  - Eine frühere Weiterleitung dieser Art ersetzt der Knopf. „Rückgängig machen“ fand sie bisher nicht (Virtualmin
    speichert sie unter einem anderen Pfad) – jetzt merkt sich ubusec den tatsächlichen Pfad.
  - Geprüft werden Startseite und Unterseite, über IPv4 und IPv6, einschließlich des Ziels. Passt etwas nicht, wird
    alles zurückgenommen.
  - Neue Prüfung: „HTTP→HTTPS-Weiterleitung verwirft Unterseiten“ (mit Knopf). Anleitung ohne `--fix-wellknown`.
- **Ältere Berichte kennzeichnen überholte Bereiche.** Wurde ein Bereich später erneut geprüft, steht in dem
  älteren Bericht dort „Dieser Bereich wurde danach erneut geprüft“ mit Link zum aktuellen Stand; die Meldungen von
  damals sind abgeblendet und ohne Korrektur-Knöpfe. Bisher führte z. B. ein Klick auf eine Kachel der Übersicht in
  den letzten Vollscan, der längst erledigte Punkte anderer Bereiche noch wie offen zeigte.
- **Linux Malware Detect schafft große Server jetzt vollständig.**
  - Bilder, Videos, Audio, PDFs und Schriften überspringt maldet (eigene Liste in `ignore_file_ext`, Einträge des
    Administrators bleiben). maldet sucht Web-Malware in Code; ClamAV prüft die Mediendateien weiter. `.ico` und
    `.svg` bleiben drin, weil darin Code versteckt wird. Abschalten: `MALDET_SKIP_MEDIA=0` in `/etc/ubusec/ubusec.conf`.
  - Vollscan reihum: Ordner, die beim letzten Mal am Zeitbudget scheiterten, kommen beim nächsten Vollscan zuerst
    dran. Bisher verbrauchte ein großer Ordner vorn im Alphabet jedes Mal die ganzen 6 Stunden, die übrigen wurden
    nie geprüft.
  - Eigener Hinweis zur Meldung „Zeitbudget aufgebraucht“ (mit Befehlen, um große Ordner zu finden).
  - Neu in den Einstellungen (Scan-Einstellungen → Linux Malware Detect): „Bilder, Videos, Audio, PDFs und Schriften
    überspringen“ und die Höchstdauer im Vollscan (2–24 Stunden) – bisher nur über `/etc/ubusec/ubusec.conf`.

## 1.6.8 – 2026-12-26

- **ubusec lässt sich jetzt in der Weboberfläche aktualisieren.** Unter Werkzeuge erscheint bei einer neuen Version
  der Knopf „Jetzt auf … aktualisieren“. Er macht dasselbe wie `sudo ubusec --update`: Paket von GitHub laden,
  SHA256-Prüfsumme prüfen, installieren.
  - Das Update läuft als eigener Dienst (`ubusec-selfupdate`) und übersteht so den Neustart der Weboberfläche;
    die Seite zeigt den Fortschritt, lädt sich danach von selbst neu und zeigt Ergebnis und Protokoll.
  - Eingespielt wird nur genau die Version, die auf der Seite angezeigt wurde. Ist auf GitHub inzwischen eine
    andere die neueste, bricht das Update ab. Während eines Scans ist es gesperrt.
  - Wer das Update angestoßen hat, steht im Protokoll (`UBUSEC AKTUALISIEREN`). ubusec aktualisiert sich weiterhin
    nie von selbst.
- **15 weitere Korrekturen auf Knopfdruck** (jeweils mit Sicherung, Prüfung und „Rückgängig machen“, wo das möglich ist):
  - **WordPress-Plugins und -Themes aktualisieren** – ein Knopf je Website, über wp-cli als Website-Benutzer. Vorher
    sichert ubusec die betroffenen Plugin-/Theme-Ordner und die Datenbank (`wp db export`, landet direkt im
    Sicherungsordner, nie im Webordner). Liefert die Website danach einen Serverfehler, kommen die alten Fassungen
    sofort zurück; „Rückgängig machen“ stellt die Ordner wieder her. Premium-Erweiterungen ohne Eintrag im
    WordPress-Verzeichnis bleiben fürs Backend.
  - WordPress: PHP-Dateien in wp-includes sperren (Regeln der Härtungsanleitung; nicht bei Multisite).
  - Verzeichnisauflistung abschalten (`Options -Indexes` im betroffenen Ordner).
  - Roundcube: Installer in der Konfiguration abschalten; Protokollordner sperren.
  - Diese .htaccess-Korrekturen prüfen danach mit einem Aufruf, ob Apache sie beachtet (AllowOverride) – sonst
    nehmen sie sich selbst zurück und sagen, warum.
  - Apache: ServerTokens Prod, ServerSignature Off, TraceEnable Off (`conf-available/zz-ubusec-hardening.conf`).
  - Sicherheits-Header je Domain: HSTS (1 Jahr, ohne Subdomains), X-Content-Type-Options, Referrer-Policy und
    X-Frame-Options – eingebunden in die VirtualHosts der gewählten Domain, nicht bei Collabora-/Office-Proxys.
    Eigene Header von Anwendungen wie Nextcloud gelten weiter.
  - PHP: der php.ini-Knopf schaltet jetzt auch `display_errors` und `allow_url_include` ab.
  - Let's-Encrypt-Zertifikat erneuern (Virtualmin bzw. certbot).
  - Spamfilter einer Domain in Virtualmin einschalten.
  - MySQL/MariaDB: anonyme Benutzer und leere Testdatenbank entfernen (wie `mysql_secure_installation`;
    eine benutzte Testdatenbank bleibt).
  - authorized_keys auf 600 setzen.
  - Ausstehende Sicherheitsupdates jetzt einspielen (unattended-upgrade).
  - Neustart nach Updates für 04:30 planen („Rückgängig machen“ bricht ihn ab).
  - apport abschalten; selten genutzte Netzwerkprotokolle (dccp, sctp, rds, tipc) sperren.
- **Neue Prüfungen:** selten genutzte Netzwerkprotokolle nicht gesperrt (Lynis NETW-3200), apport aktiv (erklärt,
  warum `fs.suid_dumpable` manchmal wieder auf 2 steht), Redis ohne Passwort (hoch, wenn von außen erreichbar).
- Plugin- und Theme-Updates, Sicherheitsupdates und Zertifikate dürfen bis zu 30 Minuten laufen (statt 5).

## 1.6.7 – 2026-12-26

- **Neue WordPress-Prüfungen** (angelehnt an die Härtungsmaßnahmen, die Plesk anbietet):
  - Sicherheitsschlüssel in wp-config.php fehlen, sind die Platzhalter „put your unique phrase here“ oder zu kurz
    (mittel); Hinweis mit `wp config shuffle-salts`.
  - PHP-Dateien in wp-includes direkt aufrufbar (niedrig); Hinweis mit den .htaccess-Regeln aus der WordPress-Härtungsanleitung.
  - PHP-Ausführung im Cache-Ordner `wp-content/cache` nicht gesperrt (niedrig), wie beim Upload-Ordner mit Befehl.
  - Autorenscan: `/?author=1` leitet auf `/author/<anmeldename>/` weiter (niedrig, zusammen mit der Benutzerliste über
    /wp-json); Hinweis mit der Sperrregel.
  - Administrator mit dem Standardnamen „admin“ (niedrig, über wp-cli); Hinweis zum Umzug auf ein neues Konto mit
    `wp user delete --reassign`.
  - wp-cron: Läuft es nur bei Seitenaufrufen, erscheint ein Hinweis; ist `DISABLE_WP_CRON` gesetzt, aber kein
    Cronjob vorhanden, eine Warnung (mittel) – dann laufen keine geplanten Aufgaben (Mails, Beiträge, Updates).
- **Neu auf Knopfdruck: „wp-cron über einen Cronjob ausführen“.** ubusec legt für den Website-Benutzer einen Cronjob
  an (alle 5 Minuten, mit der PHP-Version der Domain; mit wp-cli `wp cron event run --due-now`, sonst `wp-cron.php`),
  führt ihn einmal zur Probe aus und ergänzt erst danach `define('DISABLE_WP_CRON', true);` in wp-config.php.
  Schlägt der Probelauf fehl, bleibt alles unverändert. „Rückgängig machen“ stellt Crontab und wp-config.php wieder her.
- **16 neue Korrekturen auf Knopfdruck** (jeweils mit Sicherung, Prüfung und „Rückgängig machen“, außer bei Neustarts):
  - fail2ban gegen die Collabora-Angriffe einrichten – Filter und Jail (passend zu firewalld bzw. nftables), Test mit
    `fail2ban-client -t`, bekannte Angreifer aus den Zugriffsprotokollen werden sofort für eine Woche gesperrt.
  - fail2ban für die Mail-Anmeldung: Jails `postfix-sasl` und `dovecot` einschalten.
  - Dienste mit alten Bibliotheken neu starten (ohne dbus, systemd-logind, ssh und ubusec selbst).
  - Nextcloud-Hilfsprogramm (z. B. notify_push) bzw. alte Collabora-Version nach einem App-Update neu starten.
  - Automatische Sicherheitsupdates einschalten (`20auto-upgrades`, apt-Timer).
  - ClamAV-Signaturdienst `clamav-freshclam` einschalten.
  - Nextcloud `config.php` und Mautic `local.php` vor anderen Benutzern schützen.
  - Nextcloud-Updater vorbereiten: Besitzer und Schreibrechte im Programmordner richten (Datenordner unberührt,
    alte Werte werden zum Zurücknehmen gemerkt).
  - Debug-Modus abschalten: Nextcloud (`occ config:system:set debug false`) und WordPress (`WP_DEBUG_DISPLAY false`).
  - WordPress: PHP im Cache-Ordner sperren, Sicherheitsschlüssel neu erzeugen, Autorenscan sperren (Backend bleibt frei).
  - HTTP→HTTPS-Weiterleitung über Virtualmin anlegen und mit einem Aufruf prüfen.
  - Postfix: Anmeldung nur verschlüsselt (`smtpd_tls_auth_only`), verschlüsselter Versand (`smtp_tls_security_level = may`).
  - Postfix: Ergebnisfilter `=127.0.0.[2..11]` für Spamhaus-Sperrlisten.
- **Alle Sicherungen an einem Ort: `/root/ubusec`** – in den Einstellungen (Scan → Sicherungen) frei wählbar.
  - `korrekturen/` – Sicherungen der Korrekturen auf Knopfdruck (bisher `/var/lib/ubusec/fixes/<id>/`), auch die in die
    Sicherung verschobenen Dateien; `ssh-schluessel/` – frühere authorized_keys (bisher `/var/lib/ubusec/ssh-backup`);
    `quarantaene/` und `beweise/` – für die Befehle in den Hinweisen (bisher `/root/quarantaene`, `/root/beweise`).
  - Vorhandene Sicherungen werden beim Update automatisch dorthin verschoben; „Rückgängig machen“ funktioniert weiter.
  - Wird der Ordner geändert, zieht ubusec den Inhalt um. System-, Temp- und Webordner sind nicht erlaubt; der Ordner
    ist nur für root lesbar und vom Virenscan und von AIDE ausgenommen (sonst würden gesicherte Schadprogramme
    gemeldet). Die Befehle in den Hinweisen nennen den eingestellten Ordner.
- Behoben: Der Knopf „wp-cron über einen Cronjob ausführen“ wurde vom Dienst abgelehnt (fehlte in der Liste der
  erlaubten Korrekturen).

- **Kein Einbruchsalarm mehr nach Updates von Nextcloud-Apps mit eigenem Programm (z. B. notify_push).** Das Update
  ersetzt die Programmdatei, der laufende Prozess zeigt dann auf die alte, gelöschte Version – bisher „Prozesse laufen
  aus gelöschten Dateien“ (hoch). Liegt am selben Ort unter `apps/<app>/bin/` wieder eine Datei desselben, nicht-root
  Benutzers, meldet ubusec das jetzt nur noch als Hinweis „läuft nach einem App-Update noch in der alten Version“ mit
  Dienstname und Befehl zum Neustart.

## 1.6.6 – 2026-12-11

- **fail2ban-Hinweis zu den Collabora-Angriffen: `backend = auto` in der Jail.** Ohne diese Zeile liest fail2ban
  auf neueren Ubuntu-Versionen nur das systemd-Journal und sieht die Apache-Protokolle nicht – der Status zeigt
  dann „Journal matches“ statt „File list“, und es wird nie gesperrt.
- **fail2ban-Filter korrigiert:** fail2ban entfernt Datum und Uhrzeit aus der Zeile, bevor der Filter greift; aus
  `[06/Dec/2026:00:08:48 +0100]` werden leere Klammern. Der Filter verlangte dort mindestens ein Zeichen und erkannte
  deshalb keinen Angriff. Er akzeptiert jetzt auch leere Klammern (`\[[^\]]*\]`).
- Der Hinweis nennt außerdem, wie die bereits gemeldeten Angreifer einmal von Hand gesperrt werden
  (`fail2ban-client set collabora-proxy banip <IP>`) – fail2ban wertet Protokollzeilen, die es schon gelesen hat,
  nicht nachträglich aus.

## 1.6.5 – 2026-12-11

- **Korrigierter fail2ban-Filter im Hinweis zu den Collabora-Angriffen.** Der bisherige Filter suchte den
  Schadcode nur hinter `proxy.php`; die Angriffe setzen ihn aber davor (`/x$(…)x/../apps/richdocumentscode/proxy.php`)
  und wurden deshalb nicht gesperrt. Der neue Filter erkennt beide Formen, auch URL-kodiert, und lässt normale
  Collabora-Zugriffe in Ruhe. Der Hinweis zeigt Filter und Jail jetzt vollständig, mit `banaction` für firewalld und
  dem Testbefehl `fail2ban-regex`.

## 1.6.4 – 2026-12-10

- **Built-in CODE Server (Nextcloud Office): aktiv ausgenutzte Lücke CVE-2026-110447.** Über proxy.php lassen sich ohne
  Anmeldung Befehle ausführen; Angreifer legen damit eine PHP-Hintertür im App-Ordner an.
  - Kritisch, wenn `richdocumentscode` älter als 26.4.303 ist.
  - Kritisch, wenn im App-Ordner eine Hintertür liegt (`CyRoute_*.php`, `shx*.php`, `shrf*.php` oder eine PHP-Datei,
    die Befehle aus `$_GET`/`$_POST` ausführt).
  - Die Zugriffsprotokolle der Websites werden nach Angriffsversuchen durchsucht: angreifende Adressen mit Zeitraum,
    ob Hintertüren aufgerufen wurden und ob sie geantwortet haben (Status 200 → kritisch, sonst „abgewiesen“).
  - Hinweise mit Befehlen zum Aktualisieren, Sperren der Angreifer (firewalld, ufw, fail2ban-Filter) und zum
    Vorgehen, falls eine Hintertür gefunden wird.
- **SQL-Injection-Erkennung: keine Fehlalarme mehr bei Eingaben, die nur in einer Bedingung stehen.** Vergleiche
  (`isset($_GET['x']) && $_GET['x'] === '1'`, `!empty(...)`) ergeben true/false, und bei `Bedingung ? 'A' : 'B'`
  sowie `match (...) { ... => 'A' }` landen nur die festen Ergebnisse im SQL – die Eingabe selbst nicht. Weiter
  gemeldet wird, wenn die Eingabe in einem der Zweige steht (`isset($_GET['f']) ? $_GET['f'] : '1=1'`, `$_POST['q'] ?: 'x'`).

## 1.6.3 – 2026-11-30

- **Genauere SQL-Injection-Erkennung in eigenem PHP-Code.** Statt einer Zeilen-Regel („$_POST und SQL in derselben
  Zeile“) zerlegt ubusec den Code jetzt in Bestandteile, verfolgt Benutzereingaben über Zuweisungen – auch über
  mehrere Zeilen – und prüft nur den SQL-Text, der an die Datenbank geht.
  - Nicht mehr gemeldet: vorbereitete Anweisungen mit festem SQL-Text und Platzhaltern, bei denen die Werte über
    execute(), bindValue(), bindParam(), bind_param() oder $wpdb->prepare() übergeben werden; Werte, die mit (int),
    intval() o. Ä. zur Zahl gemacht, mit quote() maskiert oder aus einer festen Auswahl (match, Zuordnungsliste)
    genommen werden; Kommentare und HTML.
  - Weiter gemeldet (hoch): Eingaben, die in den SQL-Text verkettet oder eingesetzt werden – auch innerhalb von
    prepare() und über Variablen wie $sql –, bei query(), exec(), mysqli_query(), mysql_query() oder $wpdb-Abfragen
    ohne $wpdb->prepare(); maskierte Werte, die im SQL ohne Anführungszeichen stehen.
  - Neu (mittel, „prüfen“): Spalten- oder Tabellennamen aus Eingaben (z. B. ORDER BY $sort), weil Platzhalter dort
    nicht greifen.
  - Jede Stelle nennt den Grund, z. B. „$_GET['id'] im SQL-String verkettet“ oder „SQL-Text in $sql enthält $where
    (aus $_GET['filter'])“.
  - Testdateien mit sicheren und unsicheren Beispielen: `python3 tests/test_sqli.py`.

## 1.6.2 – 2026-11-29

- **Collabora nach einem App-Update kein Einbruchsalarm mehr:** Aktualisiert Nextcloud den Built-in CODE Server,
  läuft die alte Version weiter aus ihrem /tmp-Ordner, dessen Name nicht mehr zur neuen Datei passt. ubusec bestätigt
  die Prüfsumme jetzt über den laufenden AppImage-Prozess. Statt „Prozesse laufen aus temporären Verzeichnissen“
  (kritisch), „Prozesse aus gelöschten Dateien“, „ELF in /tmp“ und chkrootkit „Linux.Xor.DDoS“ (hoch) erscheint
  nur noch der Hinweis „läuft nach einem App-Update noch in der alten Version“ mit dem Befehl zum Neustart.
  Das gilt auch, wenn gerade kein Collabora-Dokumentprozess läuft, sondern nur noch das alte AppImage
  (dann verschwindet auch „Versteckte Dateien in /tmp: .DirIcon“).
- **ClamAV:** Auch die Signatur-Sicherung von Linux Malware Detect (`/usr/local/maldetect/sigs.old`) wird
  übersprungen – `rfxn.yara` dort wurde als „Html.Downloader.Satan“ gemeldet (Fehlalarm).

## 1.6.1 – 2026-11-23

- **Statusfeld der Übersicht:** Bei „in Ordnung“ lief der Zustand in die Zeitangabe hinein oder brach um. Die Kacheln
  zeigen die Zeit seit der letzten Prüfung jetzt kurz (36 min, 5 h, 3 Tg.); die lange Form steht im Tooltip.
- **Werkzeuge:** Ist ein neuerer Stand installiert als die zuletzt veröffentlichte Version, steht dort ein Hinweis
  statt „ubusec ist aktuell“.
- Projektseite in der neuen Gestaltung mit neuen Screenshots.

## 1.6.0 – 2026-11-23

- **Neue Gestaltung der Weboberfläche** im Stil einer Gerätefront: graues Gehäuse, dunkle Kopfzeile mit dem
  Servernamen, Messwerte in Festbreitenschrift, Farbe nur für Zustand und Schweregrad.
  - Die Übersicht zeigt je Prüfbereich eine Zustandsanzeige (LED) mit offenen Punkten und dem Alter der letzten
    Prüfung; ein Klick führt direkt zum Bereich im Bericht.
  - Die Prüfplakette zeigt, wann der nächste Vollscan fällig ist; ihr Ring hat die Farbe des Ergebnisses. Ist kein
    Vollscan eingeplant, ist sie gestrichelt und verweist auf den Zeitplan.
  - Werkzeuge zeigen ihren Zustand als LED, die Anmeldung hat ein Typenschild wie die Kopfzeile.
  - Lange Bereichsnamen werden auf dem Handy getrennt statt abgeschnitten; helle und dunkle Darstellung folgen
    der Systemeinstellung.
  - Schriften: Barlow, Barlow Semi Condensed und Red Hat Mono (SIL Open Font License, mitgeliefert, keine externen
    Quellen).

## 1.5.22 – 2026-11-21

- **Vollscan scheitert nicht mehr am Zeitlimit ohne Bericht.** Auf einem Mailserver lief Linux Malware Detect über
  12 Stunden durch Hunderttausende Mail-Dateien; nach 14 Stunden brach systemd den Vollscan ab, und es gab gar keinen
  Bericht.
  - maldet prüft nur noch, wo Web-Malware liegt und ausgeführt werden kann: die Webordner (DocumentRoot aus Apache/nginx
    und die Virtualmin-Pfade `~/public_html` und `~/domains/*/public_html`, wie im maldet-eigenen Tagesscan), `cgi-bin`,
    die tmp-Ordner der Domains und die Temp-Ordner des Systems – statt `/home` und `/var/www` komplett. Postfächer,
    Nextcloud-Datenordner, Backups und Protokolle sind immer ausgenommen; die prüft der Virenscan mit ClamAV. Die Liste
    steht je Scan in `maldet-roots.txt`.
  - maldet hat ein Zeitbudget (`MALDET_MAX_HOURS`, Standard 6 Stunden, und nie mehr, als bis zum Zeitlimit bleibt);
    nicht geschaffte Ordner meldet ubusec als NIEDRIG.
  - Eine Stunde vor dem Zeitlimit beginnt ubusec keinen neuen Bereich mehr und schreibt einen vollständigen Bericht
    über das Geprüfte (MITTEL: welche Bereiche fehlen).
  - Wird ein Scan trotzdem abgebrochen (Zeitlimit, systemctl stop, Neustart), schreibt ubusec einen Teilbericht mit
    allen bis dahin gefundenen Befunden (HOCH: „Scan abgebrochen – Bericht unvollständig“). Teilberichte zählen nicht
    als Vergleichsgrundlage für „neu seit dem letzten Scan“. Bei „Scan abbrechen“ durch den Benutzer bleibt es beim
    bisherigen Verhalten.

## 1.5.21 – 2026-11-21

- **Anmeldung in zwei Schritten.** Erst Benutzername und Passwort, danach – nur wenn für das Konto eingerichtet – der
  Code aus der Authenticator-App auf einer eigenen Seite. Passwort-Manager füllen die erste Seite zuverlässig aus, und
  die App muss erst geöffnet werden, wenn das Passwort stimmt. Zwischen den Schritten gilt niemand als angemeldet; der
  zweite Schritt läuft nach 5 Minuten ab, die Sperre nach 5 Fehlversuchen zählt beide Schritte.
- **Nextcloud: scheiternde Updates vorher erkennen.** ubusec prüft im Programmordner jeder Nextcloud (ohne
  Datenordner), ob Dateien einem anderen Benutzer gehören als `config.php` oder für ihn schreibgeschützt sind. Beides
  lässt den Updater mit „Check for write permissions failed“ abbrechen – typisch nach `occ` als root oder bei der
  TensorFlow-Bibliothek der App Recognize (Rechte 555). Meldung MITTEL mit Beispielen und den passenden
  chown-/chmod-Befehlen.
- Hinweis zu Dovecot nennt zuerst die Einstellung für Dovecot 2.4 (`auth_allow_cleartext`, Ubuntu 26.04) und
  `disable_plaintext_auth` nur noch für 2.3.
- Hinweis zur HTTPS-Weiterleitung korrigiert: Virtualmin kennt kein `modify-web --ssl-redirect`. Richtig ist
  `virtualmin create-redirect --domain … --path / --redirect https://…/ --http --code 301 --fix-wellknown`.
- Hinweis zum Greylisting: Beim selektiven Greylisting über `check_reverse_client_hostname_access` sucht Postfix auch
  nach der nackten IP-Adresse. Eine Regel „IP-Adresse im Namen“ greift dann bei jedem Server – der Hinweis zeigt, wie
  man IP-Schlüssel mit `DUNNO` ausnimmt.

## 1.5.20 – 2026-11-16

- **chkrootkit „chkwtmp“ wird erklärt.** Statt nur „1 deletion(s) between …“ zeigt ubusec, wer in diesem Zeitraum
  angemeldet war, ob ein Neustart daneben liegt und was im Systemprotokoll steht. Bewertet wird nach Ursache: vor der
  Einrichtung des Servers (übernommene Daten) INFO, mit Neustart NIEDRIG, mit Anmeldungen im Zeitraum MITTEL.
- **DNS-Prüfungen sehen, was das Internet sieht.** SPF, DMARC, CAA, MX und DKIM werden jetzt über einen öffentlichen
  Resolver (1.1.1.1, ersatzweise 9.9.9.9) abgefragt. Nutzt der Server sich selbst als Resolver (z. B. BIND für
  Spamhaus), kamen bisher die lokalen Virtualmin-Zonen zurück statt der Einträge beim DNS-Anbieter.
- **Hostnamen des Server-Anbieters** (z. B. v22….ultrasrv.de) werden in den DNS-Prüfungen immer übersprungen, auch wenn
  Virtualmin für sie eine eigene Zone angelegt hat; fehlende HTTPS-Weiterleitung dort ist nur noch INFO.
- **Hinweis zur HTTPS-Weiterleitung** nennt den Befehl `virtualmin modify-web --domain … --ssl-redirect` und den Weg
  über die Oberfläche, der in aktuellen Virtualmin-Versionen tatsächlich existiert.

## 1.5.19 – 2026-11-13

- **ClamAV-Dienst und Mailzustellung abgesichert** (nach einem Vorfall: eingehende Mails blieben stundenlang hängen):
  - ubusec räumt übrig gebliebene Signaturdateien von Linux Malware Detect (`rfxn.*`) aus den ClamAV-Ordnern – vor
    dem Virenscan und nach jedem maldet-Lauf. Eine unlesbare oder verwaiste `rfxn.ndb` ließ clamd beim Start abbrechen;
    systemd startete ihn endlos neu, und die Virenprüfung eingehender Mails (Virtualmin) hing.
  - maldet verändert die ClamAV-Ordner gar nicht mehr: ubusec setzt in `/etc/default/maldet` (wird von maldet
    zuletzt geladen und bei maldet-Updates nicht überschrieben) `scan_clamscan="0"` und `clamav_paths=""`. Bisher
    kopierte maldet seine Signaturen bei jedem Signatur-Update (alle 6 Stunden) wieder nach /var/lib/clamav und lud
    clamd neu, während der Scan sie wieder entfernte – dieses Hin und Her kann clamd beim Neustart erwischen.
  - Neue Meldung HOCH „ClamAV-Dienst antwortet nicht“ mit dem letzten Fehler aus dem Protokoll und einer Anleitung.
  - needrestart startet die ubusec-Dienste nicht mehr neu (`/etc/needrestart/conf.d/ubusec.conf`). Ein Neustart des
    laufenden Vollscans hatte den Neustart-Befehl – und damit das automatische Update – stundenlang blockiert.
  - Zeitlimit je Teilliste beim Scan über den ClamAV-Dienst (30 Minuten), statt unbegrenzt zu warten.
  - Auch bei fest eingestellter Zahl „Parallele Prüfungen“ bleiben zwei Threads des ClamAV-Dienstes für eingehende
    Mails und Uploads frei.
- **E-Mail: selektives Greylisting wird erkannt.** Wer postgrey nur für verdächtige Absender-Server aufruft (ohne
  Reverse-DNS oder mit IP-Adresse im Namen, über eine Restriction-Klasse), bekam bisher fälschlich „Greylisting läuft,
  ist aber nicht eingebunden“. Der Hinweis zum Greylisting nennt außerdem die Wege gegen verspätete Bestätigungscodes.

## 1.5.18 – 2026-11-12

- **AIDE prüft mit mehreren Threads.** AIDE kann das seit Version 0.18 (Ubuntu 24.04 und neuer), nutzt aber
  standardmäßig nur einen. ubusec setzt `num_workers` jetzt auf die Einstellung „Parallele Prüfungen“ bzw.
  automatisch auf einen Thread je CPU-Kern (höchstens 8) – in einer eigenen Datei
  `/etc/aide/aide.conf.d/98_ubusec_workers`, sodass die Prüfregeln unverändert bleiben. Gilt für das Anlegen der
  Datenbank und jede Prüfung. Ältere AIDE-Versionen (Ubuntu 22.04) bleiben bei einem Thread.

## 1.5.17 – 2026-11-12

- **Linux Malware Detect prüft jetzt wirklich parallel.** Ist ClamAV installiert, schob maldet bisher alles an einen
  einzigen clamscan-Prozess – die Einstellung „Parallele Prüfungen“ galt dann nicht, und maldet prüfte zudem doppelt,
  was der Virenscan von ubusec schon parallel mit ClamAV prüft. ubusec lässt maldet jetzt mit seiner eigenen
  Prüfroutine laufen (`scan_clamscan=0`): bis zu 8 Prozesse gleichzeitig, dazu die nur dort verfügbaren
  csig-Signaturen. maldet nimmt dabei seine Signaturen (rfxn.*) wieder aus den ClamAV-Ordnern – jedes Werkzeug prüft
  seine eigenen, keine doppelt. Für die YARA-Regeln von maldet installiert ubusec das kleine Paket `yara`.

## 1.5.16 – 2026-11-11

- **Firewall: ungefiltertes IPv6 wird erkannt.** Hat der Server eine erreichbare IPv6-Adresse, prüft ubusec, ob die
  Firewall auch IPv6 abdeckt (ufw, firewalld, csf, nftables, ip6tables). Gelten die Regeln nur für IPv4 – typisch bei
  Webmins „Linux Firewall“ –, meldet ubusec HOCH samt den über IPv6 offenen Ports und einer Anleitung. Außerdem
  erkennt die Prüfung jetzt auch iptables-Regelsätze mit Standard „ACCEPT“ und abschließender DROP-Regel.
- **AIDE liest große Videos nicht mehr jedes Mal komplett:** Für Video- und Audiodateien (mp4, mov, mkv, webm, mp3,
  wav …) in /home, /var/www und /srv prüft AIDE nur noch Größe, Zeitstempel, Besitzer und Rechte, keine Prüfsumme.
  Ein Upload-Ordner mit Videos kostete sonst bei jedem Vollscan Gigabytes an Lesezugriffen. PHP, JavaScript und
  .htaccess bleiben voll geprüft. Beim ersten Vollscan danach erscheinen die Mediendateien einmalig als geändert
  (im Befund eigens ausgewiesen, nicht als unerklärte Änderung) – danach „Baseline übernehmen“. Versteht eine
  ältere AIDE-Version die Regel nicht, lässt ubusec sie weg.

## 1.5.15 – 2026-11-11

- **Neuer Prüfbereich „E-Mail“** (läuft bei Schnell- und Vollscan mit, einzeln über „Ausgewählte Bereiche“):
  - offenes Relay und zu weit gefasstes `mynetworks`,
  - Verschlüsselung bei Empfang und Versand, Anmeldung nur verschlüsselt, Postfix-Zertifikat (Ablauf, passender
    Name), Dovecot ohne SSL oder mit Klartext-Passwörtern,
  - Spamfilter aktiv und für jede Domain mit Postfächern eingeschaltet (Virtualmin),
  - Greylisting: postgrey läuft, ist aber nicht in Postfix eingebunden – mit Knopf „Korrigieren“ (hängt
    `check_policy_service` an, prüft mit `postfix check`, rückgängig machbar),
  - Sperrlisten: keine eingetragen, Eintrag ohne Ergebnisfilter, und ob Spamhaus dem Server überhaupt antwortet
    (über öffentliche Resolver kommt nur 127.255.255.254 – die Liste filtert dann nichts; ohne Filter würden sogar
    alle Mails abgelehnt), mit Anleitung für den eigenen Resolver über BIND,
  - HELO- und Absenderprüfungen, DKIM-Schlüssel im DNS, Reverse-DNS der Server-IP,
  - Server-IP auf Spamhaus, SpamCop oder PSBL,
  - volle Warteschlange mit den häufigsten Absendern (Hinweis auf gekaperte Postfächer),
  - fail2ban ohne Schutz für die Mail-Anmeldung.
- **DNSSEC-Fehler werden erkannt** (Bereich „Websites & Domains“): Liefert ein öffentlicher Resolver SERVFAIL,
  ohne DNSSEC-Prüfung aber eine Antwort, passt der DS-Eintrag bei der Registry nicht – die Domain ist dann für viele
  Besucher und Mailserver nicht erreichbar, für andere schon.
- **AIDE und Linux Malware Detect zeigen, wo sie gerade sind:** Während der Prüfung steht in der Weboberfläche neben
  der Laufzeit der Ordner, den das Werkzeug gerade liest („– gerade: /home/…/wp-content/plugins/…“), aktualisiert
  alle 10 Sekunden.
- **AIDE und Linux Malware Detect lassen sich wieder entfernen:** Seite „Werkzeuge“ → „… wieder entfernen“, mit
  Erklärung, was danach weiter geprüft wird. Datenbank bzw. Signaturen und Quarantäne werden mit gelöscht;
  Neuinstallation jederzeit möglich.

## 1.5.14 – 2026-11-10

- **Linux Malware Detect durchsuchte die Websites gar nicht:** Bis 1.5.12 übergab ubusec die Ordner als
  Komma-Liste („/var/www,/home“), die maldet nicht versteht – es durchsuchte dadurch nur seine Zusatzordner /tmp,
  /var/tmp und /dev/shm, darunter die Zehntausenden Dateien, die Collabora Online in /tmp entpackt (Laufzeit über
  2 Stunden). Seit 1.5.13 wird jeder Ordner einzeln übergeben; jetzt lässt maldet außerdem /tmp aus (prüft ClamAV)
  und übernimmt die Ausnahmen des Virenscans (Nextcloud-Daten, Backups, Datenbanken …).
- **Linux Malware Detect übernimmt die Einstellung „Parallele Prüfungen“** (dort höchstens 8 gleichzeitige Prüfungen;
  „Automatisch“ überlässt die Wahl maldet: 2 je Prozessorkern, höchstens 8). Läuft der ClamAV-Dienst, nutzt maldet ihn
  für seinen ClamAV-Teil ohnehin selbst.
- **Phased Updates nicht mehr als offene Updates gezählt:** Ubuntu verteilt manche Updates schrittweise; apt hält
  sie absichtlich zurück („Noch keine Aktualisierung wegen Phasenstufung“). ubusec meldet sie jetzt nur noch als Info
  („werden schrittweise verteilt – nichts zu tun“) statt als „weitere Paket-Updates verfügbar“.
- **AIDE verständlich:** Statt nur „N Added, N Changed“ ordnet ubusec die AIDE-Liste ein – was durch Paket-Updates
  seit dem AIDE-Stand erklärt ist, was in Protokoll- und Cache-Ordnern liegt (normal) und was übrig bleibt,
  zusammengefasst je Ordner mit Beispieldateien. Sind alle Änderungen erklärt, nur noch NIEDRIG. Die Rohdatei aide.txt
  zeigt eine Erklärung der Zeichen (f+++…, f---…, C, p, u …).
- **Rohdaten herunterladen:** Jede Rohdatei eines Berichts (aide.txt, lynis.log …) hat jetzt einen Download-Link.
- **„Baseline übernehmen“ blockiert nicht mehr:** Den neuen AIDE-Stand legt ubusec im Hintergrund an (Fortschritt
  unter Werkzeuge), statt die Weboberfläche bis zu einer Stunde warten zu lassen.

## 1.5.13 – 2026-11-10

- **Schritt „Webshells & Web-Malware“ zeigt Fortschritt und ist im Schnellscan deutlich schneller:** Die Weboberfläche
  zeigt jetzt, was gerade passiert („Suche Webshell-Muster in PHP-Dateien – 12 000 von 48 000 Dateien“ mit
  geschätzter Restzeit; „Linux Malware Detect … – läuft seit 4 Min.“). Linux Malware Detect prüft im Schnellscan nur
  noch Dateien, die in den letzten 2 Tagen geändert wurden (maldet -r); alles durchsucht es im Vollscan.

## 1.5.12 – 2026-11-10

- **Fehlalarm behoben:** ClamAV meldete die Signaturdatei von Linux Malware Detect
  (`/usr/local/maldetect/sigs/rfxn.yara`) als „Html.Downloader.Satan…“ – Signaturdateien enthalten absichtlich
  Schadcode-Muster. Signatur-, Quarantäne- und Arbeitsordner von Linux Malware Detect, rkhunter und chkrootkit
  werden beim Virenscan jetzt ausgelassen.

## 1.5.11 – 2026-11-10

- **„Soll ich das für dich prüfen?“ bei verdächtigen PHP-Dateien vergleicht jetzt mit dem Original.** Findet ubusec
  Webshell-Muster (z. B. `system($_GET`), holt es dieselbe Datei in derselben Version aus der Quelle der Anwendung –
  Mautic von GitHub, WordPress-Kern und -Plugins von wordpress.org – und vergleicht Byte für Byte. Identisch heißt:
  Teil der Anwendung (meist Testdaten), „Alles in Ordnung“ mit Ausblenden-Knopf. Bisher meldete die Prüfung solche
  Testdateien als „Abweichung gefunden“ und bot kein Ausblenden an. In Test-Ordnern ohne abrufbares Original lautet
  das Ergebnis „nicht eindeutig“ statt Alarm.

## 1.5.10 – 2026-11-10

- **Lynis „Multiple accounts found with same UID“ [AUTH-9208] verständlich:** ubusec sieht selbst nach, welche Konten
  sich eine UID teilen. Virtualmin-Webzugänge einer Domain (Heimatordner im Ordner des Domain-Besitzers, keine echte
  Shell, z. B. `frenzel@domain` mit /bin/false) gelten als in Ordnung und erscheinen nur noch als Info. Andere Fälle
  meldet ubusec als „Mehrere Benutzerkonten mit derselben UID“ mit den Kontonamen und einer Anleitung – UID 0 immer.
- **KI-Fassung und Downloads genauer:** Bei langen Listen, die ubusec schon beim Scan kürzt (z. B. offene
  Sicherheitsmeldungen), fehlte in den Exporten der Hinweis „… und N weitere“. Benutzernamen werden nicht mehr in
  Webadressen ersetzt – ein Systembenutzer „ubuntu“ machte aus ubuntu.com/pro „benutzer-1.com/pro“.
- **sudo ohne Passwort:** Die Meldung nennt jetzt die Datei (z. B. `/etc/sudoers.d/90-cloud-init-users`); der
  Hinweis erklärt den Cloud-Standardbenutzer und wie man ihn gefahrlos sperrt.
- **WPScan: weniger Fehlalarme bei Lücken „noch ohne Fix“.** WPScan nennt den betroffenen Bereich dann oft nur im Titel
  („Add From Server <= 3.3.3 – …“). ubusec wertet diese Angabe jetzt aus: Ist die installierte Version neuer, wird die
  Lücke nicht mehr gemeldet.
- Lynis-Vorschläge ohne umsetzbaren Zielwert („Port (set 22 to )“) und „debsums installieren“ (ubusec prüft Pakete
  selbst) werden nicht mehr aufgeführt.

## 1.5.9 – 2026-11-09

- **Update/Installation bricht nicht mehr ab, wenn gerade ein anderes apt läuft** (z. B. die automatischen
  Sicherheitsupdates): ubusec wartet bis zu 5 Minuten auf die Paketverwaltung statt mit „Could not get lock
  /var/lib/dpkg/lock-frontend“ abzubrechen. Bereits installierte Pakete der Weboberfläche werden nicht erneut
  angefordert.
- **WPScan schont das Tageskontingent** (kostenlos 25 Abfragen am Tag): Jedes Plugin wird höchstens einmal am Tag
  abgefragt, über alle Scans eines Tages hinweg höchstens 22-mal (Reserve für eigene Abfragen). Weitere Scans am
  selben Tag nutzen das gespeicherte Ergebnis (bis 14 Tage alt). Bei vielen Plugins kommen nie geprüfte zuerst und
  dann die ältesten an die Reihe. Meldet WPScan das Limit oder lehnt das Token ab, fragt ubusec an diesem Tag nicht
  mehr. Die Einstellungen zeigen „Heute genutzt: x von 22“; neuer Knopf „WordPress-Plugins jetzt bei WPScan prüfen“.

## 1.5.8 – 2026-11-09

- **Fehler behoben:** Bei „Archive in Plugin-/App-Ordnern öffentlich abrufbar“ bot ubusec „Jetzt ändern“ an, lehnte
  dann aber ab („verschiebt ubusec nicht automatisch“). Verschieben wäre auch falsch: Themes wie Impreza installieren
  ihre Zusatz-Plugins aus diesen ZIP-Dateien. Neu ist stattdessen „Archive in diesem Ordner für das Web sperren“ – eine
  `.htaccess` im Ordner verhindert den Abruf über die Website, die Datei bleibt liegen. Mit Prüfung der Website
  danach und „Rückgängig machen“.
- **PHP-Einstellungen nur für installierte Versionen prüfen:** `php.ini`-Dateien entfernter PHP-Versionen (z. B.
  Virtualmins `etc/php7.4` je Domain oder `/etc/php/7.4` nach `apt remove`) lösen keine Meldungen wie „Session-Cookies
  ohne HttpOnly“ mehr aus und werden nicht mehr zum Ändern angeboten. Stattdessen nennt ubusec sie als
  „Überbleibsel“ mit den installierten Versionen und einer Anleitung zum Aufräumen.
- **„HTTPS nicht erreichbar“ nur noch, wenn es stimmt:** Klappt die verschlüsselte Verbindung, aber die Startseite
  antwortet nicht innerhalb von 8 Sekunden, fragt ubusec ein zweites Mal mit 45 Sekunden nach. Antwortet sie dann,
  heißt es „Startseite antwortet sehr langsam“ (NIEDRIG, mit Sekunden); sonst „Startseite antwortet über HTTPS
  nicht“ (MITTEL) mit dem Grund (z. B. Zeitüberschreitung) und Hinweisen zu Cache und zu Wordfence/fail2ban, die die
  Prüfanfragen des Servers sperren können.

## 1.5.7 – 2026-11-09

- **Klarere Knöpfe nach „Soll ich das für dich prüfen?“:** Unter dem Ergebnis steht jetzt „Was jetzt?“ mit genau einer
  Empfehlung. Ist alles in Ordnung (Fehlalarm), wird „Als Fehlalarm ausblenden“ hervorgehoben (bei Baseline-Befunden:
  „Baseline übernehmen“), „Bereich neu scannen“ und der Notfallkasten entfallen. Bei einer echten Abweichung gibt es
  keinen Ausblenden-Knopf. „Erneut prüfen“ heißt jetzt „Prüfung wiederholen“, „Nach dem Beheben erneut prüfen“ heißt
  „Bereich neu scannen (nach dem Beheben)“ – mit kurzer Erklärung, wann man welchen Knopf braucht.
- Copyright-Vermerk mit Link zur Lizenz unten in der Navigationsleiste.

## 1.5.6 – 2026-11-09

- **Fehler behoben:** Ein Scan brach mit „msg: unbound variable“ ab, wenn rkhunter zuvor eine Warnung gemeldet hatte.
  Die chkrootkit-Auswertung übernahm dann die Schwere aus dem rkhunter-Teil (bash behält beim zweiten `local` in
  derselben Funktion den alten Wert). Die Variablen werden jetzt ausdrücklich geleert.
- **Updates sicherer:** ubusec und seine Prüfskripte werden jetzt atomar ersetzt (neue Datei, dann umbenennen). Ein
  Scan, der während `ubusec --update` läuft, arbeitet so in jedem Fall mit der alten Fassung zu Ende.

## 1.5.5 – 2026-11-09

- **Fehler behoben:** „Linux Malware Detect installieren“ nutzte eine falsche Download-Adresse. Richtig ist
  `https://www.rfxn.com/downloads/maldetect-current.tar.gz` (laut rfxn.com). Zusätzlich wird die von rfxn.com
  veröffentlichte MD5-Prüfsumme abgeglichen; stimmt sie nicht, wird nicht installiert.

## 1.5.4 – 2026-11-08

- **Fehler behoben:** Während AIDE seine Datenbank anlegt, meldete die Seite „Werkzeuge“ fälschlich „abgebrochen“.
  Ursache: systemd ersetzt `$$` in der Befehlszeile durch `$`, dadurch stand statt der Prozessnummer nur „$“ in
  `aide-init.running`. Die Nummer wird jetzt von ubusec selbst eingetragen. Damit greift auch der Schutz vor einem
  zweiten gleichzeitigen Start, und Scans erkennen die laufende Einrichtung wieder.

## 1.5.3 – 2026-11-08

- **Werkzeuge: sichtbare Rückmeldung.** Nach „AIDE installieren“, „Linux Malware Detect installieren“, „Werkzeuge
  aktualisieren“ und „Lynis-Paketquelle einrichten“ zeigt die Seite einen Tag lang, ob es geklappt hat (bei Fehlern
  mit geöffnetem Protokoll).
- **AIDE einrichten: Fortschritt live.** Während die Datenbank angelegt wird, steht dort „läuft seit … Min.“ (die Seite
  aktualisiert sich alle 30 Sekunden), danach „AIDE ist eingerichtet“ mit Dauer und Größe – oder der Fehler mit
  Protokoll, auch wenn der Vorgang z. B. durch einen Neustart abgebrochen wurde. Der Knopf „AIDE einrichten“
  verschwindet, solange es läuft; ein zweiter Start wird abgefangen. Am Ende wird die Werkzeugliste neu geprüft.

## 1.5.2 – 2026-11-08

- **Neutrale Beispiele:** Anleitung „SSH-Schlüssel“ (Weboberfläche und `ubusec --ssh-help`): Beispielnamen neutral (mein-laptop, mein-mac,
  mein-ipad); der Servername wird weiterhin automatisch vom jeweiligen Server eingesetzt. README: Beispiel-Benutzer „anna“.

## 1.5.1 – 2026-11-08

- **Fehler behoben:** „KI-Fassung herunterladen“ und „Zuordnung der Platzhalter“ brachen mit „Internal Server Error“
  ab. Die Weboberfläche läuft abgeschottet (ProtectHome) und darf /home nicht lesen; die Benutzernamen kommen jetzt
  nur aus /etc/passwd.
- **Empfehlungen als Excel-Datei (.xlsx)** statt CSV: Kopfzeile fixiert, Filter in jeder Spalte, Farben je Schwere,
  Zeilenumbrüche in den Zellen, Spalte „Status“ mit Auswahlliste (offen, in Arbeit, erledigt, ignoriert) – „erledigt“
  färbt die Zeile grün und streicht sie durch –, Spalte „Notiz“, Lynis-Vorschläge auf einem eigenen Blatt, druckfertig
  im Querformat. Ohne Zusatzpakete erzeugt; öffnet in Excel, LibreOffice und Numbers.
- **SSH-Passwort-Anmeldung genauer bewertet:** Ist root schon auf Schlüssel umgestellt, meldet ubusec nur noch
  NIEDRIG „Passwort-Anmeldung für andere Benutzer aktiv“ und nennt die Benutzer, die sich noch mit Passwort anmelden
  können (Passwort gesetzt und Login-Shell). Gibt es keine, entfällt die Meldung.

## 1.5.0 – 2026-11-08

- **SSH-Schlüssel einrichten, ohne sich auszusperren:** neue Seite „SSH-Schlüssel“ (Einstellungen bzw. Knopf am
  Befund „Root-Login mit Passwort“) mit Anleitung für Windows, Mac, Linux, WebSSH und PuTTY – ein Schlüssel pro Gerät,
  neue Geräte hinzufügen, verlorene entfernen, Notfallzugang über die Konsole des Anbieters oder Webmin. Öffentliche
  Schlüssel lassen sich dort eintragen und entfernen (private werden erkannt und abgewiesen, PuTTY-Format wird
  umgewandelt, vorher wird gesichert). ubusec zeigt die letzten Anmeldungen als root mit dem benutzten Schlüssel und
  stellt erst dann auf `PermitRootLogin prohibit-password` um, wenn eine Schlüssel-Anmeldung als root geklappt hat;
  der letzte Schlüssel kann danach nicht versehentlich entfernt werden. Im Terminal: `ubusec --ssh-help`.
- **chkrootkit-Meldungen einzeln bewertet** statt als Rohliste: versteckte Dateien aus unveränderten Ubuntu-Paketen →
  harmlos; „Linux.Xor.DDoS“ für Collabora in /tmp → per AppImage-Prüfsumme bzw. byte-genauem Vergleich der
  Systemvorlage bestätigt; „BPFDoor“ und „Packet Sniffer“ → Programm des Prozesses wird mit dem frisch geladenen
  Ubuntu-Paket verglichen (z. B. systemd-networkd). Nur Unerklärtes bleibt ein Befund – mit Prüfen-Knopf und Hinweis.
- Prüfung „Automatische Sicherheitsupdates“: erkennt auch Werte wie „1d“ oder „always“, prüft zusätzlich den
  systemd-Timer apt-daily-upgrade und nennt im Befund den genauen Grund (Paket fehlt, Schalter in 20auto-upgrades
  aus oder nicht gesetzt, Timer abgeschaltet).
- **AIDE und Linux Malware Detect per Knopfdruck:** Die Seite „Werkzeuge“ erklärt Nutzen und Aufwand und bietet
  „installieren“ bzw. „einrichten“ an. AIDE bekommt Ausnahmen für große Datenordner (Nextcloud-Daten, Postfächer,
  Datenbanken, Protokolle, Sicherungen) und legt seine Datenbank im Hintergrund mit niedriger Priorität an; geprüft
  wird beim Vollscan. Linux Malware Detect wird von rfxn.com installiert und so eingestellt, dass es keinen eigenen
  täglichen Scan startet, nichts automatisch in Quarantäne verschiebt und Nextcloud-Daten auslässt.
- Webshell-Muster in Testcode von Anwendungen (Ordner Tests/ bzw. tests/, z. B. bei Mautic) werden getrennt und als
  MITTEL gemeldet statt HOCH; „Jetzt prüfen“ zeigt die gefundenen Befehle.
- **PHP-Dateien in Upload-Ordnern** genauer: Programmcode-Ordner, die zufällig images/, media/ oder files/ heißen
  (Plugins, Themes, vendor, Nextcloud-Apps, Mautic), zählen nicht mehr; von Plugins erzeugte Dateien (MailPoet-
  Vorlagen-Cache, Matomo-Konfiguration) und Dateien mit Zugriffsschutz in der ersten Zeile werden als harmlos
  erkannt; ist die PHP-Ausführung per .htaccess gesperrt, ist der Befund nur MITTEL.
  Neu im Befund: „Auf Schadcode prüfen“ (Webshell-Muster und Virenscanner je Datei), „In die Sicherung verschieben“
  und „PHP-Ausführung im Upload-Ordner sperren“.
- Neue Korrektur auf Knopfdruck: Sticky-Bit für Verzeichnisse setzen, die für alle beschreibbar sind (z. B.
  /var/fcgiwrap von Virtualmin).
- **Baseline direkt im Befund übernehmen:** Bei Baseline-Meldungen (z. B. „Neue Benutzerkonten“) steht der Knopf
  „Baseline übernehmen“ jetzt im Befund selbst; danach prüft ubusec den Bereich „Baseline“ sofort neu, sodass die
  Meldungen gleich verschwinden.
- Fehlalarm behoben: .pem-Dateien gelten nur noch als Zugangsdaten, wenn sie einen privaten Schlüssel enthalten
  (z. B. ist cacert.pem von UpdraftPlus nur die öffentliche Liste der Zertifizierungsstellen).
- **Berichte löschen:** einzeln (samt Rohdaten) oder alle auf einmal unter „Berichte“.
- **Empfehlungen neu beginnen:** Übersicht und Empfehlungen berücksichtigen danach nur Scans ab diesem Zeitpunkt,
  alle Punkte gelten wieder als „neu“; die Berichte bleiben erhalten. Beides ist während eines laufenden Scans gesperrt
  und steht im Protokoll.
- **Schnellscan prüft nur geänderte Dateien:** Nach dem ersten vollständigen Virenscan prüft der tägliche Schnellscan
  alle seither neuen oder geänderten Dateien im ganzen System (maßgeblich ist die vom Dateisystem gesetzte ctime, die
  sich nicht zurückdatieren lässt) – statt nur einiger Ordner und meist in wenigen Minuten. Der Vollscan prüft
  weiterhin jede Datei mit den neuesten Signaturen. Bei einem Fund rückt der Ausgangspunkt nicht vor, die Datei wird
  also bei jedem Schnellscan erneut gemeldet. Hinweis, wenn der letzte Vollscan länger als 10 Tage zurückliegt.
  Abschaltbar unter Einstellungen → Scan-Einstellungen.

## 1.4.4 – 2026-11-02

- **„Soll ubusec das für dich ändern?“** – Korrekturen auf Knopfdruck für eindeutig umsetzbare Punkte:
  wp-config.php schützen (chmod 640), Datei-Editor abschalten (DISALLOW_FILE_EDIT), PHP im Upload-Ordner sperren,
  xmlrpc.php sperren (ganz oben in der .htaccess, außerhalb der Blöcke von WordPress und Wordfence), rpcbind
  abschalten (nur ohne NFS), Kernel-Parameter härten (/etc/sysctl.d/99-ubusec.conf, ohne IP-Weiterleitung),
  SSH X11Forwarding aus und MaxAuthTries 4 (Drop-in, mit sshd -t geprüft), Postfix-Banner und VRFY, BIND-Version
  verbergen, php.ini (session.cookie_httponly, expose_php), phpinfo-Dateien, .DS_Store, mitgelieferte Archive in
  WordPress-Plugins und den Roundcube-Installer in die Sicherung verschieben. Vor jeder Änderung wird gesichert; Besitzer und Rechte bleiben erhalten; wp-config.php
  wird mit php -l geprüft; nach Website-Änderungen ruft ubusec die Startseite auf und nimmt die Änderung bei einem
  Serverfehler sofort selbst zurück. Jede Änderung lässt sich mit „Rückgängig machen“ zurücknehmen und steht im
  Protokoll. SSH- und Firewall-Änderungen gibt es bewusst nicht per Knopfdruck (Gefahr, sich auszusperren).
- **„Soll ubusec das für dich prüfen?“** – Nachprüfung auf Knopfdruck direkt im Befund (nur lesend, läuft als root
  über die geprüfte Steuer-Warteschlange):
  - chkrootkit „INFECTED“ und veränderte Paketdateien: Vergleich mit dem frisch geladenen Ubuntu-Originalpaket,
  - Dateien in /tmp, /dev/shm und versteckte Dateien: Steckbrief mit Art, Besitzer, Datum, Prüfsumme, Paket und
    nutzenden Prozessen,
  - öffentliche Ports und Bindshell-Warnungen: welches Programm lauscht, aus welchem Paket, öffentlich oder lokal.
  Das Ergebnis erscheint im Befund (✓ / ! / ✗) und bleibt für spätere Berichte erhalten.
- **chkrootkit „INFECTED“ bei Systemprogrammen** (z. B. basename, date, ls – häufig mit den Rust-Coreutils von Ubuntu
  25.10/26.04): ubusec lädt das Paket in der installierten Version frisch von Ubuntu und vergleicht die Programme
  byte-genau. Identisch → als Fehlalarm erkannt (INFO); abweichend → KRITISCH; ohne Verbindung → Abgleich mit der
  lokalen Paketprüfsumme (MITTEL).
- **Empfehlungen nach Aufwand:** Jeder Punkt zeigt seinen Aufwand; die Liste lässt sich „schnell erledigt zuerst“
  ordnen und nach Aufwand filtern (bis 5 Min, bis 30 Min, länger, erst prüfen). Die Auswahl wird gemerkt.
- **Ohne Ubuntu Pro:** Neuer Befund listet die Pakete, die Sicherheitskorrekturen nur über Ubuntu Pro (ESM) erhalten,
  mit dem Grund, warum sie installiert sind; der Hinweis erklärt die Wege mit und ohne Pro.
- **WordPress:** Befunde enthalten jetzt die konkreten Befehle bzw. Dateien für jede Website (chmod für wp-config.php,
  DISALLOW_FILE_EDIT, .htaccess für Uploads und xmlrpc.php, mit WP-CLI auch Plugin-Updates) – mit Kopieren-Knopf.
- **Öffentliche Ports:** konkreter Vorschlag je Dienst (z. B. rpcbind abschalten, FTP durch SFTP ersetzen).
- **KI-Fassung der Empfehlungen:** Neuer Download auf der Seite „Empfehlungen“ zum Einfügen in eine KI – mit
  Arbeitsauftrag; eigene Domains, Systembenutzer, öffentliche IP-Adressen, E-Mail-Adressen, Prüfsummen und Dateinamen
  aus Nextcloud-Ablagen werden durch Platzhalter ersetzt. Dazu eine Zuordnungsliste nur für dich.
- Weniger Doppelungen und Fehlalarme (nach Auswertung eines echten Virtualmin-Servers):
  - rkhunter: Meldungen werden nicht mehr mit der folgenden Prüfzeile vermischt; versteckte Dateien erscheinen als
    ein Befund statt einzeln; etckeeper (/etc/.git …) und /etc/.updated gelten als harmlos; die SSH-Abweichung
    PermitRootLogin ist nur noch ein Hinweis (der SSH-Befund selbst bleibt); übliche Warnungen sind MITTEL statt HOCH.
  - chkrootkit: „RTNETLINK answers“ und Dokumentationsdateien von Paketen (z. B. Ruby-.document) werden ignoriert.
  - Lynis: Vorschläge mit Detail (welche SSH-Option), ohne Doppelte, ohne SSH-Optionen, die ubusec selbst prüft,
    ohne Tests, die schon als Warnung erscheinen; auf virtuellen Servern ohne GRUB-Passwort, Partitionen und USB.
  - Collabora: Systemvorlage in /tmp/coolwsd.*/systemplate wird byte-genau mit den Systemdateien verglichen;
    /tmp/.webmin und das Symbol des geprüften AppImage gelten nicht mehr als verdächtig.
  - Autostart-Prüfung ignoriert Kommentarzeilen (z. B. LD_PRELOAD-Beispiel in mariadb.service).
  - PHP in Upload-Ordnern: Nextcloud-Datenordner werden nicht mehr durchsucht, leere Platzhalter
    („Silence is golden“) zählen nicht.
  - Archive in Plugin-/App-Ordnern (z. B. Nextcloud recognize) nur noch NIEDRIG; Roundcube-SQL-Schemas ignoriert.
  - Apache-Statusseite: „Require local“ wird erkannt – ubusec prüft vom Server selbst aus, deshalb war sie
    fälschlich als öffentlich gemeldet.
  - DNS: Hostnamen-Domains von Server-Anbietern (z. B. netcup ultrasrv.de) werden nicht geprüft; fehlendes CAA
    wird je Domain einmal gemeldet statt für jede Subdomain.
  - CVE: Die OVAL-Bestandsprüfung („Check that Ubuntu … is installed“) ist keine Sicherheitsmeldung mehr; veraltete
    CVE-Daten werden nicht gemeldet, wenn der CVE-Bereich sie im selben Scan ohnehin neu lädt.
  - Datei-Integrität: Datendateien von rkhunter (rkhunter --update) zählen nicht als Veränderung.
  - Neue bzw. passendere Hinweise: rpcbind/FTP bei öffentlichen Ports, BIND-Version, SMTP-Banner, Content-Security-Policy.

## 1.4.3 – 2026-11-02

- **Empfehlungen herunterladen:** Auf der Seite „Empfehlungen“ lassen sich alle offenen Punkte samt Begründung und
  Behebung als HTML (zum Lesen und Drucken), als CSV-Tabelle (mit Spalte „Erledigt“ zum Abhaken in Excel/LibreOffice)
  oder als Markdown-Text herunterladen; inklusive der Härtungsvorschläge von Lynis.
- rkhunter-Warnung „Suspicious file types found in /dev“ wird überprüft: Dateien in /dev/shm, die nur bekannte Dienste
  als gemeinsamen Speicher nutzen (z. B. Apache: ShM.<Prüfsumme>, PostgreSQL, PHP-FPM, Collabora), erscheinen als
  erkannter Fehlalarm; Programmdateien oder unbekannte Nutzer bleiben ein Befund.
- Lynis-Test CRYP-7902 (Ablauf von Zertifikatsdateien) wird übersprungen (Eintrag in /etc/lynis/custom.prf): Er folgt
  symbolischen Links und durchsuchte auf Virtualmin-Servern stundenlang Web- und Datenordner. Die Zertifikate der
  Domains prüft ubusec im Bereich „Websites & Domains“.
- Lynis-Audit mit Zeitlimit (Standard 45 Minuten, LYNIS_TIMEOUT in ubusec.conf); bei Überschreitung wird der
  hängende Test gemeldet und der Scan läuft weiter.
- Fortschrittsanzeige zeigt während des Lynis-Audits den gerade laufenden Test (z. B. „Lynis-Test FILE-6310: …“),
  damit sichtbar ist, dass der Scan arbeitet.
- Behoben: Auf neueren Ubuntu-Versionen (z. B. 26.04) legte die Installation /usr/local/lib/ubusec nur für root
  lesbar an; die Weboberfläche startete dann nicht („Permission denied“).
- Installation der Weboberfläche: ubusec prüft, ob der Dienstbenutzer die Programmdateien lesen kann, und zeigt
  sonst die Berechtigungen aller Ordner auf dem Weg an (statt dass der Dienst später mit „Permission denied“ scheitert).
- Behoben: „sudo lynis show details TEST-ID“ fand kein Protokoll. ubusec legt Lynis-Protokoll und -Bericht jetzt
  zusätzlich an den Standardort (/var/log/lynis.log, /var/log/lynis-report.dat).

## 1.4.2 – 2026-11-01

- Behoben: „Als Fehlalarm ausblenden“ und „Baseline übernehmen“ in der Weboberfläche wurden abgelehnt
  („Aktion … in der Scan-Warteschlange“). Ausgeblendete Meldungen verschwinden jetzt sofort aus Übersicht
  und Empfehlungen, nicht erst nach dem nächsten Scan.
- Behoben: Die Seite „Werkzeuge“ zeigte nach einem Update eine ältere Version als „Neueste Version“ (veralteter
  Zwischenspeicher). „Jetzt prüfen“ fragt GitHub jetzt immer sofort.
- Behoben: Die Lynis-Paketquelle des Herstellers scheiterte mit „NO_PUBKEY“, weil die Schlüsseldatei nur für root
  lesbar war – apt prüft Signaturen aber als Benutzer _apt.
- Lynis-Paketquelle: Fehlt der Signaturschlüssel trotzdem (z. B. nach einem Schlüsselwechsel bei CISOfy), holt ubusec den fehlenden Signaturschlüssel vom Ubuntu-Keyserver – aber nur, wenn er zum selben
  Hauptschlüssel gehört wie die Schlüsseldatei von cisofy.com. Klappt das nicht, wird die Quelle wieder entfernt,
  damit „apt update“ und die automatischen Sicherheitsupdates fehlerfrei bleiben.

## 1.4.1 – 2026-11-01

- **Virenscan über den ClamAV-Dienst:** Läuft `clamav-daemon` ohnehin (Virtualmin-Mailfilter, Nextcloud
  „Antivirus for files“), prüft ubusec über ihn – die Virensignaturen liegen dann nur einmal im Speicher,
  der Scan braucht kaum zusätzlichen Arbeitsspeicher. Fällt der Dienst aus oder darf er eine Datei nicht
  lesen, übernimmt clamscan. Neue Einstellung „Virenscanner“ (Automatisch / immer eigene clamscan-Prozesse).
- **Speicherschutz beim Virenscan:** Scans dürfen höchstens 40 % des Arbeitsspeichers belegen, mindestens
  2,5 GB und höchstens 75 %. Wird es eng, beendet das System bevorzugt den Scanner statt Webserver oder
  Datenbank. Die Einstellungen zeigen die Grenze und warnen, wenn mehr clamscan-Prozesse gewählt sind, als
  hineinpassen.
- Wird ein paralleler clamscan-Prozess vom System beendet, läuft der Scan weiter; die noch nicht geprüften
  Dateien werden anschließend mit einem einzelnen Prozess nachgeholt (bisher brach der ganze Scan ab).
- Der Virenscan weicht nie in den Swap aus (der bleibt Webserver und Datenbank vorbehalten); erreicht er seine
  Grenze, wird er beendet und nachgeholt statt den Server auszubremsen.
- Vorsichtigere automatische Prozesszahl (freier Speicher und Speichergrenze werden berücksichtigt).
- Neue Prüfung „Arbeitsspeicher knapp“, wenn der Swap zu mehr als der Hälfte belegt ist; Hinweis auf
  vm.swappiness; Arbeitsspeicher und Swap werden in den Scan-Einstellungen angezeigt.
- chkrootkit-Warnung „Potential bindshell“ wird überprüft: Lauscht auf dem Port ein bekannter Dienst (z. B. Postfix
  auf 465/SMTPS), erscheint sie als erkannter Fehlalarm statt als kritischer Befund; sonst mit Programmname.
- Collabora Online aus der Nextcloud-App „Built-in CODE Server“ (läuft aus /tmp/appimage_extracted_…) wird
  erkannt und nicht mehr als kritischer Befund gemeldet – nur wenn die MD5-Prüfsumme des AppImage aus dem
  Nextcloud-App-Ordner zum Ordnernamen passt und die Prozesse nicht als root laufen.
- Treffer in den Testdateien des Pakets clamav-testfiles (/usr/share/clamav-testfiles, Signatur
  „Clamav.Test.File“) werden als harmlos erkannt, sofern die Paketdateien unverändert sind.
- Abbruchgrund in der Weboberfläche: Zeitpunkt, Bereich, Fortschritt und Ursache (Benutzer, systemctl stop,
  Strg+C, Zeitlimit, Neustart, Speichermangel, Programmfehler).

## 1.4.0 – 2026-11-01

- Neuer Prüfbereich **Prüfwerkzeuge**: Versionen und verfügbare Updates von ClamAV, rkhunter, chkrootkit,
  Lynis, OpenSCAP, unhide, needrestart, dig, testssl.sh und AIDE; Alter der Virensignaturen und CVE-Daten;
  Hinweis, wenn Lynis deutlich hinter der Herstellerversion liegt.
- Neue Seite **Werkzeuge** in der Weboberfläche mit „Jetzt prüfen“, „Werkzeuge aktualisieren“ (nur ubusecs
  eigene Werkzeuge und Signaturen) und „Lynis-Paketquelle des Herstellers einrichten“.
- **Versionshinweis**: ubusec fragt höchstens alle sechs Stunden bei GitHub nach einer neuen Version und zeigt
  sie samt Änderungen an (abschaltbar).
- Neue Befehle: `--check-tools`, `--update-tools`, `--lynis-upstream` und `--update` (lädt die neueste Version
  von GitHub, prüft die SHA256-Prüfsumme und installiert sie – nur auf ausdrücklichen Befehl).
- Erstes öffentliches Release auf GitHub.

## 1.3.0 – 2026-11-01

- Virenscan auf mehreren Kernen: Die Dateiliste wird auf parallele clamscan-Prozesse verteilt (Anzahl
  einstellbar, „Automatisch“ nach Kernen und Arbeitsspeicher).
- Einstellbare Ausnahmen: Datenbankdateien, Backup-Ordner, Protokolle, Postfächer, Nextcloud-Datenordner
  (automatisch erkannt) und eigene Ordner. Netzlaufwerke werden nie durchsucht.
- Fortschrittsanzeige beim Virenscan: Datei X von Y, geschätzte Restzeit, aktueller Ordner.
- Abbruch nach Neustart oder Stromausfall wird erkannt; hängende Scan-Aufträge werden angezeigt und können
  verworfen werden.
- Updates überschreiben die bestehende Baseline nicht mehr.
- Versionsnummer in Seitenleiste, Anmeldeseite und Berichten.

## 1.2.1 – 2026-11-01

- Abbruch eines Scans (systemctl stop, Strg+C) setzt den Status korrekt zurück und beendet laufende Werkzeuge.
- Schaltfläche „Scan abbrechen“ in der Weboberfläche.
- Ein abgebrochener Virenscan wird als „unvollständig“ gemeldet statt als „keine Funde“.

## 1.2.0 – 2026-11-01

- Neuer Prüfbereich **Websites & Domains** (Domains aus Virtualmin): HTTPS, Zertifikate, TLS-Versionen,
  Sicherheits-Header, offen abrufbare Dateien, Verzeichnislisten, SPF, DMARC, CAA, Apache-Einstellungen.
- Neuer Prüfbereich **Webanwendungen**: WordPress, Nextcloud, Mautic, Roundcube, eigene PHP-Anwendungen,
  PHP-Versionen und php.ini, MySQL/MariaDB-Konten.
- Einstellungen in der Weboberfläche: Konto, Zwei-Faktor, Benutzer, Zeitpläne, Benachrichtigungen,
  Scan-Einstellungen, Fehlalarme, Protokoll.
- HSTS für die Weboberfläche bei HTTPS-Betrieb.

## 1.1.0 – 2026-11-01

- Weboberfläche mit Anmeldung (scrypt, optional Zwei-Faktor), Scan-Start, Berichten und Verbesserungshinweisen.
- Scan-Aufträge über eine geprüfte Warteschlange; die Oberfläche läuft ohne root-Rechte.
- Umbenennung von secscan in ubusec.

## 1.0.0 – 2026-11-01

- Erste Version: Kommandozeilen-Scanner mit Lynis, OpenSCAP, rkhunter, chkrootkit, ClamAV, unhide,
  dpkg --verify, needrestart und eigenen Prüfungen; Text- und HTML-Bericht; systemd-Zeitpläne.
