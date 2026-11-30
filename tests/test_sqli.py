#!/usr/bin/env python3
"""Prüft die SQL-Injection-Erkennung an tests/sqli/*.php.

sicher.php darf keinen Treffer liefern; in unsicher.php müssen genau die mit „// ERWARTET: STUFE“
markierten Zeilen mit dieser Stufe gemeldet werden. Aufruf: python3 tests/test_sqli.py
"""
import os
import re
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, "..", "checks"))
import webcheck  # noqa: E402


def main():
    ok = True
    for name in ("sicher.php", "unsicher.php"):
        path = os.path.join(HERE, "sqli", name)
        src = open(path, encoding="utf-8").read()
        want = {i: m.group(1) for i, line in enumerate(src.splitlines(), 1)
                for m in [re.search(r"// ERWARTET: (HOCH|MITTEL|NIEDRIG)", line)] if m}
        got = {}
        for ln, sev, why in webcheck.php_sql_findings(src):
            got.setdefault(ln, (sev, why))
        for ln in sorted(set(want) | set(got)):
            w, g = want.get(ln), got.get(ln)
            if w == (g[0] if g else None):
                print("  ok   %s:%d  %s – %s" % (name, ln, g[0], g[1]) if g else "")
                continue
            ok = False
            print("FEHLER %s:%d  erwartet %s, gemeldet %s" % (name, ln, w or "nichts", ("%s – %s" % g) if g else "nichts"))
        if name == "sicher.php" and not got:
            print("  ok   sicher.php: keine Meldung")
    print("Alles richtig erkannt." if ok else "Es gibt Abweichungen.")
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
