# IT News Radar 7.4.0 – Installation (lokal getesteter Installationsstand)

1. Repository sichern (Code > Download ZIP). Keine JSON-Daten oder Archive aus einem alten Backup einspielen.
2. Alle im Upgrade enthaltenen Python-, HTML-, YAML- und Testdateien an den entsprechenden Pfaden ersetzen bzw. ergänzen. Keine bestehenden Daten löschen. Änderungen gemeinsam auf main committen.
3. Actions > IT News Radar - Qualitaetsbericht manuell starten. Bericht und regression-tests.log als Artefakte prüfen. Bei Fehlern nicht weiter ausrollen.
4. News manuell (trigger manual), Cybervorfälle manuell (trigger manual), CVE fast manuell und danach CVE deep manuell ausführen. Aktualitätskontrolle starten. Dashboard, Heute, Archiv, CVE und Cybervorfälle prüfen.
5. Bestehenden News-Cron unverändert lassen. Für zusätzliche Cronjobs bei cron-job.org dieselbe eingeschränkte Actions-Berechtigung verwenden, POST, Authorization: Bearer TOKEN, Accept: application/vnd.github+json, Content-Type: application/json. Token niemals in Repository oder Chat speichern.

API-Basis: https://api.github.com/repos/marcelry-ops/it-news-radar/actions/workflows/
Jeweils Workflow-Dateiname + /dispatches anhängen.

| Workflow | Cron (Europe/Zurich) | JSON-Body |
|---|---|---|
| cyber-incidents.yml | 12,42 * * * * | {"ref":"main","inputs":{"trigger":"external"}} |
| cve.yml Fast | 16,46 * * * * | {"ref":"main","inputs":{"trigger":"external","mode":"fast"}} |
| cve.yml Deep | 45 3 * * * | {"ref":"main","inputs":{"trigger":"external","mode":"deep"}} |
| radar-watchdog.yml | 25,55 * * * * | {"ref":"main"} |
| radar-quality.yml | 15 8 * * * | {"ref":"main"} |

6. Jeden Cronjob testen, HTTP 2xx und GitHub-Lauf kontrollieren. Fast/Cyber überspringen bei Datenalter unter 110 Minuten, Deep unter 20 Stunden. Manuell bleibt erzwungen. Interne Zeitpläne bleiben aktiv. Externe Jobs sind nicht eingerichtet; keine Garantie für Runner-Verfügbarkeit.
7. 24–48 Stunden beobachten. Bei Fehlern die geänderten Code-Dateien auf den vorherigen Commit zurücksetzen, nicht die inzwischen aktualisierten JSON-Daten.

## Bereinigung
Keine Datei zur Löschung freigegeben. Alte OT-Testanforderungen wurden in IT-only-Tests überführt; die Testdateien bleiben bestehen. Daten, Cache-Checkpoints und Archive nicht löschen.

## Änderungen und Grenzen
Security-Erkennung, Mehrfachkategorien, primäre Personen-Kategorie, Feed-Ausfallhistorie, Archivfilter und aktuelle Statuszuordnung, Heute-Kategorieanzeige, externe Frischeprüfungen, Qualitätsbericht auch bei Testfehlern, Versionsanzeige. OT-Tests wurden an den bereits beschlossenen IT-only-Umfang angepasst; keine OT-Funktionen wieder eingeführt. 115 lokale Tests erfolgreich, Python/JS/YAML-Syntax geprüft. Keine Live-API-, Browser- oder GitHub-Actions-Tests. Systemstatus zeigt nun die Aktualität der vier Datenbereiche mit Warn- und Fehlergrenzen. Checkout v5, Setup-Python v6 und Cache v5 sind konfiguriert; Live-Verfügbarkeit nicht geprüft. Upload-artifact v4 bleibt bestehen. Browserprüfung durch ERR_BLOCKED_BY_ADMINISTRATOR blockiert; produktive Freigabe ausstehend. Die News-Laufhistorie protokolliert weiterhin nicht alle übersprungenen Läufe. Keine unabhängige Alarmierung eingerichtet.

## Geänderte Dateien
- `.github/workflows/cve.yml`
- `.github/workflows/cyber-incidents.yml`
- `.github/workflows/news-watchdog.yml`
- `.github/workflows/news.yml`
- `.github/workflows/radar-quality.yml`
- `.github/workflows/radar-watchdog.yml`
- `freshness_guard.py`
- `index.html`
- `news-archiv.html`
- `radar_monitor.py`
- `systemstatus.html`
- `tests/test_ot_alias_v64.py`
- `tests/test_v65.py`
- `tests/test_v66.py`
- `tests/test_v72_ui_metrics.py`
- `tests/test_v740_guard.py`
- `update_news.py`
