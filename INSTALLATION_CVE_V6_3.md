# IT News Radar – CVE-Version 6.3

## Zweck

Version 6.3 ergänzt Version 6.2 um eine **optionale, konservative Produktprofil-Ansicht**. Die bestehende globale Top-50-Liste, die KEV-Ansicht, die Legacy-Ansicht und alle bisherigen Quellen bleiben erhalten. Die letzte CVE-Layoutanpassung (entfernte Informationszeilen, IT-News-Typografie der Aktualisierung, drei rechts angeordnete Aktionen) ist integriert.

**Wichtig:** Ohne konfigurierte Profile gibt es **keine** Aussage zur eigenen Betroffenheit. Produktübereinstimmung ist nur ein Hinweis, kein Beweis für eine verwundbare Produktversion. Eine bestätigte Betroffenheit darf erst nach einer unabhängigen Prüfung in `confirmedCves` eingetragen werden.

## Installation auf GitHub

Im Repository-Hauptverzeichnis:

1. `update_cves.py` **ersetzen**.
2. `cve.html` **ersetzen**.
3. `asset_relevance.py` **neu hinzufügen** (für `update_cves.py` erforderlich).
4. `asset_profiles.json` **neu hinzufügen** (leere, sichere Vorlage; optional, aber empfohlen).
5. Optional `tests/test_cve_v63.py` im Ordner `tests/` ergänzen.
6. `radar_quality.py`, weitere Python-Module, `priority_products.json`, `cve_sources.json`, News-Dateien und alle Workflows **unverändert belassen**.
7. Änderungen committen. Unter GitHub Actions den Workflow **CVE-Daten aktualisieren** ausführen.

Der Workflow übernimmt bereits `cves.json` ins Repository. Die neue Datenstruktur ergänzt `assetItems` und `assetDiagnostics`. Es muss **kein** Workflow angepasst werden.

## Produktprofile konfigurieren

In `asset_profiles.json` unter `profiles` anonymisierte Einträge hinzufügen. Ein **rein illustratives** Beispiel steht in `ASSET_PROFILES_BEISPIEL.json` – dieses Beispiel **nicht blind als tatsächliches Inventar übernehmen**.

Pro Profil:

- `name`: nicht-sensitiver Name (kein Hostname, keine interne Projektbezeichnung).
- `products`: exakt zum Produktnamen in `products` oder `priorityProducts` der CVEs passende Bezeichnungen.
- `exposure`: `internet`, `internal`, `isolated` oder `unknown`.
- `criticality`: `critical`, `high`, `normal` oder `unknown`.
- `confirmedCves`: CVE-IDs, deren Betroffenheit **manuell überprüft und bestätigt** wurde.
- `excludedCves`: CVE-IDs, für die eine **manuell überprüfte Nichtbetroffenheit** dokumentiert wurde.

### Datenschutz

**Keine** IP-Adressen, Hostnamen, Benutzernamen, Asset-IDs, spezifischen Versionsstände, Zugangsdaten oder vertraulichen Infrastrukturdetails in `asset_profiles.json` eintragen. Die Konfiguration und die generierten `assetItems` können in einem öffentlichen Repository öffentlich zugänglich sein. Für ein vertrauliches, versionsgenaues Asset-Inventar ist eine separate, nicht publizierte Integration erforderlich; das ist in Version 6.3 bewusst **nicht** implementiert.

## Anzeige

Im Auswahlmenü erscheint **Meine Produktprofile**. Ohne Einträge wird eine leere Auswahl angezeigt; die globale Top-50-Liste bleibt unverändert. Die Detailansicht unterscheidet zwischen `product_match_version_unverified` und `confirmed_by_configuration`.

## Qualitätsnachweise

- 21 lokale Offline-Unit-Tests erfolgreich (inkl. 8 neuen Tests für V6.3).
- JavaScript mit `node --check` syntaktisch geprüft.
- Beispieldatensatz mit anonymisiertem PHP-Profil gegen den vorhandenen CVE-Snapshot simuliert.
- **Kein** produktiver API-Lauf und kein automatischer CVE-Versionsabgleich durchgeführt.

## Einschränkungen

Das bestehende Problem unkonfigurierter Hersteller-Advisory-Domains und die begrenzte historische NVD-Abdeckung werden durch V6.3 nicht behoben. Eine echte, versionsgenaue Betroffenheitsanalyse benötigt geprüfte Versions- und Produktzuordnungen (z. B. CPE, CSAF, VEX) und ein geeignetes privates Inventar.
