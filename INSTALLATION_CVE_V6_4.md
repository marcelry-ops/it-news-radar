# IT News Radar – CVE-Version 6.4: OT/ICS-Produkterkennung

## Ziel

Erweitert Version 6.3 um eine **konservative, herstellerbezogene Produktalias-Erkennung** sowie zusätzliche **OT/ICS-Advisory-Discovery-Quellen**. Bestehende KEV-Ermittlung, EPSS, globale Top 50, Legacy-Liste, News und V6.2-Layout bleiben unverändert. Es findet **keine automatische Versions-Betroffenheitsprüfung** statt.

## GitHub-Installation (Hauptverzeichnis)

1. `update_cves.py` ersetzen.
2. `asset_relevance.py` ersetzen.
3. `ot_product_aliases.json` neu hinzufügen. Die Datei ist **erforderlich für die Alias-Regeln**.
4. `cve_sources.json` ersetzen **oder** die fünf neuen `vendor_search`-Einträge in die bestehende Datei übernehmen. **Achtung:** Wer die Quellen bisher im CVE-Frontend angepasst hat, darf seine individuelle Datei nicht blind überschreiben.
5. Optional `asset_profiles_OT_VORSCHLAG.json` prüfen und als `asset_profiles.json` übernehmen – nur tatsächliche Produktfamilien behalten. Bestehende Produktprofile werden durch das Update **nicht automatisch verändert**.
6. Optional `tests/test_ot_alias_v64.py` nach `tests/` hochladen.
7. Änderungen committen und den GitHub-Workflow **CVE-Daten aktualisieren** manuell ausführen. Die bestehende `cve.html` muss **nicht** ersetzt werden.

## Neue OT-Discovery-Quellen

- Siemens ProductCERT (`cert-portal.siemens.com`)
- Schneider Electric Security (`se.com`)
- Hitachi Energy Advisories (`hitachienergy.com`)
- CISA ICS Advisories (`cisa.gov`)
- Moxa Security (`moxa.com`)

Das bestehende Modul sucht **Google-News-RSS nach CVE-IDs auf den konfigurierten Domains**. Dies ist ausdrücklich **kein direkter offizieller Advisory-Feed**. Die gefundenen CVE-IDs werden im regulären CVE.org-/NVD-Prozess validiert; die Recherche kann unvollständig sein. Das Anfragebudget `CVE_VENDOR_DISCOVERY_LIMIT` gilt weiterhin. Eine Quellenstörung wird als Warnung erfasst.

## Produktzuordnung

- Bisheriger exakter Produktabgleich bleibt erhalten.
- Zusätzlich werden strukturierte `hersteller / produkt`-Angaben und die handgeprüften Varianten aus `ot_product_aliases.json` verglichen.
- Für Aliastreffer **muss der Hersteller übereinstimmen**. Ähnliche Teilstrings werden nicht als Treffer gewertet.
- Ein Produkttreffer wird weiterhin nur als `product_match_version_unverified` ausgewiesen. `confirmed_by_configuration` gibt es ausschliesslich, wenn eine CVE explizit in `confirmedCves` hinterlegt ist.
- In der JSON-Diagnose `assetDiagnostics.aliasRules` und `assetDiagnostics.aliasMatchedCves` sowie unter `assetItems[*].assetRelevance.profiles[*].matchMethods` wird die Alias-Nutzung dokumentiert.
- Der Import von bis zu 12 statt 5 Produktbezeichnungen pro CVE verbessert die Grundlage für Mehrprodukt-Advisories.

## Was unverändert bleibt

Keine Änderung der globalen Top-50-/KEV-/EPSS-Priorisierung, der News-Funktionen, des Workflows oder der HTML-Ansichten. Die zusätzlichen Treffer betreffen die Ansicht **Meine Produktprofile**; die globale Auswahl bleibt separat.

## Einschränkungen

- Die bisherigen Snapshots können weiterhin **null OT-Treffer** ergeben. Fehlende Kandidaten oder abweichende Schreibweisen sind nicht automatisch behoben.
- Hersteller-/Produkt-Aliase aus `ot_product_aliases.json` sind bewusst begrenzt und müssen fachlich gepflegt werden. Nicht aufgeführte Varianten bleiben ungeprüft.
- Die tatsächliche Verwundbarkeit einzelner Softwareversionen wird nicht aus Produktnamen abgeleitet.
- **Keine internen Hosts, IP-Adressen, Versionen oder vertrauliche Konfigurationen** in öffentliche `asset_profiles.json` eintragen.

## Offline-Prüfung

- 31/31 CVE- und OT-spezifische Tests bestanden (21 bestehende CVE-Tests, 10 neue OT-Tests).
- Python-Syntax und JSON-Schema geprüft.
- Keine produktiven API-Aufrufe und keine GitHub-Änderungen durchgeführt.
- Die vollständige gemischte Repository-Test-Suite konnte im isolierten CVE-Paket nicht ausgeführt werden, weil dazu unveränderte News-Module fehlen.
