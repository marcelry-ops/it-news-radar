#!/usr/bin/env python3
"""Record bounded, persistent CVE timing history from the published output.

Runs only after successful update_cves.py; never guesses GitHub runner duration.
"""
import argparse
import json
import os
from pathlib import Path

MAX_RUNS = 90


def record(cve, previous=None):
    previous = previous or {}
    if not isinstance(previous, dict):
        raise ValueError('Vorherige Performance-Messreihe ist ungueltig')
    runs = previous.get('cveRuns', [])
    if not isinstance(runs, list):
        raise ValueError('Vorherige Performance-Messreihe hat kein gueltiges cveRuns-Feld')
    perf = cve.get('performanceDiagnostics') or {}
    if not isinstance(perf, dict) or not isinstance(perf.get('totalSeconds'), (int, float)):
        raise ValueError('Keine gueltige Performance-Diagnose im CVE-Datensatz')
    timestamp = cve.get('updatedAt')
    if not isinstance(timestamp, str) or not timestamp:
        raise ValueError('CVE-Zeitstempel fehlt')
    stages = perf.get('stageSeconds') or {}
    trans = cve.get('translationCacheDiagnostics') or {}
    row = {
        'updatedAt': timestamp,
        'mode': str(perf.get('mode') or 'unbekannt'),
        'totalSeconds': round(perf['totalSeconds'], 3),
        'translationSeconds': stages.get('translation'),
        'cacheHits': trans.get('hits'),
        'cacheMisses': trans.get('misses'),
        'cacheTranslated': trans.get('translated'),
        'nvdRequests': (perf.get('http') or {}).get('nvd_attempts'),
        'nvdApiKeyConfigured': perf.get('nvdApiKeyConfigured'),
        'assetSearchFailures': (cve.get('assetSearchDiagnostics') or {}).get('failures'),
        'historicalDeferred': (cve.get('retrievalDiagnostics') or {}).get('historicalDeferred'),
        'kevDeferred': (cve.get('kevStats') or {}).get('deferred'),
    }
    # Stable identity for retries/replayed workflows with the same publication time.
    runs = [r for r in runs if isinstance(r, dict) and r.get('updatedAt') != timestamp]
    runs.append(row)
    runs.sort(key=lambda r: r.get('updatedAt', ''))
    return {'version': 1, 'updatedAt': timestamp, 'cveRuns': runs[-MAX_RUNS:]}


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--cve', default='cves.json')
    parser.add_argument('--output', default='radar_metrics.json')
    args = parser.parse_args()
    cve = json.loads(Path(args.cve).read_text(encoding='utf-8'))
    dest = Path(args.output)
    old = json.loads(dest.read_text(encoding='utf-8')) if dest.exists() else {}
    updated = record(cve, old)
    tmp = dest.with_name(dest.name + '.tmp')
    tmp.write_text(json.dumps(updated, ensure_ascii=False, separators=(',', ':')) + '\n', encoding='utf-8')
    os.replace(tmp, dest)
    print('Persistente CVE-Messreihe:', len(updated['cveRuns']), 'Laeufe')


if __name__ == '__main__':
    main()
