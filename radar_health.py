#!/usr/bin/env python3
"""Fail scheduled quality checks when publication age or known backlog is unsafe."""
import argparse
import datetime as dt
import json
from pathlib import Path

UTC=dt.timezone.utc

def when(value):
    if not value or not isinstance(value,str):return None
    try:
        x=dt.datetime.fromisoformat(value.replace('Z','+00:00'))
        return x.replace(tzinfo=UTC) if not x.tzinfo else x.astimezone(UTC)
    except ValueError:return None

def check(news,cv, *, diag=None, now=None):
    now=now or dt.datetime.now(UTC)
    checks=[]
    def age(name,value, max_hours):
        stamp=when(value)
        hours=round((now-stamp).total_seconds()/3600,2) if stamp else None
        ok=hours is not None and -.5<=hours<=max_hours
        checks.append({'check':name,'ok':ok,'ageHours':hours,'maxHours':max_hours})
    age('news',news.get('updatedAt'),2.5)
    age('cve',cv.get('updatedAt'),4.5)
    deep_at=cv.get('lastDeepAt')
    if deep_at:
        age('deep',deep_at,31)
    else:
        checks.append({'check':'deep','ok':None,'note':'Kein Deep-Zeitstempel in bisherigen Daten; nach erstem Deep-Lauf prüfen'})
    feeds=((diag or {}).get('feedFailures') or [])
    # For the transition from V7.3, individual feed failures are warnings.
    # Hard fail only after three consecutive failures of the same configured URL.
    feed_health=(diag or {}).get('feedHealth') or {}
    persistent=Path('news_feed_health.json')
    try:
        historical=json.loads(persistent.read_text(encoding='utf-8')) if persistent.is_file() else {}
    except (ValueError, OSError, TypeError):
        historical={}
    entries=historical.get('feeds', {}) if isinstance(historical,dict) else {}
    if not isinstance(entries,dict): entries={}
    overdue=[{'source':v.get('source','Unbekannt'),
              'consecutiveFailures':v.get('consecutiveFailures',0),
              'lastError':v.get('lastError')}
             for v in entries.values() if isinstance(v,dict) and
             isinstance(v.get('consecutiveFailures'),int) and v['consecutiveFailures']>=3]
    # An empty or wholly failed retrieval is serious even before three runs.
    total=feed_health.get('totalSources')
    failed_count=feed_health.get('failedSources')
    if not isinstance(total,int) or not isinstance(failed_count,int):
        total=historical.get('totalSources') if isinstance(historical,dict) else None
        failed_count=historical.get('failedSources') if isinstance(historical,dict) else None
    all_failed=(isinstance(total,int) and total>0 and failed_count==total)
    hard_failure=bool(overdue) or all_failed
    checks.append({'check':'feeds','ok':False if hard_failure else (True if not feeds else None),
                   'failedSources':feeds[:30],
                   'repeatedFailures':overdue[:30],
                   'failedCount':failed_count,
                   'totalSources':total,
                   'note':('Mindestens eine Quelle seit 3 News-Laeufen ausgefallen oder alle Quellen fehlgeschlagen' if hard_failure
                           else 'Einzelne Feedausfaelle sind Warnungen; ab 3 aufeinanderfolgenden News-Laeufen Fehler' if feeds
                           else 'Keine bekannten Feedausfaelle')})
    nvd=cv.get('nvdCacheComplete')
    checks.append({'check':'nvd_last_publication','ok':bool(nvd) if nvd is not None else None})
    checks.append({'check':'nvd_catchup','ok':not cv.get('nvdCatchupPending',False),
                   'note':'Offene NVD-Zeitfenster' if cv.get('nvdCatchupPending') else 'Keine bekannte offene Zeitsynchronisation'})
    cyber_path=Path('cyber_incidents_diagnostics.json')
    if cyber_path.is_file():
        try:
            cyber=json.loads(cyber_path.read_text(encoding='utf-8'))
            age('cyber_incidents',cyber.get('updatedAt'),6.5)
            failed=cyber.get('sourcesFailed') or []
            checks.append({'check':'cyber_sources','ok':None,'failedSources':failed[:30],
                           'note':'Quellenausfaelle sind Warnungen; mindestens eine erfolgreiche Quelle ist fuer die Publikation erforderlich'})
        except (OSError,ValueError,TypeError):
            checks.append({'check':'cyber_incidents','ok':False,'note':'Cyber-Diagnose ist unlesbar'})
    else:
        checks.append({'check':'cyber_incidents','ok':None,'note':'Noch kein Cybervorfall-Lauf; nach Installation manuell starten'})
    kev=cv.get('kevStats') or {}
    checks.append({'check':'kev_backlog','ok':None,'deferred':kev.get('deferred'),
                   'note':'Rueckstand sichtbar; kein harter Fehler, solange Nachholprozess aktiv ist'})
    return {'updatedAt':now.isoformat(),'ok':all(c.get('ok') is not False for c in checks),
            'checks':checks}

def main():
    parser=argparse.ArgumentParser()
    parser.add_argument('--strict',action='store_true')
    parser.add_argument('--output',default='radar_health_report.json')
    args=parser.parse_args()
    news=json.loads(Path('news.json').read_text(encoding='utf-8'))
    cv=json.loads(Path('cves.json').read_text(encoding='utf-8'))
    diag=json.loads(Path('news_diagnostics.json').read_text(encoding='utf-8'))
    result=check(news,cv,diag=diag)
    Path(args.output).write_text(json.dumps(result,ensure_ascii=False,indent=2)+'\n',encoding='utf-8')
    print(json.dumps(result,ensure_ascii=False,indent=2))
    if args.strict and not result['ok']:
        raise SystemExit('Aktualitaetspruefung fehlgeschlagen; GitHub Action fehlgeschlagen')

if __name__=='__main__':main()
