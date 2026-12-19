#!/usr/bin/env python3
"""Check the public News publication timestamp and retain periodic status history."""
from __future__ import annotations
import argparse
import datetime as dt
import json
from pathlib import Path

UTC = dt.timezone.utc
NEWS = Path('news.json')
RUN_HISTORY = Path('news_run_history.json')
STATE = Path('news_watchdog_state.json')
WARN_MINUTES = 90
CRITICAL_MINUTES = 120
MAX_EVENTS = 500


def parse_time(value):
    if not isinstance(value, str) or not value:
        return None
    try:
        value = dt.datetime.fromisoformat(value.replace('Z', '+00:00'))
        return value.replace(tzinfo=UTC) if value.tzinfo is None else value.astimezone(UTC)
    except ValueError:
        return None


def load_json(path, default):
    try:
        return json.loads(Path(path).read_text(encoding='utf-8'))
    except (OSError, ValueError, TypeError):
        return default


def build_report(now=None):
    now = now or dt.datetime.now(UTC)
    news = load_json(NEWS, {})
    history = load_json(RUN_HISTORY, {})
    published = news.get('updatedAt') if isinstance(news, dict) else None
    stamp = parse_time(published)
    age = round((now - stamp).total_seconds() / 60, 1) if stamp else None
    last_success = history.get('lastSuccessful') if isinstance(history, dict) else None
    latest_run = (history.get('runs') or [])[-1] if isinstance(history, dict) and history.get('runs') else None
    if age is None:
        status = 'critical'
        reason = 'news.json fehlt oder enthält keinen gültigen updatedAt-Zeitstempel.'
    elif age > CRITICAL_MINUTES:
        status = 'critical'
        reason = f'Letzte News-Veröffentlichung ist {age:.1f} Minuten alt (Grenze {CRITICAL_MINUTES} Minuten).'
    elif age > WARN_MINUTES:
        status = 'warning'
        reason = f'Letzte News-Veröffentlichung ist {age:.1f} Minuten alt (Warnschwelle {WARN_MINUTES} Minuten).'
    else:
        status = 'ok'
        reason = f'Letzte News-Veröffentlichung ist {age:.1f} Minuten alt.'
    return {
        'checkedAt': now.isoformat(),
        'status': status,
        'reason': reason,
        'newsPublishedAt': published,
        'newsAgeMinutes': age,
        'warningAfterMinutes': WARN_MINUTES,
        'criticalAfterMinutes': CRITICAL_MINUTES,
        'lastSuccessfulRun': last_success,
        'latestRun': latest_run,
        'schedulerNote': 'Dieser Watchdog läuft ebenfalls über GitHub Actions schedule und ist daher keine externe Scheduler-Ausfallsicherung.',
    }


def persist_checkpoint(report, state_path=STATE, now=None):
    now = now or dt.datetime.now(UTC)
    state = load_json(state_path, {'schemaVersion': 1, 'events': [], 'lastCheckpointHour': None, 'lastStatus': None})
    hour = now.strftime('%Y-%m-%dT%H')
    changed = state.get('lastCheckpointHour') != hour or state.get('lastStatus') != report['status']
    if changed:
        events = state.get('events') if isinstance(state.get('events'), list) else []
        events.append({
            'checkedAt': report['checkedAt'],
            'status': report['status'],
            'newsPublishedAt': report['newsPublishedAt'],
            'newsAgeMinutes': report['newsAgeMinutes'],
            'reason': report['reason'],
        })
        state.update({'schemaVersion': 1, 'events': events[-MAX_EVENTS:],
                      'lastCheckpointHour': hour, 'lastStatus': report['status'],
                      'latestReport': report})
        Path(state_path).write_text(json.dumps(state, ensure_ascii=False, indent=2) + '\n', encoding='utf-8')
    return changed


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--strict', action='store_true')
    args = parser.parse_args()
    report = build_report()
    state_changed = persist_checkpoint(report)
    print(json.dumps(report, ensure_ascii=False, indent=2))
    summary = Path(__import__('os').environ.get('GITHUB_STEP_SUMMARY', '/dev/null'))
    with summary.open('a', encoding='utf-8') as handle:
        handle.write('### IT News Radar – Aktualitätsüberwachung\n\n')
        handle.write(f"**Status: {report['status'].upper()}** – {report['reason']}\n\n")
        handle.write(f"Letzte Veröffentlichung: {report['newsPublishedAt'] or 'unbekannt'}\n\n")
        if report.get('lastSuccessfulRun'):
            handle.write(f"Letzter erfolgreicher Workflow: Run {report['lastSuccessfulRun'].get('runId')}\n")
        handle.write('\n' + report['schedulerNote'] + '\n')
    if state_changed:
        print('Watchdog-Verlauf wurde aktualisiert.')
    else:
        print('Kein neuer Verlaufseintrag nötig; Status und Stundenfenster unverändert.')
    if args.strict and report['status'] == 'critical':
        raise SystemExit(report['reason'])

if __name__ == '__main__':
    main()
