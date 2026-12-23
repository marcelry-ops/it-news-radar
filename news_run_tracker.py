#!/usr/bin/env python3
"""Track scheduled news runs and avoid redundant full collection runs."""
from __future__ import annotations
import argparse
import datetime as dt
import json
import os
from pathlib import Path

UTC = dt.timezone.utc
HISTORY = Path('news_run_history.json')
FRESH_MINUTES = 50  # schedule every 20 min; one full collection roughly hourly
MAX_RUNS = 500


def parse_time(value):
    if not isinstance(value, str) or not value:
        return None
    try:
        result = dt.datetime.fromisoformat(value.replace('Z', '+00:00'))
        return result.replace(tzinfo=UTC) if result.tzinfo is None else result.astimezone(UTC)
    except ValueError:
        return None


def read_json(path, default):
    try:
        return json.loads(Path(path).read_text(encoding='utf-8'))
    except (OSError, ValueError, TypeError):
        return default


def published_at():
    payload = read_json('news.json', {})
    return payload.get('updatedAt') if isinstance(payload, dict) else None


def freshness_decision(event_name, now=None, freshness_minutes=FRESH_MINUTES):
    now = now or dt.datetime.now(UTC)
    if event_name not in ('schedule', 'external'):
        return True, 'Manueller Lauf: Aktualisierung wird erzwungen.'
    stamp = parse_time(published_at())
    if stamp is None:
        return True, 'Kein gültiger Veröffentlichungszeitstempel: Aktualisierung erforderlich.'
    age = (now - stamp).total_seconds() / 60
    if age < 0 or age >= freshness_minutes:
        return True, f'News-Daten sind {age:.1f} Minuten alt: Aktualisierung erforderlich.'
    return False, f'Letzte News-Veröffentlichung vor {age:.1f} Minuten; nächster Zeitplan prüft erneut.'


def command_check(args):
    should_run, reason = freshness_decision(args.event)
    output = os.environ.get('GITHUB_OUTPUT')
    if output:
        with open(output, 'a', encoding='utf-8') as handle:
            handle.write(f"should_run={'true' if should_run else 'false'}\n")
            handle.write(f'reason={reason}\n')
    summary = os.environ.get('GITHUB_STEP_SUMMARY')
    if summary:
        with open(summary, 'a', encoding='utf-8') as handle:
            handle.write(f'### News-Zeitsteuerung\n\n{reason}\n')
    print(reason)


def command_start(args):
    payload = read_json(HISTORY, {'schemaVersion': 1, 'runs': [], 'lastSuccessful': None})
    if not isinstance(payload, dict):
        payload = {'schemaVersion': 1, 'runs': [], 'lastSuccessful': None}
    runs = payload.get('runs') if isinstance(payload.get('runs'), list) else []
    record = {
        'runId': os.environ.get('GITHUB_RUN_ID', 'local'),
        'runNumber': os.environ.get('GITHUB_RUN_NUMBER'),
        'event': os.environ.get('GITHUB_EVENT_NAME', 'unknown'),
        'plannedTrigger': os.environ.get('GITHUB_EVENT_SCHEDULE') or 'manual',
        'startedAt': dt.datetime.now(UTC).isoformat(),
        'status': 'running',
        'previousPublishedAt': published_at(),
    }
    runs.append(record)
    payload['schemaVersion'] = 1
    payload['runs'] = runs[-MAX_RUNS:]
    payload.setdefault('lastSuccessful', None)
    HISTORY.write_text(json.dumps(payload, ensure_ascii=False, indent=2) + '\n', encoding='utf-8')
    print(f"Erfassung gestartet: Run {record['runId']}")


def command_finish(args):
    payload = read_json(HISTORY, {'schemaVersion': 1, 'runs': [], 'lastSuccessful': None})
    if not isinstance(payload, dict):
        payload = {'schemaVersion': 1, 'runs': [], 'lastSuccessful': None}
    runs = payload.get('runs') if isinstance(payload.get('runs'), list) else []
    run_id = os.environ.get('GITHUB_RUN_ID', 'local')
    record = next((row for row in reversed(runs) if row.get('runId') == run_id and row.get('status') == 'running'), None)
    if record is None:
        record = {'runId': run_id, 'event': os.environ.get('GITHUB_EVENT_NAME', 'unknown'),
                  'plannedTrigger': os.environ.get('GITHUB_EVENT_SCHEDULE') or 'manual',
                  'startedAt': None}
        runs.append(record)
    completed = dt.datetime.now(UTC)
    record['finishedAt'] = completed.isoformat()
    record['workflowConclusion'] = args.conclusion
    current_published = published_at()
    previous_published = record.get('previousPublishedAt')
    current_dt, previous_dt = parse_time(current_published), parse_time(previous_published)
    if args.conclusion == 'success':
        # A successful scan may retain the prior published file when there were no
        # relevant items. Record the scan as completed, but only call it published
        # when the public timestamp actually advanced.
        if current_dt and (previous_dt is None or current_dt > previous_dt):
            record['status'] = 'published'
            record['publishedAt'] = current_published
            payload['lastSuccessful'] = {
                'runId': run_id,
                'startedAt': record.get('startedAt'),
                'finishedAt': record['finishedAt'],
                'publishedAt': current_published,
                'event': record.get('event'),
            }
        else:
            record['status'] = 'completed_without_new_publication'
            record['publishedAt'] = current_published
    else:
        record['status'] = 'failed_or_cancelled'
        record['publishedAt'] = current_published
    start, end = parse_time(record.get('startedAt')), completed
    if start:
        record['durationSeconds'] = round((end - start).total_seconds(), 1)
    payload['schemaVersion'] = 1
    payload['runs'] = runs[-MAX_RUNS:]
    payload.setdefault('lastSuccessful', None)
    HISTORY.write_text(json.dumps(payload, ensure_ascii=False, indent=2) + '\n', encoding='utf-8')
    print(f"News-Lauf beendet: {record['status']}; veröffentlicht: {current_published or 'unbekannt'}")


def main():
    parser = argparse.ArgumentParser()
    sub = parser.add_subparsers(dest='command', required=True)
    check = sub.add_parser('check')
    check.add_argument('--event', default=os.environ.get('GITHUB_EVENT_NAME', 'schedule'))
    check.set_defaults(func=command_check)
    start = sub.add_parser('start'); start.set_defaults(func=command_start)
    finish = sub.add_parser('finish')
    finish.add_argument('--conclusion', choices=['success', 'failure', 'cancelled'], required=True)
    finish.set_defaults(func=command_finish)
    args = parser.parse_args()
    args.func(args)

if __name__ == '__main__':
    main()
