import argparse, datetime as dt, json, os
from pathlib import Path

def due(path, field, minutes, trigger, now=None):
    if trigger == 'manual': return True
    try:
        stamp=dt.datetime.fromisoformat(json.loads(Path(path).read_text())[field].replace('Z','+00:00'))
        if stamp.tzinfo is None: stamp=stamp.replace(tzinfo=dt.timezone.utc)
        age=((now or dt.datetime.now(dt.timezone.utc))-stamp).total_seconds()/60
        return age < 0 or age >= minutes
    except (OSError, ValueError, KeyError, TypeError, AttributeError): return True

if __name__ == '__main__':
    p=argparse.ArgumentParser();p.add_argument('path');p.add_argument('field');p.add_argument('minutes',type=int);p.add_argument('trigger');a=p.parse_args()
    result=due(a.path,a.field,a.minutes,a.trigger)
    print('Full collection required:',result)
    with open(os.environ['GITHUB_OUTPUT'],'a') as f:f.write('should_run='+str(result).lower()+'\n')
