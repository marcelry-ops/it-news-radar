import datetime as dt
import json
import tempfile
import unittest
from pathlib import Path
from freshness_guard import due
from update_news import update_feed_history, feed_key

class GuardTests(unittest.TestCase):
    def test_freshness(self):
        now=dt.datetime(2026,12,26,tzinfo=dt.timezone.utc)
        with tempfile.TemporaryDirectory() as d:
            p=Path(d)/'data.json'
            self.assertTrue(due(p,'updatedAt',110,'external',now))
            p.write_text(json.dumps({'updatedAt':now.isoformat()}))
            self.assertFalse(due(p,'updatedAt',110,'external',now))
            self.assertTrue(due(p,'updatedAt',110,'manual',now))
            self.assertTrue(due(p,'updatedAt',110,'schedule',now+dt.timedelta(minutes=110)))
            self.assertTrue(due(p,'updatedAt',110,'external',now-dt.timedelta(minutes=1)))
    def test_feed_history(self):
        feeds=[('same','https://example.com/a'),('same','https://example.com/b')]
        with tempfile.TemporaryDirectory() as d:
            p=Path(d)/'history.json'
            failure=[{'key':feed_key(feeds[0]),'error':'timeout'}]
            for _ in range(3): result=update_feed_history(feeds,failure,history_path=p)
            self.assertEqual(3,result['feeds'][feed_key(feeds[0])]['consecutiveFailures'])
            self.assertEqual(1,result['failedSources'])
            self.assertEqual(0,update_feed_history(feeds,[],history_path=p)['failedSources'])
