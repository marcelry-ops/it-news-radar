import json
import tempfile
import unittest
from pathlib import Path

from radar_metrics import record

ROOT = Path(__file__).resolve().parents[1]


class MetricsTests(unittest.TestCase):
    def setUp(self):
        self.sample = {'updatedAt': '2026-12-01T12:29:04Z',
                       'performanceDiagnostics': {'mode': 'deep', 'totalSeconds': 375.821,
                                                  'stageSeconds': {'translation': 236.337},
                                                  'http': {'nvd_attempts': 48}},
                       'translationCacheDiagnostics': {'hits': 25, 'misses': 12, 'translated': 10},
                       'kevStats': {'deferred': 1630}}

    def test_first_run(self):
        got = record(self.sample)
        self.assertEqual(got['cveRuns'][0]['cacheHits'], 25)
        self.assertEqual(got['cveRuns'][0]['translationSeconds'], 236.337)
        self.assertEqual(got['cveRuns'][0]['kevDeferred'], 1630)

    def test_retry_idempotent(self):
        old = record(self.sample)
        self.assertEqual(len(record(self.sample, old)['cveRuns']), 1)

    def test_retention_last_90(self):
        old = {'cveRuns': [{'updatedAt': f'2026-11-{day // 10 + 1:02d}T{day % 10:02d}:00:00Z'} for day in range(120)]}
        got = record(self.sample, old)
        self.assertEqual(len(got['cveRuns']), 90)

    def test_broken_previous_history_not_overwritten(self):
        with self.assertRaises(ValueError):
            record(self.sample, {'cveRuns': None})

    def test_missing_perf_rejected(self):
        with self.assertRaises(ValueError):
            record({'updatedAt': '2026-12-01'})


class UiTests(unittest.TestCase):
    def test_archive_filters(self):
        src = (ROOT / 'news-archiv.html').read_text(encoding='utf-8')
        for name in ['id="category"', 'id="source"', 'id="days"', 'id="sort"', 'id="visibility"', 'id="search"']:
            self.assertIn(name, src)
        self.assertIn('Europe/Zurich', src)

    def test_dashboard_preserves_header_links(self):
        src = (ROOT / 'index.html').read_text(encoding='utf-8')
        self.assertIn('class="header-utility"', src)
        self.assertIn('news-archiv.html', src)
        self.assertIn('systemstatus.html', src)
        self.assertIn('Letzte Aktualisierung:', src)

    def test_status_uses_optional_real_history(self):
        src = (ROOT / 'systemstatus.html').read_text(encoding='utf-8')
        self.assertIn('radar_metrics.json', src)
        self.assertIn(".catch(()=>null)", src)
        self.assertIn('Europe/Zurich', src)

    def test_v71_security_detection_regression(self):
        import update_news
        examples = [
            'Typo3 und Rejetto HFS werden attackiert',
            'Dutzende Sicherheitsprobleme in Wireshark 4.6.10 gelöst',
            'Diverse Schwachstellen in Apache Tomcat',
            'SAP bestätigt Angriffe auf Entwicklerkonten',
        ]
        for title in examples:
            with self.subTest(title=title):
                item = {'title': title, 'excerpt': '', 'feedSource': 'heise Security', 'source': 'heise Security', 'feedHint': 'Security'}
                self.assertTrue(update_news.eligible(item, 'Security'))


if __name__ == '__main__':
    unittest.main()
