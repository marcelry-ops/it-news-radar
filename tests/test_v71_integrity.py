import datetime as dt
import json
import os
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch
import update_news
import update_cves
import radar_archive
import historical_resume
import radar_health
from radar_quality import merge_kev_records

ROOT=Path(__file__).resolve().parent.parent

class V71Integrity(unittest.TestCase):
    def mk(self,title,ident):
        return {'id':str(ident),'title':title,'url':'https://example.com/news/'+str(ident),
                'source':'heise Security','feedSource':'heise Security','published':dt.datetime.now(dt.timezone.utc).isoformat(),
                'excerpt':''}

    def test_security_false_negatives_from_uploaded_diagnostics(self):
        titles=[
            'Typo3 und Rejetto HFS werden attackiert',
            'Dutzende Sicherheitsprobleme in Wireshark 4.6.10 gelöst',
            'Diverse Schwachstellen in Apache Tomcat',
            'SAP bestätigt Angriffe auf Entwicklerkonten',
        ]
        for n,title in enumerate(titles):
            with self.subTest(title=title):
                self.assertTrue(update_news.eligible(self.mk(title,n),'Security'))

    def test_security_does_not_accept_generic_nonsecurity(self):
        for n,title in enumerate(('SAP baut Stellen ab', 'Wireshark Version 4.6 erschienen',
                                  'Schweizer Wetter am Dienstag')):
            self.assertFalse(update_news.eligible(self.mk(title,n),'Security'))

    def test_news_archive_keeps_nonselected_across_runs(self):
        with tempfile.TemporaryDirectory() as tmp:
            target=Path(tmp)/'news_archive.json'
            a=self.mk('Diverse Schwachstellen in Apache Tomcat',1)
            b=self.mk('Dutzende Sicherheitsprobleme in Wireshark 4.6.10 gelöst',2)
            n=radar_archive.news_archive([a,b],[a],path=target,eligible=update_news.eligible,
                                         deduplicate=update_news.deduplicate)
            self.assertEqual(n,2)
            n=radar_archive.news_archive([a],[a],path=target,eligible=update_news.eligible,
                                         deduplicate=update_news.deduplicate)
            self.assertEqual(n,2)
            data=json.loads(target.read_text())
            self.assertTrue(any(not x['everSelected'] for x in data['items']))

    def test_corrupt_archive_must_not_be_overwritten(self):
        with tempfile.TemporaryDirectory() as tmp:
            target=Path(tmp)/'bad.json'
            target.write_text('{broken')
            with self.assertRaises(ValueError):
                radar_archive.cve_archive([{'id':'CVE-2026-12345'}],path=target)
            self.assertEqual(target.read_text(),'{broken')

    def test_cve_archive_never_discards_previous_cve(self):
        with tempfile.TemporaryDirectory() as tmp:
            target=Path(tmp)/'cve_archive.json'
            radar_archive.cve_archive([{'id':'CVE-2024-12345','score':9}],path=target)
            radar_archive.cve_archive([{'id':'CVE-2026-99999','score':7}],path=target)
            data=radar_archive.read_cve_archive(target)
            self.assertEqual(data['count'],2)
            self.assertEqual({x['id'] for x in data['items']},{'CVE-2024-12345','CVE-2026-99999'})
            self.assertEqual({x['id']:x['score'] for x in data['items']},{'CVE-2024-12345':9,'CVE-2026-99999':7})

    def test_historical_progress_resumes_after_success(self):
        with tempfile.TemporaryDirectory() as tmp:
            path=Path(tmp)/'progress.json'
            calls=[]
            def fetch(url):
                calls.append(url)
                return {'totalResults':250,'vulnerabilities':[{'cve':{'id':'CVE-2026-'+str(10000+len(calls))}}]}
            args=(['vmware','microsoft'],3,100,1,fetch,lambda r: {'id':r['id'],'score':9},lambda x:True)
            rows,a=historical_resume.run(*args,path=path)
            self.assertEqual(len(rows),1)
            self.assertEqual(a['cursor'],1)
            rows,b=historical_resume.run(*args,path=path)
            self.assertEqual(len(rows),2)
            self.assertIn('startIndex=100',calls[-1])
            self.assertEqual(b['cursor'],2)

    def test_historical_failed_page_is_retried(self):
        with tempfile.TemporaryDirectory() as tmp:
            path=Path(tmp)/'progress.json'
            def failure(_url): raise TimeoutError('offline')
            args=(['vmware'],3,100,2,failure,lambda x:x,lambda x:True)
            rows,a=historical_resume.run(*args,path=path)
            self.assertEqual(a['cursor'],0)
            self.assertEqual(a['failures'],1)
            calls=[]
            def success(url):
                calls.append(url)
                return {'totalResults':0,'vulnerabilities':[]}
            rows,b=historical_resume.run(['vmware'],3,100,1,success,lambda x:x,lambda x:True,path=path)
            self.assertEqual(b['cursor'],0)
            self.assertEqual(b['completedCycles'],1)
            self.assertIn('startIndex=0',calls[0])

    def test_translation_cache_persists(self):
        class MockTranslator:
            calls=0
            def translate(self,source):
                self.calls+=1
                return 'Uebersetzt: '+source
        class MockLang:
            def __init__(self,code,t):self.code=code;self.t=t
            def get_translation(self,other):return self.t
        import sys,types
        translator=MockTranslator()
        fake_trans=types.ModuleType('argostranslate.translate')
        fake_trans.get_installed_languages=lambda:[MockLang('en',translator),MockLang('de',translator)]
        fake_argos=types.ModuleType('argostranslate');fake_argos.translate=fake_trans
        with tempfile.TemporaryDirectory() as tmp, patch.dict(sys.modules,{'argostranslate':fake_argos,'argostranslate.translate':fake_trans}):
            old=os.getcwd();os.chdir(tmp)
            try:
                a=[{'id':'CVE-2026-99999','description':'A remote attacker allows execution on the server.','title':None}]
                first=update_cves.translate_descriptions(a)
                self.assertGreater(first['translated'],0)
                count=translator.calls
                b=[{'id':'CVE-2026-99999','description':'A remote attacker allows execution on the server.','title':None}]
                second=update_cves.translate_descriptions(b)
                self.assertGreater(second['hits'],0)
                self.assertEqual(translator.calls,count)
                self.assertEqual(a[0]['description'],b[0]['description'])
            finally:os.chdir(old)

    def test_kev_backlog_rotates(self):
        kev={f'CVE-2026-{10000+i}':{'dateAdded':f'2026-11-{(i%20)+1:02d}'} for i in range(7)}
        seen=[]
        def lookup(cid):
            seen.append(cid)
            return {'id':cid,'score':9}
        rows={}
        first=merge_kev_records(rows,kev,lookup,max_missing=3,previous_backlog=[],reference_date=dt.date(2026,12,1))
        second=merge_kev_records(rows,kev,lookup,max_missing=3,previous_backlog=first['backlog'],reference_date=dt.date(2026,12,1))
        self.assertEqual(len(rows),6)
        self.assertEqual(len(set(seen)),6)
        self.assertEqual(len(second['backlog']),1)

    def test_health_check_reports_staleness_and_feed_errors(self):
        now=dt.datetime(2026,12,1,12,tzinfo=dt.timezone.utc)
        out=radar_health.check({'updatedAt':'2026-12-01T05:00:00Z'},
           {'updatedAt':'2026-12-01T11:00:00Z','nvdCacheComplete':True},
           diag={'feedFailures':['A']}, now=now)
        self.assertFalse(out['ok'])
        self.assertFalse(next(x for x in out['checks'] if x['check']=='news')['ok'])
        self.assertFalse(next(x for x in out['checks'] if x['check']=='feeds')['ok'])

    def test_nvd_watermark_monotonic_and_persistent(self):
        from nvd_incremental import read_watermark, write_watermark
        with tempfile.TemporaryDirectory() as tmp:
            path=Path(tmp)/'nvd_watermark.json'
            old=dt.datetime(2026,11,30,12,tzinfo=dt.timezone.utc)
            new=dt.datetime(2026,12,1,12,tzinfo=dt.timezone.utc)
            self.assertIsNone(read_watermark(path))
            write_watermark(old,path)
            self.assertEqual(read_watermark(path),old)
            with self.assertRaises(ValueError):write_watermark(old-dt.timedelta(days=1),path)
            self.assertEqual(read_watermark(path),old)
            write_watermark(new,path)
            self.assertEqual(read_watermark(path),new)

    def test_nvd_watermark_workflow_committed(self):
        code=(ROOT/'update_cves.py').read_text()
        workflow=(ROOT/'.github/workflows/cve.yml').read_text()
        self.assertIn('write_watermark(nvd_query_end)',code)
        self.assertIn('nvd_watermark.json',workflow)
        self.assertIn('nvdCatchupPending',code)

    def test_workflows_persist_new_files(self):
        a=(ROOT/'.github/workflows/news.yml').read_text()
        b=(ROOT/'.github/workflows/cve.yml').read_text()
        for field in ('news_archive.json','news_diagnostics.json'):
            self.assertIn(field,a)
        for field in ('cve_archive.json','translation_cache.json','historical_progress.json'):
            self.assertIn(field,b)
        self.assertIn('radar_health.py', (ROOT/'.github/workflows/radar-watchdog.yml').read_text())

if __name__=='__main__':unittest.main()
