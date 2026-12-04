import datetime as dt
import json
import tempfile
import unittest
from pathlib import Path
import sys
sys.path.insert(0,str(Path(__file__).resolve().parents[1]))
import update_cyber_incidents as m

class CyberTests(unittest.TestCase):
    def sample(self,title,summary='',date=None,url='https://example.com/article'):
        return dict(title=title, summary=summary, description=summary, source='Fachmedium',
                    url=url,published=(date or m.NOW).isoformat())
    def test_swiss_breach(self):
        x=m.classify(self.sample('Schweizer Firma: Hacker stehlen Kundendaten nach Cyberangriff'))
        self.assertEqual(x['region'],'Schweiz')
        self.assertEqual(x['outcome'],'Erfolgreich gemeldet')
    def test_defended(self):
        x=m.classify(self.sample('DDoS-Angriff auf Schweizer Behörde abgewehrt'))
        self.assertEqual(x['outcome'],'Abgewehrt')
    def test_mixed(self):
        x=m.classify(self.sample('Daten gestohlen: weiterer Angriff in Zürich abgewehrt'))
        self.assertEqual(x['outcome'],'Teilweise erfolgreich / gemischt')
    def test_generic_patch_excluded(self):
        self.assertIsNone(m.classify(self.sample('Kritische Sicherheitslücke: Patch verfügbar')))
    def test_advice_excluded(self):
        self.assertIsNone(m.classify(self.sample('So schützen Sie sich vor Ransomware-Angriffen')))
    def test_unknown_location(self):
        self.assertEqual(m.classify(self.sample('Hackers stole data from software company'))['region'],'Unbekannt')
    def test_unknown_success(self):
        self.assertEqual(m.classify(self.sample('Cyberangriff auf deutsche Firma untersucht'))['outcome'],'Unbekannt')
    def test_claim(self):
        self.assertEqual(m.classify(self.sample('Hacker behaupten Daten gestohlen in Zürich'))['evidence'],'Unbestätigte Behauptung')
    def test_high_precision_dedup(self):
        x=m.classify(self.sample('Schweizer Firma gehackt',url='https://a.example/1'))
        y=m.classify(self.sample('Schweizer Firma gehackt',url='https://b.example/2'))
        self.assertEqual(len(m.consolidate([x,y])),1)
        self.assertEqual(len(m.consolidate([x,y])[0]['sources']),2)
    def test_no_merge_distinct(self):
        a=m.classify(self.sample('Schweizer Firma A gehackt',url='https://a.example/1'))
        b=m.classify(self.sample('Schweizer Firma B gehackt',url='https://b.example/2'))
        self.assertEqual(len(m.consolidate([a,b])),2)
    def test_archive_keep(self):
        x=m.classify(self.sample('Schweizer Firma gehackt'))
        x['firstSeenAt']='2026-01-01T00:00:00+00:00'
        y=m.classify(self.sample('Schweizer Firma gehackt'))
        self.assertEqual(m.archive([x],[y])[0]['firstSeenAt'],'2026-01-01T00:00:00+00:00')
    def test_json_files(self):
        row=m.classify(self.sample('Schweizer Firma: Hacker stehlen Kundendaten'))
        with tempfile.TemporaryDirectory() as tmp:
            out=Path(tmp);diag=m.publish([row],[],{},output=out)
            self.assertEqual(diag['incidentCount'],1)
            for filename in ['cyber_incidents.json','cyber_incidents_archive.json','cyber_incidents_diagnostics.json']:
                self.assertIn('updatedAt',json.loads((out/filename).read_text(encoding='utf8')))
    def test_swiss_incident_phrasing(self):
        for title in [
            'KI-Agenten greifen zehn Schweizer Institutionen an',
            'Angreifer dringen in Softwareablage von Avaloq ein',
            'Cyberkriminelle erbeuten Daten der Privatbank Maerki Baumann',
        ]:
            with self.subTest(title=title):
                self.assertIsNotNone(m.classify(self.sample(title)),title)
    def test_cve_not_incident(self):
        self.assertIsNone(m.classify(self.sample('Neue CVE-2026-1234 Schwachstelle in Linux - Patch verfügbar')))
    def test_timestamp(self):
        self.assertEqual(m.parse_date('Fri, 04 Dec 2026 07:00:00 GMT').hour,7)
    def test_feed_config(self):
        self.assertGreaterEqual(len(m.FEEDS),9)
        self.assertTrue(any('BleepingComputer'==f[0] for f in m.FEEDS))

if __name__=='__main__':unittest.main()
