import unittest
import json
from pathlib import Path
from update_cves import discover_ot_direct_feeds, vendor_source_summary, load_sources, backfill_products_from_evidence
from asset_relevance import load_profiles

class Version65Tests(unittest.TestCase):
    def test_official_atom_feed(self):
        atom=b'<feed xmlns="http://www.w3.org/2005/Atom"><entry><title>Product CVE-2026-23456</title><link href="https://example.org/CVE-2026-34567"/></entry></feed>'
        calls=[]
        def fetch(url): calls.append(url);return atom
        rows=[{'id':'ot_siemens','enabled':True,'name':'Siemens ProductCERT'}]
        result,status=discover_ot_direct_feeds(rows,fetch)
        self.assertEqual(['CVE-2026-23456','CVE-2026-34567'],result['Siemens ProductCERT'])
        self.assertEqual('ok',status['Siemens ProductCERT']['status'])
        self.assertTrue(calls[0].startswith('https://cert-portal.siemens.com/'))

    def test_ics_rss_feed(self):
        rss=b'<rss><channel><item><title>CVE-2026-12345</title></item></channel></rss>'
        rows=[{'id':'ot_cisa_ics','enabled':True,'name':'CISA ICS Advisories'}]
        results,diag=discover_ot_direct_feeds(rows,lambda url:rss)
        self.assertEqual(['CVE-2026-12345'],results['CISA ICS Advisories'])

    def test_failed_feed_is_reported(self):
        rows=[{'id':'ot_cisa_ics','enabled':True,'name':'CISA ICS Advisories'}]
        def error(_): raise TimeoutError('nicht erreichbar')
        result,diag=discover_ot_direct_feeds(rows,error)
        self.assertEqual({},result)
        self.assertEqual('failed',diag['CISA ICS Advisories']['status'])

    def test_disabled_feed_not_fetched(self):
        rows=[{'id':'ot_siemens','enabled':False,'name':'Siemens'}]
        result,diag=discover_ot_direct_feeds(rows,lambda _:self.fail('called'))
        self.assertEqual({},result)

    def test_per_vendor_diagnostics(self):
        hits={'Siemens':['CVE-2026-12345','CVE-2026-23456'],'Moxa':['CVE-2026-23456']}
        out=vendor_source_summary(hits,{}, {'CVE-2026-12345'},set(),{'CVE-2026-23456'})
        self.assertEqual(1,out['Siemens']['validated'])
        self.assertEqual(1,out['Moxa']['deferred'])
        self.assertEqual(0,out['Moxa']['validated'])

    def test_high_confidence_product_backfill(self):
        row={'description':'PHP-FPM issue','references':['https://github.com/php/php-src/security/advisories/GHSA-1234'],'products':[]}
        backfill_products_from_evidence(row)
        self.assertEqual(['PHP'],row['products'])
        self.assertEqual('official_vendor_advisory_url',row['productEvidence'])

    def test_no_product_guess_from_just_description(self):
        row={'description':'PHP-FPM issue','references':[],'products':[]}
        backfill_products_from_evidence(row)
        self.assertEqual([],row['products'])

    def test_real_profiles(self):
        profiles=load_profiles(Path(__file__).resolve().parents[1]/'asset_profiles.json')
        self.assertEqual(25,len(profiles))
        self.assertEqual(102,sum(len(p['products']) for p in profiles))

    def test_real_sources(self):
        self.assertEqual(11,len(load_sources()))

if __name__=='__main__':unittest.main()
