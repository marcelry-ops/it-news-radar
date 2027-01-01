import json
import tempfile
import unittest
from pathlib import Path
from asset_relevance import assess, load_product_aliases, make_asset_view
from update_cves import load_sources, discover_extra_sources


def profile(name, products):
    return {'name':name,'products':products,'exposure':'unknown','criticality':'unknown',
            'confirmedCves':[],'excludedCves':[]}


def item(product, cid='CVE-2026-12345'):
    return {'id':cid,'products':[product],'priorityProducts':[],'riskScore':70,'knownExploited':False}


class OTAliasTests(unittest.TestCase):
    def test_retired_ot_aliases_not_used(self):
        for name, product, observed in [('Siemens','SIMATIC S7-1500','siemens / s7_1500'),('Hitachi','MicroSCADA X SYS600','hitachi energy / sys600'),('Schneider','Easergy T300','schneider electric / powerlogic_t300')]:
            with self.subTest(name=name):
                self.assertIsNone(assess(item(observed),profile(name,[product])))

    def test_generic_substring_not_accepted(self):
        p=profile('Siemens Industrieautomation',['SIMATIC S7-1500'])
        self.assertIsNone(assess(item('siemens / s7_1500_extended'),p))

    def test_missing_vendor_not_accepted_by_alias(self):
        p=profile('Siemens Industrieautomation',['SICAM A8000'])
        self.assertIsNone(assess(item('sicam a8000 series'),p))

    def test_exact_it_match_not_confirmed(self):
        result,_=make_asset_view([item('microsoft / exchange server')],[profile('Microsoft',['microsoft / exchange server'])])
        self.assertEqual('product_match_version_unverified',result[0]['assetRelevance']['status'])

    def test_exclusion_takes_precedence(self):
        p=profile('Hitachi Energy Leittechnik',['MicroSCADA X SYS600'])
        p['excludedCves']=['CVE-2026-12345']
        self.assertIsNone(assess(item('hitachi energy / sys600'),p))

    def test_retired_alias_file_ignored(self):
        self.assertEqual([],load_product_aliases('nonexistent.json'))

    def test_no_ot_sources(self):
        self.assertFalse(any(x['id'].startswith('ot_') for x in load_sources()))

    def test_vendor_discovery_uses_google_news_rss_not_arbitrary_endpoints(self):
        xml=b'<rss><channel><item><title>Advisory CVE-2026-12345</title></item></channel></rss>'
        seen=[]
        def fake(url):
            seen.append(url)
            return xml
        results,errors=discover_extra_sources([{'id':'ot_hitachi','type':'vendor_search','name':'Hitachi Energy Advisories','enabled':True,'domain':'hitachienergy.com'}],fetch=fake)
        self.assertEqual(['CVE-2026-12345'],results['Hitachi Energy Advisories'])
        self.assertEqual([],errors)
        self.assertIn('news.google.com/rss/search',seen[0])

if __name__ == '__main__':unittest.main()
