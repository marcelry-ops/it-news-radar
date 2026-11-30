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
    def test_siemens_cpe_vendor_and_hyphens(self):
        p=profile('Siemens Industrieautomation',['SIMATIC S7-1500'])
        row=item('siemens / s7_1500')
        hit=assess(row,p)
        self.assertIsNotNone(hit)
        self.assertIn('curated_alias',hit['matchMethods'])
        self.assertEqual('product_match_version_unverified',hit['matchStatus'])

    def test_hitachi_short_product_alias_with_vendor(self):
        p=profile('Hitachi Energy Leittechnik',['MicroSCADA X SYS600'])
        self.assertIsNotNone(assess(item('hitachi energy / sys600'),p))
        self.assertIsNone(assess(item('unrelated vendor / sys600'),p))

    def test_schneider_rebranded_name(self):
        p=profile('Schneider Fernwirk und SPS',['Easergy T300'])
        self.assertIsNotNone(assess(item('schneider electric / powerlogic_t300'),p))

    def test_generic_substring_not_accepted(self):
        p=profile('Siemens Industrieautomation',['SIMATIC S7-1500'])
        self.assertIsNone(assess(item('siemens / s7_1500_extended'),p))

    def test_missing_vendor_not_accepted_by_alias(self):
        p=profile('Siemens Industrieautomation',['SICAM A8000'])
        self.assertIsNone(assess(item('sicam a8000 series'),p))

    def test_does_not_infer_confirmed_from_alias(self):
        result,_=make_asset_view([item('hitachi energy / sys600')], [profile('Hitachi Energy Leittechnik',['MicroSCADA X SYS600'])])
        self.assertEqual('product_match_version_unverified',result[0]['assetRelevance']['status'])

    def test_exclusion_takes_precedence(self):
        p=profile('Hitachi Energy Leittechnik',['MicroSCADA X SYS600'])
        p['excludedCves']=['CVE-2026-12345']
        self.assertIsNone(assess(item('hitachi energy / sys600'),p))

    def test_invalid_alias_file_rejected(self):
        with tempfile.TemporaryDirectory() as d:
            path=Path(d)/'bad.json'
            path.write_text(json.dumps({'version':1,'entries':[{'vendor':'unknown','product':'A','aliases':['x']}]}))
            with self.assertRaises(ValueError):load_product_aliases(path)

    def test_ot_domains_configured_and_validated(self):
        sources=load_sources()
        ids={x['id'] for x in sources}
        self.assertTrue({'ot_siemens','ot_schneider','ot_hitachi','ot_cisa_ics','ot_moxa'} <= ids)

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
