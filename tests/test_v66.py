import unittest
import json
import urllib.parse
from pathlib import Path
from update_cves import asset_search_terms, discover_asset_cves, load_sources
from asset_relevance import load_profiles

class ConsolidatedTests(unittest.TestCase):
    def test_profile_search_uses_managed_names(self):
        names=asset_search_terms([{'name':'Test','products':['SICAM A8000','SIMATIC S7-1500','SAP','SICAM A8000']}])
        self.assertEqual(['SICAM A8000','SIMATIC S7-1500'],names)

    def test_confirmed_structured_product_match(self):
        calls=[]
        def mock(url):
            calls.append(urllib.parse.parse_qs(urllib.parse.urlparse(url).query)['keywordSearch'][0])
            return {'vulnerabilities':[{'cve':{'id':'CVE-2026-12345','vulnStatus':'Analyzed',
                'descriptions':[{'lang':'en','value':'Control device issue'}],
                'configurations':[{'nodes':[{'cpeMatch':[{'criteria':'cpe:2.3:a:microsoft:exchange_server:*:*:*:*:*:*:*:*','vulnerable':True}]}]}]}}]}
        profiles=[{'name':'Siemens Energieautomatisierung','products':['microsoft / exchange server'], 'exposure':'unknown','criticality':'unknown','confirmedCves':[],'excludedCves':[]}]
        rows,d=discover_asset_cves(profiles,{},fetch=mock,budget=1)
        self.assertEqual(1,d['attempted'])
        self.assertEqual(1,len(rows))
        self.assertEqual('CVE-2026-12345',rows[0]['id'])

    def test_no_name_match_from_description(self):
        def mock(url):
            return {'vulnerabilities':[{'cve':{'id':'CVE-2026-12346','vulnStatus':'Analyzed',
                'descriptions':[{'lang':'en','value':'SICAM A8000 mentioned, but a different product is vulnerable'}],
                'configurations':[{'nodes':[{'cpeMatch':[{'criteria':'cpe:2.3:a:example:unrelated:*:*:*:*:*:*:*:*','vulnerable':True}]}]}]}}]}
        p=[{'name':'Siemens Energieautomatisierung','products':['SICAM A8000'],'exposure':'unknown','criticality':'unknown','confirmedCves':[],'excludedCves':[]}]
        rows,d=discover_asset_cves(p,fetch=mock,budget=1)
        self.assertEqual([],rows)
        self.assertEqual(1,d['rejected'])

    def test_query_rotation_and_failure(self):
        p=[{'name':'Siemens Energieautomatisierung','products':['SICAM A8000','SIMATIC S7-1500','SIPROTEC 5'],'exposure':'unknown','criticality':'unknown','confirmedCves':[],'excludedCves':[]}]
        def fail(url):raise TimeoutError()
        _,a=discover_asset_cves(p,{'nextIndex':1},fetch=fail,budget=2)
        self.assertEqual(2,a['attempted']);self.assertEqual(2,a['failures'])
        self.assertEqual(0,a['nextIndex'])

    def test_no_config_keeps_no_requests(self):
        rows,d=discover_asset_cves([],fetch=lambda _: self.fail('called'))
        self.assertEqual([],rows);self.assertEqual(0,d['attempted'])

    def test_uploaded_configuration(self):
        root=Path(__file__).resolve().parents[1]
        self.assertTrue(load_profiles(root/'asset_profiles.json'))
        self.assertTrue(load_sources(root/'cve_sources.json'))

if __name__=='__main__':unittest.main()
