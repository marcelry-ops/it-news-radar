import unittest
import json
from pathlib import Path
from update_cves import vendor_source_summary, load_sources, backfill_products_from_evidence
from asset_relevance import load_profiles

class Version65Tests(unittest.TestCase):
    def test_retired_ot_adapter_not_present(self):
        import update_cves
        self.assertFalse(hasattr(update_cves,'discover_ot_direct_feeds'))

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
        self.assertTrue(profiles)
        self.assertTrue(all(p['products'] for p in profiles))

    def test_real_sources(self):
        self.assertTrue({'nvd','cveorg'} <= {x['id'] for x in load_sources()})

if __name__=='__main__':unittest.main()
