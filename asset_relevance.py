"""Conservative, publication-safe relevance profiles for an editorial CVE radar.

The output deliberately contains no hostnames, IPs, software versions, usernames,
asset identifiers, or raw inventory. Product-only matching never proves affectedness.
"""
from __future__ import annotations
import json
import re
from pathlib import Path

ID_RE = re.compile(r'^CVE-\d{4}-\d{4,}$')
NAME_RE = re.compile(r'^[A-Za-z0-9][A-Za-z0-9 _./+()-]{0,79}$')
EXPOSURE = {'internet': 3, 'internal': 2, 'isolated': 1, 'unknown': 0}
CRITICALITY = {'critical': 3, 'high': 2, 'normal': 1, 'unknown': 0}


def load_profiles(path: str | Path):
    """No private inventory fields are accepted to avoid unintended publication."""
    path = Path(path)
    if not path.exists():
        return []
    payload = json.loads(path.read_text(encoding='utf-8'))
    if not isinstance(payload, dict) or payload.get('version') != 1 or not isinstance(payload.get('profiles'), list):
        raise ValueError('asset_profiles.json: version=1 und profiles-Liste erforderlich')
    if len(payload['profiles']) > 100:
        raise ValueError('asset_profiles.json: maximal 100 Profile')
    profiles, seen = [], set()
    for row in payload['profiles']:
        allowed = {'name', 'products', 'exposure', 'criticality', 'confirmedCves', 'excludedCves'}
        if not isinstance(row, dict) or set(row) - allowed:
            raise ValueError('asset_profiles.json: unzulaessiges Feld (keine Hostnamen, IPs oder Inventardetails)')
        name = row.get('name')
        if not isinstance(name, str) or not NAME_RE.fullmatch(name) or name.casefold() in seen:
            raise ValueError('asset_profiles.json: fehlender, doppelter oder ungueltiger Profilname')
        seen.add(name.casefold())
        products = row.get('products')
        if not isinstance(products, list) or not 1 <= len(products) <= 25 or any(not isinstance(x, str) or not NAME_RE.fullmatch(x) for x in products):
            raise ValueError('asset_profiles.json: products ungueltig')
        if row.get('exposure', 'unknown') not in EXPOSURE or row.get('criticality','unknown') not in CRITICALITY:
            raise ValueError('asset_profiles.json: exposure/criticality ungueltig')
        for field in ('confirmedCves', 'excludedCves'):
            ids = row.get(field, [])
            if not isinstance(ids, list) or len(ids) > 250 or any(not isinstance(x,str) or not ID_RE.fullmatch(x) for x in ids):
                raise ValueError('asset_profiles.json: '+field+' ungueltig')
        if set(row.get('confirmedCves',[])) & set(row.get('excludedCves',[])):
            raise ValueError('asset_profiles.json: widerspruechlicher CVE-Nachweis')
        profiles.append(dict(name=name, products=products, exposure=row.get('exposure','unknown'),
                             criticality=row.get('criticality','unknown'),
                             confirmedCves=row.get('confirmedCves',[]), excludedCves=row.get('excludedCves',[])))
    return profiles


def _norm(value):
    return re.sub(r'[^a-z0-9]+',' ',value.casefold()).strip()


# The registry is intentionally curated: fuzzy/substring matching can yield
# incorrect affectedness for industrial controllers with similar model numbers.
VENDOR_ALIASES = {
    'siemens': {'siemens'},
    'schneider electric': {'schneider electric', 'schneider'},
    'hitachi energy': {'hitachi energy', 'hitachi', 'abb power grids'},
    'abb': {'abb'}, 'ge vernova': {'ge vernova', 'general electric', 'ge digital', 'ge'},
    'sel': {'sel', 'schweitzer engineering laboratories'},
    'cisco': {'cisco'}, 'moxa': {'moxa'}, 'hirschmann': {'hirschmann', 'belden'},
    'phoenix contact': {'phoenix contact'}, 'wago': {'wago'},
    'rockwell automation': {'rockwell automation', 'rockwell', 'allen bradley'},
}


def load_product_aliases(path=None):
    """Read curated product variants; reject unsafe/broad or ambiguous rules."""
    path = Path(path) if path else Path(__file__).with_name('ot_product_aliases.json')
    if not path.exists():
        return []
    payload = json.loads(path.read_text(encoding='utf-8'))
    if not isinstance(payload, dict) or payload.get('version') != 1 or not isinstance(payload.get('entries'), list):
        raise ValueError('ot_product_aliases.json: ungueltiges Format')
    if len(payload['entries']) > 250:
        raise ValueError('ot_product_aliases.json: zu viele Eintraege')
    entries = []
    seen = set()
    for rule in payload['entries']:
        if not isinstance(rule, dict) or set(rule) != {'vendor', 'product', 'aliases'}:
            raise ValueError('ot_product_aliases.json: ungueltige Regel')
        vendor, product, aliases = rule['vendor'], rule['product'], rule['aliases']
        if (not isinstance(vendor, str) or _norm(vendor) not in VENDOR_ALIASES or
            not isinstance(product, str) or not NAME_RE.fullmatch(product) or
            not isinstance(aliases, list) or not 1 <= len(aliases) <= 15 or
            any(not isinstance(a, str) or not NAME_RE.fullmatch(a) or len(_norm(a)) < 3 for a in aliases)):
            raise ValueError('ot_product_aliases.json: Hersteller, Produkt oder Alias ungueltig')
        key = (_norm(vendor), _norm(product))
        if key in seen:
            raise ValueError('ot_product_aliases.json: doppelte Produktregel')
        seen.add(key)
        entries.append((key[0], key[1], {_norm(a) for a in aliases} | {key[1]}))
    return entries


def _split_cpe_label(value):
    """Keep vendor and model separate, never match vendor names as products."""
    left, separator, right = value.partition(' / ')
    if separator:
        return _norm(left), _norm(right)
    return '', _norm(value)


def _vendor_compatible(expected, observed):
    return bool(observed and observed in VENDOR_ALIASES.get(expected, {expected}))


def _profile_vendor(profile, product):
    name = _norm(profile['name'])
    item = _norm(product)
    for vendor, variants in VENDOR_ALIASES.items():
        if any(v in name.split(' ') for v in variants if ' ' not in v) or any(name.startswith(v + ' ') for v in variants):
            return vendor
        if any(item.startswith(v + ' ') for v in variants):
            return vendor
    return None


def _product_hits(row, profile, alias_rules):
    raw = (row.get('priorityProducts') or []) + (row.get('products') or [])
    sources = [_split_cpe_label(x) for x in raw if isinstance(x, str)]
    found = []
    methods = set()
    for product in profile['products']:
        configured = _norm(product)
        configured_vendor, configured_model = _split_cpe_label(product)
        if any(_norm(x) == configured for x in raw if isinstance(x, str)):
            found.append(product)
            methods.add('exact')
            continue
        expected_vendor = _profile_vendor(profile, product)
        if configured_vendor:
            expected_vendor = next((key for key, vals in VENDOR_ALIASES.items() if configured_vendor in vals), configured_vendor)
        # Structured vendor/product spelling normalisation is not fuzzy matching.
        if expected_vendor and any(_vendor_compatible(expected_vendor, vendor) and
                                   model == configured_model for vendor, model in sources):
            found.append(product)
            methods.add('vendor_product')
            continue
        for vendor_rule, canonical, aliases in alias_rules:
            if not expected_vendor or vendor_rule != expected_vendor:
                continue
            if configured_model not in aliases:
                continue
            if any(_vendor_compatible(vendor_rule, v) and model in aliases for v, model in sources):
                found.append(product)
                methods.add('curated_alias')
                break
    return sorted(set(found)), sorted(methods)


def assess(row, profile, alias_rules=None):
    """Exact product/priority-name matching only; no fuzzy false confirmation."""
    cid = row.get('id')
    if cid in profile['excludedCves']:
        return None
    confirmed = cid in profile['confirmedCves']
    matched, methods = _product_hits(row, profile, alias_rules if alias_rules is not None else load_product_aliases())
    if not confirmed and not matched:
        return None
    confidence = 'confirmed_by_configuration' if confirmed else 'product_match_version_unverified'
    exposure = profile['exposure']
    importance = profile['criticality']
    # Signals are transparent and non-probabilistic. Do not imply confirmation.
    score = min(100, round(float(row.get('riskScore') or 0)*0.55 +
                           (20 if confirmed else 0) + EXPOSURE[exposure]*6 + CRITICALITY[importance]*4, 2))
    return {'profile': profile['name'], 'matchStatus':confidence,
            'matchedProducts':matched, 'matchMethods':methods, 'exposure':exposure, 'criticality':importance,
            'priorityScore':score}


def make_asset_view(candidates, profiles, limit=50):
    if not profiles:
        return [], {'enabled':False,'profiles':0,'matchedCves':0,'confirmedCves':0,
                    'note':'Keine anonymisierten Produktprofile konfiguriert. Keine Aussage zur eigenen Betroffenheit.'}
    alias_rules = load_product_aliases()
    result=[]
    for item in candidates:
        matches=[m for profile in profiles if (m := assess(item,profile,alias_rules))]
        if not matches: continue
        matches.sort(key=lambda m:(m['matchStatus']=='confirmed_by_configuration',m['priorityScore']),reverse=True)
        row=dict(item)
        row['assetRelevance']={'status':matches[0]['matchStatus'], 'score':matches[0]['priorityScore'],
                               'profiles':[{'name':m['profile'],'matchStatus':m['matchStatus'],
                                            'matchedProducts':m['matchedProducts'], 'matchMethods':m['matchMethods']} for m in matches],
                               'exposure':matches[0]['exposure'], 'criticality':matches[0]['criticality']}
        result.append(row)
    result.sort(key=lambda x:(x['assetRelevance']['status']=='confirmed_by_configuration',
                              x['assetRelevance']['score'],x.get('riskScore') or 0,x.get('id','')),reverse=True)
    return result[:limit], {'enabled':True,'profiles':len(profiles),'matchedCves':len(result),
                            'confirmedCves':sum(x['assetRelevance']['status']=='confirmed_by_configuration' for x in result),
                            'publishedCount':min(len(result),limit), 'aliasRules':len(alias_rules),
                            'aliasMatchedCves':sum(any('curated_alias' in p['matchMethods'] for p in x['assetRelevance']['profiles']) for x in result),
                            'note':'Produkt-Treffer sind keine Bestaetigung der Betroffenheit; Versionspruefung ist extern erforderlich. Keine Hosts/IPs in cves.json.'}
