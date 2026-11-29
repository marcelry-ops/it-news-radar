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


def assess(row, profile):
    """Exact product/priority-name matching only; no fuzzy false confirmation."""
    cid = row.get('id')
    if cid in profile['excludedCves']:
        return None
    confirmed = cid in profile['confirmedCves']
    product_tokens = {_norm(x) for x in (row.get('priorityProducts') or []) + (row.get('products') or []) if isinstance(x,str)}
    matched = sorted({name for name in profile['products'] if _norm(name) in product_tokens})
    if not confirmed and not matched:
        return None
    confidence = 'confirmed_by_configuration' if confirmed else 'product_match_version_unverified'
    exposure = profile['exposure']
    importance = profile['criticality']
    # Signals are transparent and non-probabilistic. Do not imply confirmation.
    score = min(100, round(float(row.get('riskScore') or 0)*0.55 +
                           (20 if confirmed else 0) + EXPOSURE[exposure]*6 + CRITICALITY[importance]*4, 2))
    return {'profile': profile['name'], 'matchStatus':confidence,
            'matchedProducts':matched, 'exposure':exposure, 'criticality':importance,
            'priorityScore':score}


def make_asset_view(candidates, profiles, limit=50):
    if not profiles:
        return [], {'enabled':False,'profiles':0,'matchedCves':0,'confirmedCves':0,
                    'note':'Keine anonymisierten Produktprofile konfiguriert. Keine Aussage zur eigenen Betroffenheit.'}
    result=[]
    for item in candidates:
        matches=[m for profile in profiles if (m := assess(item,profile))]
        if not matches: continue
        matches.sort(key=lambda m:(m['matchStatus']=='confirmed_by_configuration',m['priorityScore']),reverse=True)
        row=dict(item)
        row['assetRelevance']={'status':matches[0]['matchStatus'], 'score':matches[0]['priorityScore'],
                               'profiles':[{'name':m['profile'],'matchStatus':m['matchStatus'],
                                            'matchedProducts':m['matchedProducts']} for m in matches],
                               'exposure':matches[0]['exposure'], 'criticality':matches[0]['criticality']}
        result.append(row)
    result.sort(key=lambda x:(x['assetRelevance']['status']=='confirmed_by_configuration',
                              x['assetRelevance']['score'],x.get('riskScore') or 0,x.get('id','')),reverse=True)
    return result[:limit], {'enabled':True,'profiles':len(profiles),'matchedCves':len(result),
                            'confirmedCves':sum(x['assetRelevance']['status']=='confirmed_by_configuration' for x in result),
                            'publishedCount':min(len(result),limit),
                            'note':'Produkt-Treffer sind keine Bestaetigung der Betroffenheit; Versionspruefung ist extern erforderlich. Keine Hosts/IPs in cves.json.'}
