#!/usr/bin/env python3
"""Recent CVEs: NVD plus cve.now, ENISA EUVD and CVE.org enrichment.
Only standard library; source failures are reported in cves.json.
"""
import datetime as dt
import json
import html
import logging
import os
import re
import time
import urllib.parse
import urllib.request
import urllib.error
import email.utils
import xml.etree.ElementTree as ET
from pathlib import Path
from contextlib import contextmanager
from collections import Counter
from asset_relevance import load_profiles, make_asset_view, assess, load_product_aliases
from radar_guard import guard_dataset
from radar_quality import (load_kev, load_epss, enrich_risks, merge_kev_records,
                           rank_risk, eligible_risk, risk_score, select_operational_top, select_legacy_top, _current_threat, _legacy_cve, attack_prerequisites)
from nvd_incremental import read_snapshot, modified_query_start, write_snapshot, read_watermark, write_watermark
from nvd_historical_cache import fingerprint, read_history, write_history
from historical_resume import run as resume_history
from radar_archive import cve_archive, atomic_write, read_cve_archive

UTC = dt.timezone.utc
MODE = os.getenv('CVE_MODE', 'fast').strip().lower()
if MODE not in ('fast', 'deep'):
    raise ValueError('CVE_MODE muss fast oder deep sein')
RUN_STARTED = time.monotonic()
STAGE_TIMES = {}
HTTP_STATS = Counter()
@contextmanager
def stage(name):
    started = time.monotonic()
    try:
        yield
    finally:
        STAGE_TIMES[name] = round(STAGE_TIMES.get(name, 0) + time.monotonic() - started, 3)

NVD = 'https://services.nvd.nist.gov/rest/json/cves/2.0'
EUVD = 'https://euvdservices.enisa.europa.eu/api/search'
NOW = 'https://cve.now/feed?format=json'
CVE_ORG = 'https://cveawg.mitre.org/api/cve/'
DAYS = max(1, min(int(os.getenv('CVE_DAYS', '14')), 120))
MAX_ITEMS = max(50, min(int(os.getenv('CVE_MAX_ITEMS', '10000')), 10000))
TOP_CVES = 50
MIN_CVSS = 9.0
# Separate bounded historical lookups for priority software.
HISTORICAL_RESULTS_PER_TERM = 100
HISTORICAL_PAGES_PER_TERM = max(0, min(int(os.getenv("CVE_HISTORICAL_PAGES", "3")), 10))
HISTORICAL_REQUEST_BUDGET = max(0, min(int(os.getenv("CVE_HISTORICAL_REQUEST_BUDGET", "35" if MODE == 'deep' else '0')), 200))
CVEORG_LOOKUP_BUDGET = max(0, min(int(os.getenv("CVEORG_LOOKUP_BUDGET", "180" if MODE == 'deep' else '35')), 300))
VENDOR_DISCOVERY_LIMIT = max(0, min(int(os.getenv("CVE_VENDOR_DISCOVERY_LIMIT", "110" if MODE == 'deep' else '0')), 300))
# Explicit diagnostic lookups: independently of vendor search pagination.
TARGETED_CVE_IDS = tuple(x.strip().upper() for x in os.getenv('CVE_TARGETED_IDS', '').split(',') if re.fullmatch(r'CVE-\d{4}-\d{4,}', x.strip(), re.I))
# Gemeinsame Konfiguration fuer Frontend und Datenerzeugung.
CONFIG_FILE = Path(__file__).with_name('priority_products.json')
# Single user-maintained product registry. Query budget is bounded and rotates per run.
ASSET_FILE = Path(__file__).with_name('asset_profiles.json')
ASSET_NVD_QUERY_BUDGET = max(0, min(int(os.getenv('CVE_ASSET_NVD_BUDGET', '12' if MODE == 'deep' else '0')), 30))
ASSET_NVD_RESULTS_PER_QUERY = 100
# Source-independent catch-up for CVEs first published after the modification
# watermark. NVD's published-date index is checked separately from lastMod.
PUBLICATION_SWEEP_DAYS = max(1, min(int(os.getenv('CVE_PUBLICATION_SWEEP_DAYS',
                                     '5' if MODE == 'deep' else '2')), 14))
PUBLICATION_SWEEP_PAGES = max(0, min(int(os.getenv('CVE_PUBLICATION_SWEEP_PAGES',
                                      '4' if MODE == 'deep' else '1')), 12))
PUBLICATION_CNA_BUDGET = max(0, min(int(os.getenv('CVE_PUBLICATION_CNA_BUDGET',
                                       '12' if MODE == 'deep' else '3')), 35))


def valid_advisory_domain(domain):
    """Nur DNS-Hostnamen, keine URL, Pfade, Wildcards oder lokalen Hosts."""
    if not isinstance(domain, str) or len(domain) > 253:
        return False
    domain = domain.strip().lower()
    if not re.fullmatch(r'[a-z0-9.-]+', domain) or '..' in domain:
        return False
    parts = domain.split('.')
    return (len(parts) >= 2 and all(0 < len(p) <= 63 and
            re.fullmatch(r'[a-z0-9](?:[a-z0-9-]*[a-z0-9])?', p) for p in parts)
            and not parts[-1].isdigit())

def load_priority_config(path=CONFIG_FILE):
    data = json.loads(Path(path).read_text(encoding='utf-8'))
    if not isinstance(data, dict) or not isinstance(data.get('products'), list):
        raise ValueError('priority_products.json: products muss eine Liste sein')
    result = {}
    search = []
    for entry in data['products']:
        name = str(entry.get('name', '')).strip()
        patterns = entry.get('patterns', [])
        searches = entry.get('searchTerms', [])
        if not name or len(name) > 80 or name in result:
            raise ValueError('Produktname fehlt, ist doppelt oder zu lang: ' + name)
        if not isinstance(patterns, list) or not patterns or len(patterns) > 12:
            raise ValueError('Ungueltige Muster fuer ' + name)
        if not isinstance(searches, list) or not searches or len(searches) > 12:
            raise ValueError('Ungueltige Suchbegriffe fuer ' + name)
        for p in patterns:
            if not isinstance(p, str) or len(p) > 180:
                raise ValueError('Ungueltiger Regex fuer ' + name)
            re.compile(p)
        domain = entry.get('advisoryDomain', '')
        if domain is None: domain = ''
        if not isinstance(domain, str) or (domain.strip() and not valid_advisory_domain(domain.strip().lower())):
            raise ValueError('Ungueltige Herstellerdomain fuer ' + name)
        result[name] = patterns
        search.extend(str(s).strip() for s in searches if str(s).strip())
    return result, list(dict.fromkeys(search))

PRIORITY_TERMS, HISTORICAL_SEARCH_TERMS = load_priority_config()

# Konfigurierbare Datenquellen: nur fest definierte Adapter und sichere
# Herstellerrecherche via Google News. Keine beliebigen Server-URL-Aufrufe.
SOURCES_FILE = Path(__file__).with_name('cve_sources.json')
SOURCE_TYPES = {'nvd', 'cveorg', 'euvd', 'cvenow', 'vendor_search'}

def load_sources(path=SOURCES_FILE):
    data = json.loads(Path(path).read_text(encoding='utf-8'))
    rows = data.get('sources')
    if not isinstance(rows, list) or not rows or len(rows) > 100:
        raise ValueError('cve_sources.json: ungueltige Quellenliste')
    seen, validated = set(), []
    for row in rows:
        if not isinstance(row, dict):
            raise ValueError('Ungueltiger Quelleneintrag')
        ident = row.get('id')
        typ = row.get('type')
        name = row.get('name')
        if not isinstance(ident, str) or not re.fullmatch(r'[a-z0-9_-]{2,50}', ident) or ident in seen:
            raise ValueError('Doppelte/ungueltige Quellen-ID')
        if typ not in SOURCE_TYPES or not isinstance(name, str) or not name.strip() or len(name) > 90:
            raise ValueError('Unbekannter Adapter oder Quellenname: ' + ident)
        if not isinstance(row.get('enabled'), bool):
            raise ValueError('enabled muss true/false sein: ' + ident)
        if typ == 'vendor_search' and not valid_advisory_domain(row.get('domain', '')):
            raise ValueError('Ungueltige Domain: ' + ident)
        if typ != 'vendor_search' and ident != {'nvd':'nvd','cveorg':'cveorg','euvd':'euvd','cvenow':'cvenow'}[typ]:
            raise ValueError('Systemadapter haben feste IDs: ' + typ)
        seen.add(ident)
        validated.append(row)
    return validated

def active_sources(rows):
    return {x['type'] for x in rows if x['enabled']}

def discover_extra_sources(rows, fetch=None):
    # Ausschliesslich Google News wird abgerufen, die Herstellerdomain ist ein Suchfilter.
    vendor = [{'name': x['name'], 'advisoryDomain': x['domain']} for x in rows
              if x['enabled'] and x['type'] == 'vendor_search']
    return discover_official_cve_ids({'products': vendor}, fetch=fetch) if vendor else ({}, [])


# Hersteller-/Produktdomains zur Erkennung offizieller Advisories im News-Suchindex.
# Kein Hersteller bietet zwingend einen standardisierten, oeffentlichen CVE-Feed.
# Die Domains sind Kandidaten fuer die Recherche, keine Zusicherung der Abdeckung.
# Herstellerdomains werden ausschliesslich in priority_products.json gepflegt.


def discover_official_cve_ids(config, fetch=None):
    """Find CVE identifiers indexed for official vendor domains; verify later via NVD.

    This is discovery via Google News RSS, NOT a direct vendor advisory API.
    """
    fetch = fetch or get_xml
    result = {}
    errors = []
    for entry in config.get('products', []):
        name = entry['name']
        domain = str(entry.get('advisoryDomain') or '').strip().lower()
        if not domain:
            errors.append(name + ': keine verifizierte offizielle Advisory-Domain konfiguriert')
            continue
        if not valid_advisory_domain(domain):
            errors.append(name + ': ungueltige Domain')
            continue
        query = 'site:' + domain + ' CVE ' + name
        url = 'https://news.google.com/rss/search?' + urllib.parse.urlencode({'q': query, 'hl': 'en', 'gl': 'US', 'ceid': 'US:en'})
        try:
            xml_data = fetch(url)
            root = ET.fromstring(xml_data)
            ids = set()
            for node in root.findall('.//item'):
                text = ' '.join(node.findtext(k, '') for k in ('title', 'description', 'link'))
                ids.update(x.upper() for x in ID_RE.findall(html.unescape(text)))
            result[name] = sorted(ids)
        except Exception as exc:
            errors.append(name + ': ' + str(exc)[:100])
    return result, errors

def discover_recent_public_cve_ids(fetch=None, now=None):
    """Candidate IDs from broad recent reporting, never authoritative CVE facts.

    The official CVE.org record is still required before adding a result.
    No vendor name, CVE ID or external URL is hardcoded in the query.
    """
    fetch = fetch or get_xml
    now = now or dt.datetime.now(UTC)
    queries = ('CVE critical CVSS 9 vulnerability when:3d',
               'CVE security advisory patch day when:3d')
    recent = []
    errors = []
    for query in queries:
        url = 'https://news.google.com/rss/search?' + urllib.parse.urlencode(
            {'q': query, 'hl': 'en', 'gl': 'US', 'ceid': 'US:en'})
        try:
            root = ET.fromstring(fetch(url))
            for node in root.findall('.//item'):
                text = ' '.join(node.findtext(k, '') for k in ('title', 'description'))
                for cid in ID_RE.findall(html.unescape(text)):
                    cid = cid.upper()
                    if cid not in recent:
                        recent.append(cid)
        except Exception as exc:
            errors.append(type(exc).__name__ + ': ' + str(exc)[:100])
    return recent, errors


def vendor_source_summary(vendor_hits, discovery_status, verified_ids, failed_ids, deferred_ids):
    """Zuordnung pro Quelle. Ein CVE kann von mehreren Quellen gemeldet werden."""
    result = {}
    for name, ids in vendor_hits.items():
        found = set(ids)
        result[name] = {'discovered': len(found),
                        'validated': len(found & verified_ids),
                        'notFoundOrUnrated': len(found & failed_ids),
                        'deferred': len(found & deferred_ids),
                        'discovery': discovery_status.get(name, {'status': 'ok', 'method': 'google_news'})}
    for name, info in discovery_status.items():
        result.setdefault(name, {'discovered': 0, 'validated': 0, 'notFoundOrUnrated': 0,
                                 'deferred': 0, 'discovery': info})
    return result

def get_xml(url):
    req = urllib.request.Request(url, headers={'User-Agent': 'ITNewsDashboard/1.0', 'Accept': 'application/rss+xml, application/xml'})
    with urllib.request.urlopen(req, timeout=25) as response:
        return response.read(1_500_000)



def backfill_products_from_evidence(item):
    """Only high-confidence official reference patterns; no general keyword guessing.

    A product identification is NOT evidence of an affected installed version.
    """
    if item.get('products'):
        return item
    refs = [str(x).lower() for x in (item.get('references') or [])]
    desc = str(item.get('descriptionOriginal') or item.get('description') or '').lower()
    if any(x.startswith('https://github.com/php/php-src/security/advisories/') for x in refs) and 'php' in desc:
        item['products'] = ['PHP']
        item['productEvidence'] = 'official_vendor_advisory_url'
    return item

def priority_products(item):
    text = ' '.join(str(x) for x in (item.get('products') or [])).casefold()
    return [name for name, patterns in PRIORITY_TERMS.items() if any(re.search(pattern, text, re.I) for pattern in patterns)]

def short_title(text):
    text = re.sub(r'\s+', ' ', html.unescape(str(text or ''))).strip()
    first = re.split(r'(?<=[.!?])\s+', text, maxsplit=1)[0]
    return first[:125].rstrip(' ,;:-') + ('…' if len(first) > 125 else '') if first else 'Schwachstelle ohne Titel'

def dedupe_aliases(items):
    # Prefer the CVE as canonical ID if an EUVD row names the same CVE.
    by_id = {x['id']: x for x in items}
    for euvd_id in [k for k in list(by_id) if k.startswith('EUVD-')]:
        row = by_id.get(euvd_id)
        if not row: continue
        aliases = [x for x in row.get('aliases', []) if x.startswith('CVE-')]
        canonical = next((x for x in aliases if x in by_id), None)
        if canonical:
            merge(by_id[canonical], row)
            by_id[canonical]['aliases'] = list(dict.fromkeys(by_id[canonical].get('aliases', []) + [euvd_id]))
            del by_id[euvd_id]
    return list(by_id.values())

def choose_top(items, limit=TOP_CVES):
    ranked = rank(items)
    priority = [x for x in ranked if x.get('priorityProducts')]
    regular = [x for x in ranked if not x.get('priorityProducts')]
    # Prefer relevant software in the 50-record selection, while still showing
    # newest modified timestamp first and severity second in the final list.
    return rank((priority + regular)[:limit])

def translate_descriptions(items):
    """Reuse only translations tied to the exact original text and model version.

    The archive is committed to GitHub; failure to access the translator does
    not delete English source text or existing translation records.
    """
    import hashlib
    version = 'argos-en-de-1.9.6-v1'
    path=Path('translation_cache.json')
    try:
        original=json.loads(path.read_text(encoding='utf-8')) if path.exists() else {}
        cache=original.get('translations',{}) if original.get('version')==1 else {}
        if not isinstance(cache,dict): raise ValueError('Ungültiger Übersetzungs-Cache')
    except (ValueError, OSError) as exc:
        # Corrupt previously published cache must never be overwritten.
        raise ValueError('Übersetzungs-Cache nicht lesbar; bitte prüfen') from exc
    try:
        import argostranslate.translate as trans
        installed = trans.get_installed_languages()
        en = next((x for x in installed if x.code == 'en'), None)
        de = next((x for x in installed if x.code == 'de'), None)
        translator = en.get_translation(de) if en and de else None
    except Exception as exc:
        print('WARN: Offline-Uebersetzung nicht verfuegbar:', type(exc).__name__)
        translator = None
    stats={'hits':0,'misses':0,'translated':0,'untranslated':0}
    def translate(text, limit):
        nonlocal translator
        source=text[:limit]
        key=hashlib.sha256((version+'\0'+source).encode('utf-8')).hexdigest()
        cached=cache.get(key)
        if isinstance(cached,str) and cached:
            stats['hits']+=1
            return cached
        stats['misses']+=1
        if translator is None:
            return None
        try:
            rendered=translator.translate(source)
        except Exception as exc:
            print('WARN: Übersetzung fehlgeschlagen:',type(exc).__name__)
            if type(exc).__name__ == 'UnpicklingError':
                translator = None
            return None
        if not rendered or rendered==source:
            return None
        cache[key]=rendered
        stats['translated']+=1
        return rendered
    for item in items:
        raw = item.get('descriptionOriginal') or item.get('description') or ''
        if not raw or raw=='Keine Beschreibung vorhanden.':
            item['language']='unknown'
            continue
        english=bool(re.search(r'\b(the|allows|vulnerability|affected|could|remote|attacker|arbitrary)\b',raw,re.I))
        if english:
            translated=translate(raw,1600)
            if translated:
                item['descriptionOriginal']=raw
                item['description']=translated
                item['language']='de'
            else:
                # Keep previously published translated content if original matches.
                item['language']='de' if item.get('descriptionOriginal') and item.get('description')!=raw else 'en'
                stats['untranslated']+=1
        else:
            item['language']='de'
        if not item.get('title'):
            item['title']=short_title(item.get('description'))
            item['titleLanguage']=item.get('language','unknown')
        elif re.search(r'\b(the|vulnerability|allows|remote|execution|injection|attacker)\b', item['titleOriginal'] or item['title'],re.I) if item.get('titleOriginal') else re.search(r'\b(the|vulnerability|allows|remote|execution|injection|attacker)\b',item['title'],re.I):
            source_title=item.get('titleOriginal') or item['title']
            translated_title=translate(source_title,300)
            if translated_title:
                item['titleOriginal']=source_title
                item['title']=translated_title
                item['titleLanguage']='de'
            elif item.get('titleOriginal') and item['title'] != source_title:
                item['titleLanguage']='de'
            else:
                item['titleLanguage']='en'
        elif item.get('title'):
            item['titleLanguage']='de' if re.search(r'\b(und|eine|einer|schwachstelle|ermöglicht|nicht|fehler)\b',item['title'],re.I) else 'en'
    atomic_write(path,{'version':1,'model':version,'translations':cache})
    return stats

PAGE_SIZE = 2000
ID_RE = re.compile(r'\bCVE-\d{4}-\d{4,}\b', re.I)
EUVD_RE = re.compile(r'\bEUVD-\d{4}-\d+\b', re.I)


# NVD limits requests without an API key. Apply a shared pace across all NVD calls.
_LAST_NVD_REQUEST = 0.0
_NVD_API_KEY = os.getenv('NVD_API_KEY', '').strip()
# Conservative intervals; NVD service may still throttle. Override when necessary.
_NVD_INTERVAL = max(0.6 if _NVD_API_KEY else 6.0,
                    float(os.getenv('CVE_NVD_INTERVAL', '1.2' if _NVD_API_KEY else '7')))

def get_json(url, attempts=3):
    global _LAST_NVD_REQUEST
    req = urllib.request.Request(url, headers={
        'User-Agent': 'ITNewsDashboard/1.0 (public vulnerability digest)',
        'Accept': 'application/json',
        **({'apiKey': _NVD_API_KEY} if url.startswith(NVD) and _NVD_API_KEY else {})})
    for n in range(attempts):
        if url.startswith(NVD):
            wait = _NVD_INTERVAL - (time.monotonic() - _LAST_NVD_REQUEST)
            if wait > 0:
                time.sleep(wait)
            _LAST_NVD_REQUEST = time.monotonic()
        request_started = time.monotonic()
        category = 'nvd' if url.startswith(NVD) else 'other'
        HTTP_STATS[category + '_attempts'] += 1
        try:
            with urllib.request.urlopen(req, timeout=30) as response:
                data = json.load(response)
                HTTP_STATS[category + '_success'] += 1
                return data
        except urllib.error.HTTPError as exc:
            HTTP_STATS[category + '_errors'] += 1
            if exc.code not in (429, 500, 502, 503, 504) or n == attempts - 1:
                raise
            raw = exc.headers.get('Retry-After', '')
            try:
                delay = float(raw)
            except ValueError:
                try:
                    delay = (email.utils.parsedate_to_datetime(raw) - dt.datetime.now(UTC)).total_seconds()
                except (ValueError, TypeError, OverflowError):
                    delay = 10 * (2 ** n)
            HTTP_STATS[category + '_retries'] += 1
            time.sleep(max(1, min(60, delay)))
        except (TimeoutError, OSError):
            HTTP_STATS[category + '_errors'] += 1
            if n == attempts - 1:
                raise
            HTTP_STATS[category + '_retries'] += 1
            time.sleep(min(30, 3 * (2 ** n)))


def iso(value):
    if not value:
        return None
    try:
        d = dt.datetime.fromisoformat(str(value).replace('Z', '+00:00'))
        if d.tzinfo is None:
            d = d.replace(tzinfo=UTC)
        return d.astimezone(UTC).isoformat().replace('+00:00', 'Z')
    except (ValueError, TypeError):
        return None


def severity_for(score):
    if score is None:
        return 'UNRATED'
    return 'CRITICAL' if score >= 9 else 'HIGH' if score >= 7 else 'MEDIUM' if score >= 4 else 'LOW' if score > 0 else 'NONE'


def numeric_score(value):
    try:
        n = float(value)
        return n if 0 <= n <= 10 else None
    except (TypeError, ValueError):
        return None


def metric(cve):
    metrics = cve.get('metrics') or {}
    for version in ('cvssMetricV40', 'cvssMetricV31', 'cvssMetricV30', 'cvssMetricV2'):
        choices = metrics.get(version) or []
        if choices:
            chosen = next((m for m in choices if m.get('type') == 'Primary'), choices[0])
            data = chosen.get('cvssData') or {}
            score = numeric_score(data.get('baseScore'))
            if score is not None:
                return score, (data.get('baseSeverity') or chosen.get('baseSeverity') or severity_for(score)).upper(), version.replace('cvssMetricV', 'CVSS ')
    return None, 'UNRATED', None


def primary_cvss_vector(cve):
    metrics = cve.get('metrics') or {}
    for version in ('cvssMetricV40','cvssMetricV31','cvssMetricV30','cvssMetricV2'):
        choices = metrics.get(version) or []
        if choices:
            chosen = next((x for x in choices if x.get('type')=='Primary'), choices[0])
            return (chosen.get('cvssData') or {}).get('vectorString')
    return None


def prior_payload(path=Path('cves.json')):
    try:
        row=json.loads(Path(path).read_text(encoding='utf-8'))
        return row if isinstance(row,dict) and isinstance(row.get('items'),list) else {}
    except (OSError, ValueError, TypeError):
        return {}


def make_delta(old, current, kev):
    """Compare published top lists and exploitation evidence across runs."""
    older={x['id']:x for x in old.get('items',[]) if isinstance(x,dict) and x.get('id')}
    newer={x['id']:x for x in current if x.get('id')}
    previous_evidence={x['id']:x for group in (old.get('items',[]),old.get('legacyItems',[]),old.get('exploitedItems',[])) for x in group if isinstance(x,dict) and x.get('id')}
    return {'previousUpdatedAt':old.get('updatedAt'),
            'newInTop50':sorted(set(newer)-set(older)),
            'leftTop50':sorted(set(older)-set(newer)),
            'newConfirmedExploitation':sorted(cid for cid in kev if cid in newer and not previous_evidence.get(cid,{}).get('knownExploited')),
            'changedRiskScore':sorted([{'id':cid,'before':older[cid].get('riskScore'),'after':newer[cid].get('riskScore')}
                for cid in set(newer)&set(older) if older[cid].get('riskScore')!=newer[cid].get('riskScore')], key=lambda x:x['id']),
            'note':'Vergleich mit der zuvor veröffentlichten cves.json; keine globale Historie.'}


def description(cve):
    ds = cve.get('descriptions') or []
    for lang in ('de', 'en'):
        value = next((x.get('value') for x in ds if x.get('lang') == lang and x.get('value')), None)
        if value:
            return value[:5000]
    return 'Keine Beschreibung vorhanden.'


def products(cve):
    names = []
    def walk(nodes):
        for node in nodes or []:
            for match in node.get('cpeMatch', []):
                cpe = match.get('criteria', '').split(':')
                if len(cpe) > 5 and cpe[3] not in ('*', '-') and cpe[4] not in ('*', '-'):
                    label = f'{cpe[3]} / {cpe[4]}'.replace('_', ' ')
                    if label not in names:
                        names.append(label)
            walk(node.get('children'))
    for config in cve.get('configurations') or []:
        walk(config.get('nodes'))
        if len(names) >= 12:
            break
    return names[:12]


def base(cve_id):
    return {'id': cve_id, 'score': None, 'severity': 'UNRATED', 'cvssVersion': None,
            'published': None, 'modified': None, 'description': 'Keine Beschreibung vorhanden.',
            'products': [], 'references': [], 'sources': [], 'aliases': [], 'title': None, 'scoreSource': None,
            'cvssVector': None, 'url': ('https://euvd.enisa.europa.eu/enisaid/' + urllib.parse.quote(cve_id)
                    if cve_id.startswith('EUVD-') else 'https://www.cve.org/CVERecord?id=' + cve_id)}


def nvd_item(cve):
    item = base(cve['id'])
    score, severity, version = metric(cve)
    item.update(score=score, severity=severity, cvssVersion=version,
                published=iso(cve.get('published')), modified=iso(cve.get('lastModified')),
                description=description(cve), products=products(cve),
                cvssVector=primary_cvss_vector(cve), references=[x.get('url') for x in cve.get('references', []) if str(x.get('url', '')).startswith('https://')][:8],
                sources=['NVD'], scoreSource=('NVD' if score is not None else None))
    return item


def merge(target, candidate):
    # Preserve earliest *known* publication timestamp. Different providers may use ingestion dates.
    for field in ('published', 'modified'):
        if candidate.get(field) and (not target.get(field) or (field == 'published' and candidate[field] < target[field]) or (field == 'modified' and candidate[field] > target[field])):
            target[field] = candidate[field]
    if target['score'] is None and candidate.get('score') is not None:
        target['score'] = candidate['score']
        target['severity'] = candidate['severity']
        target['cvssVersion'] = candidate.get('cvssVersion')
        target['scoreSource'] = candidate.get('scoreSource')
    if not target.get('title') and candidate.get('title'):
        target['title'] = candidate['title']
    if target['description'] == 'Keine Beschreibung vorhanden.' and candidate.get('description') and candidate['description'] != 'Keine Beschreibung vorhanden.':
        target['description'] = candidate['description'][:5000]
    target['aliases'] = list(dict.fromkeys(target.get('aliases', []) + candidate.get('aliases', [])))
    target['products'] = list(dict.fromkeys(target['products'] + candidate.get('products', [])))[:12]
    target['references'] = list(dict.fromkeys(target['references'] + candidate.get('references', [])))[:12]
    target['sources'] = list(dict.fromkeys(target['sources'] + candidate.get('sources', [])))
    return target


def extract_id(value):
    match = ID_RE.search(str(value or ''))
    return match.group(0).upper() if match else None


def euvd_candidates(payload):
    # EUVD API results may be paginated as 'items' or 'content'.
    rows = (payload if isinstance(payload, list) else
            payload.get('items', payload.get('content', [])) if isinstance(payload, dict) else [])
    for row in rows:
        if not isinstance(row, dict):
            continue
        euvd_match = EUVD_RE.search(str(row.get('id') or row.get('enisaId') or row.get('euvdId') or ''))
        euvd_id = euvd_match.group(0).upper() if euvd_match else None
        aliases = row.get('aliases') or []
        if not isinstance(aliases, list):
            aliases = [aliases]
        cve_id = (next((extract_id(a) for a in aliases if extract_id(a)), None)
                  or extract_id(row.get('cve')) or extract_id(row.get('cveId')))
        if not euvd_id and not cve_id:
            continue
        published = iso(row.get('datePublished') or row.get('published') or row.get('publicationDate'))
        modified = iso(row.get('dateUpdated') or row.get('lastModified') or
                       row.get('lastModifiedDate') or row.get('dateModified') or row.get('updated'))
        score = numeric_score(row.get('baseScore') if row.get('baseScore') is not None else row.get('cvssScore'))
        for identifier in dict.fromkeys(x for x in (euvd_id, cve_id) if x):
            item = base(identifier)
            item.update(sources=['ENISA EUVD'], published=published, modified=modified,
                        aliases=[x for x in (euvd_id, cve_id) if x and x != identifier],
                        description=str(row.get('description') or item['description'])[:5000],
                        title=str(row.get('title') or row.get('name') or '').strip()[:300] or None)
            if score is not None:
                item['score'], item['severity'] = score, severity_for(score)
            if euvd_id and identifier != euvd_id:
                item['references'].append('https://euvd.enisa.europa.eu/enisaid/' + urllib.parse.quote(euvd_id))
            if cve_id and identifier != cve_id:
                item['references'].append('https://www.cve.org/CVERecord?id=' + urllib.parse.quote(cve_id))
            yield item

def cvenow_candidates(payload):
    # cve.now JSON Feed 1.1. Do not use feed's update timestamp as CVE publication time.
    for row in (payload.get('items', []) if isinstance(payload, dict) else []):
        if not isinstance(row, dict):
            continue
        cid = extract_id(row.get('id')) or extract_id(row.get('url')) or extract_id(row.get('title'))
        if not cid:
            continue
        item = base(cid)
        item['sources'] = ['cve.now']
        title = str(row.get('title') or '').strip()
        if title and title.upper() != cid:
            item['title'] = title[:300]
        item['description'] = str(row.get('summary') or row.get('content_text') or item['description'])[:5000]
        # Feed date_published is an entry date and may differ from CVE original publication date.
        item['published'] = iso(row.get('date_published'))
        item['references'] = ['https://cve.now/' + cid]
        yield item


def safe_cveorg_lookup(cve_id, fetch=None):
    """Rate-limited CVE.org lookup with a per-run cache and request budget."""
    if cve_id in _CVEORG_CACHE:
        return _CVEORG_CACHE[cve_id]
    if HTTP_STATS['cveorg_network_requests'] >= CVEORG_LOOKUP_BUDGET:
        raise RuntimeError('CVE.org request budget exhausted')
    global _LAST_CVEORG_REQUEST
    delay = 1.0 - (time.monotonic() - _LAST_CVEORG_REQUEST)
    if delay > 0:
        time.sleep(delay)
    _LAST_CVEORG_REQUEST = time.monotonic()
    HTTP_STATS['cveorg_network_requests'] += 1
    try:
        value = lookup_official_cve(cve_id, fetch=fetch)
    except Exception:
        HTTP_STATS['cveorg_failures'] += 1
        raise
    _CVEORG_CACHE[cve_id] = value
    return value

_CVEORG_CACHE = {}
_LAST_CVEORG_REQUEST = 0.0

_CVEORG_PERSIST_PATH = Path(os.getenv('CVEORG_CACHE_PATH', '.radar-cache/cveorg-verified.json'))

def load_cveorg_cache(now=None):
    now = now or dt.datetime.now(UTC)
    try:
        if _CVEORG_PERSIST_PATH.stat().st_size > 30_000_000:
            return
        data = json.loads(_CVEORG_PERSIST_PATH.read_text(encoding='utf-8'))
        if data.get('format') != 1 or not isinstance(data.get('items'), dict):
            return
        for cid, record in list(data['items'].items())[:12000]:
            if not re.fullmatch(r'CVE-\d{4}-\d{4,}', cid):
                continue
            if not isinstance(record, dict) or not isinstance(record.get('value'), dict):
                continue
            try:
                stored = dt.datetime.fromisoformat(record['at'])
                if dt.timedelta(0) <= now - stored <= dt.timedelta(days=7):
                    _CVEORG_CACHE[cid] = record['value']
            except (ValueError, TypeError, KeyError):
                continue
        HTTP_STATS['cveorg_cache_hits_available'] = len(_CVEORG_CACHE)
    except (OSError, ValueError, TypeError, AttributeError):
        return

def save_cveorg_cache():
    # Stores already validated rows only. No passwords or installed assets.
    stamp = dt.datetime.now(UTC).isoformat()
    previous = {}
    try:
        if _CVEORG_PERSIST_PATH.stat().st_size <= 30_000_000:
            previous = json.loads(_CVEORG_PERSIST_PATH.read_text(encoding='utf-8')).get('items', {})
    except (OSError, ValueError, TypeError, AttributeError):
        pass
    if not isinstance(previous, dict):
        previous = {}
    for cid, value in _CVEORG_CACHE.items():
        if value is not None:
            previous[cid] = {'at': previous[cid]['at'] if cid in previous and
                             isinstance(previous[cid], dict) and previous[cid].get('value') == value
                             else stamp, 'value': value}
    fresh = {}
    now = dt.datetime.now(UTC)
    for cid, record in list(previous.items())[-12000:]:
        try:
            age = now - dt.datetime.fromisoformat(record['at'])
            if dt.timedelta(0) <= age <= dt.timedelta(days=7) and isinstance(record['value'], dict):
                fresh[cid] = record
        except (ValueError, KeyError, TypeError):
            pass
    content = json.dumps({'format': 1, 'items': fresh}, ensure_ascii=False, separators=(',', ':'))
    if len(content.encode()) > 30_000_000:
        raise ValueError('CVE.org-Cache zu gross')
    _CVEORG_PERSIST_PATH.parent.mkdir(parents=True, exist_ok=True)
    temp = _CVEORG_PERSIST_PATH.with_suffix('.tmp')
    temp.write_text(content, encoding='utf-8')
    temp.replace(_CVEORG_PERSIST_PATH)


def cna_cvss(record):
    """Extract published CVSS base score from CNA/ADP CVE 5.x metrics."""
    containers = record.get('containers') or {}
    sources = [('CNA', containers.get('cna') or {})]
    sources += [('ADP', obj) for obj in (containers.get('adp') or []) if isinstance(obj, dict)]
    versions = (('cvssV4_0', 'CVSS 4.0'), ('cvssV3_1', 'CVSS 3.1'),
                ('cvssV3_0', 'CVSS 3.0'))
    for origin, container in sources:
        for metric_row in container.get('metrics') or []:
            if not isinstance(metric_row, dict):
                continue
            for field, version in versions:
                value = metric_row.get(field) or {}
                score = numeric_score(value.get('baseScore')) if isinstance(value, dict) else None
                if score is not None:
                    return score, severity_for(score), version, 'CVE.org ' + origin
    return None, 'UNRATED', None, None


def lookup_official_cve(cve_id, fetch=None):
    """Fetch an official published record even if NVD has no CVSS score."""
    fetch = fetch or get_json
    record = fetch(CVE_ORG + urllib.parse.quote(cve_id))
    metadata = record.get('cveMetadata') or {}
    if metadata.get('state') != 'PUBLISHED' or metadata.get('cveId', '').upper() != cve_id.upper():
        return None
    cna = (record.get('containers') or {}).get('cna') or {}
    item = base(cve_id)
    item['sources'] = ['CVE.org']
    item['published'] = iso(metadata.get('datePublished'))
    item['modified'] = iso(metadata.get('dateUpdated'))
    item['title'] = str(cna.get('title') or '').strip()[:300] or None
    for lang in ('de', 'en'):
        desc = next((x.get('value') for x in cna.get('descriptions', [])
                     if x.get('lang') == lang and x.get('value')), None)
        if desc:
            item['description'] = desc[:5000]
            break
    item['references'] = [x.get('url') for x in cna.get('references', [])
                          if str(x.get('url', '')).startswith('https://')][:8]
    item['products'] = list(dict.fromkeys(
        str(x.get('product', '')).strip() for x in cna.get('affected', [])
        if isinstance(x, dict) and x.get('product')))[:12]
    score, severity, version, source = cna_cvss(record)
    item.update(score=score, severity=severity, cvssVersion=version, scoreSource=source)
    return item


def cveorg_enrich(item):
    official = safe_cveorg_lookup(item['id'])
    if official is None:
        return item
    return merge(item, official)



def rank(items):
    # First last source modification ('Last Check'), then severity (CVSS).
    # Missing modification timestamps rank last, not as if just checked.
    return sorted(items, key=lambda x: (x.get('modified') or '', x['score'] if x.get('score') is not None else -1, x['id']), reverse=True)


def asset_search_terms(profiles):
    """Specific product names from the sole user-maintained registry, no broad vendor-only terms."""
    generic = {'windows','vmware','sap','oracle','php','gitlab','fortigate','fortios','relion',
               'fl switch','controlLogix'.lower(),'adobe commerce','microsoft 365'}
    terms=[]
    for profile in profiles:
        for name in profile['products']:
            term=name.strip()
            if ' / ' in term:
                # NVD keyword search is natural-language; CPE slash syntax is not a search term.
                term=term.split(' / ',1)[1]
            if len(term) < 5 or term.casefold() in generic:
                continue
            if term.casefold() not in {x.casefold() for x in terms}:
                terms.append(term)
    return sorted(terms, key=str.casefold)


def discover_asset_cves(profiles, previous=None, *, fetch=None, budget=None):
    """Rotate bounded NVD keyword lookups; accept only explicitly matched product/CPE labels.

    No arbitrary user URLs are fetched, no description substring acceptance, no automatic
    claim that an installed version is affected. Previous cursor persists in cves.json.
    """
    from asset_relevance import _product_hits
    terms=asset_search_terms(profiles)
    cap=ASSET_NVD_QUERY_BUDGET if budget is None else max(0,min(int(budget),30))
    prior=previous if isinstance(previous,dict) else {}
    cursor=prior.get('nextIndex',0)
    if not isinstance(cursor,int) or cursor < 0: cursor=0
    cursor=cursor % max(1,len(terms))
    state={'configuredProfiles':len(profiles),'searchableProducts':len(terms),
           'attempted':0,'accepted':0,'rejected':0,'failures':0,'nextIndex':cursor,
           'queriedTerms':[],'errors':[],'bounded':True}
    if not terms or not cap:return [],state
    getter=fetch or get_json
    aliases=load_product_aliases()
    found={}
    for offset in range(min(len(terms),cap)):
        index=(cursor+offset)%len(terms)
        term=terms[index]
        state['attempted']+=1
        state['queriedTerms'].append(term)
        state['nextIndex']=(index+1)%len(terms)
        try:
            url=NVD+'?'+urllib.parse.urlencode({'keywordSearch':term,
                'resultsPerPage':ASSET_NVD_RESULTS_PER_QUERY,'startIndex':0})
            data=getter(url)
            for wrap in data.get('vulnerabilities',[]):
                cve=wrap.get('cve') or {}
                if not re.fullmatch(r'CVE-\d{4}-\d{4,}',str(cve.get('id',''))) or cve.get('vulnStatus')=='Rejected':
                    continue
                row=nvd_item(cve)
                if not any(_product_hits(row,profile,aliases)[0] for profile in profiles):
                    state['rejected']+=1
                    continue
                if row['id'] in found:merge(found[row['id']],row)
                else:found[row['id']]=row
        except Exception as exc:
            state['failures']+=1
            state['errors'].append(term+': '+type(exc).__name__)
    state['accepted']=len(found)
    return list(found.values()),state


def reconcile_recent_publications(entries, now, fetch=None, cna_lookup=None):
    """Bounded NVD publication-date sweep, distinct from modified watermark.

    A complete page sweep is needed before calling its coverage complete.
    Missing CNA metrics do not cause a published CVE to be discarded.
    """
    fetch = fetch or get_json
    cna_lookup = cna_lookup or safe_cveorg_lookup
    result = {'days': PUBLICATION_SWEEP_DAYS, 'pageBudget': PUBLICATION_SWEEP_PAGES,
              'pages': 0, 'seen': 0, 'added': 0, 'updated': 0,
              'cnaLookups': 0, 'cnaEnhanced': 0, 'cnaFailures': 0,
              'remainingPages': 0, 'complete': False, 'error': None}
    if PUBLICATION_SWEEP_PAGES == 0:
        result['error'] = 'disabled_by_configuration'
        return result
    begin = now - dt.timedelta(days=PUBLICATION_SWEEP_DAYS)
    query = {'pubStartDate': begin.strftime('%Y-%m-%dT%H:%M:%S.000'),
             'pubEndDate': now.strftime('%Y-%m-%dT%H:%M:%S.000'),
             'resultsPerPage': PAGE_SIZE}
    # CNA lookup also helps *rated* high-risk CVEs with no NVD CPE records.
    # These have previously been skipped solely because NVD already supplied CVSS.
    enrichment_candidates = []
    try:
        for page_no in range(PUBLICATION_SWEEP_PAGES):
            payload = fetch(NVD + '?' + urllib.parse.urlencode({**query, 'startIndex': page_no * PAGE_SIZE}))
            total = int(payload.get('totalResults', 0))
            rows = payload.get('vulnerabilities', [])
            result['pages'] += 1
            for rec in rows:
                cve = rec.get('cve') or {}
                cid = cve.get('id')
                if not cid or not ID_RE.fullmatch(cid):
                    continue
                if cve.get('vulnStatus') == 'Rejected':
                    entries.pop(cid, None)
                    continue
                row = nvd_item(cve)
                result['seen'] += 1
                if cid in entries:
                    merge(entries[cid], row)
                    result['updated'] += 1
                else:
                    entries[cid] = row
                    result['added'] += 1
                if entries[cid].get('score') is None or not entries[cid].get('products'):
                    enrichment_candidates.append(entries[cid])
            if (page_no * PAGE_SIZE + len(rows)) >= total:
                result['complete'] = True
                break
            if not rows:
                break
        if not result['complete']:
            result['remainingPages'] = max(0, (total + PAGE_SIZE - 1) // PAGE_SIZE - result['pages'])
        # Product hints may be present only in the description while CPEs are
        # still missing. Use configured patterns solely for lookup priority;
        # never treat this hint as verified affected-product metadata.
        def cna_priority(row):
            if priority_products(row):
                return True
            text = ' '.join(str(row.get(k) or '') for k in ('title', 'description'))
            return any(re.search(pattern, text, re.I)
                       for patterns in PRIORITY_TERMS.values() for pattern in patterns)
        # Missing product metadata is a high-value use of limited CNA lookups,
        # but only if product evidence is hinted at by configured priority terms.
        # Never claim an affected product based on the hint alone.
        enrichment_candidates.sort(key=lambda row: (
            bool(not row.get('products') and cna_priority(row)),
            row.get('score') is None and cna_priority(row),
            row.get('published') or ''), reverse=True)
        result['missingProductCandidates'] = sum(not row.get('products') for row in enrichment_candidates)
        result['productsEnriched'] = 0
        for row in enrichment_candidates[:PUBLICATION_CNA_BUDGET]:
            try:
                official = cna_lookup(row['id'])
                result['cnaLookups'] += 1
                if official:
                    had_products = bool(row.get('products'))
                    merge(row, official)
                    if not had_products and row.get('products'):
                        row['productEvidence'] = 'cveorg_cna_affected'
                        result['productsEnriched'] += 1
                    result['cnaEnhanced'] += 1
            except Exception as exc:
                result['cnaFailures'] += 1
                if result['error'] is None:
                    result['error'] = 'CNA lookup: ' + type(exc).__name__
    except Exception as exc:
        result['error'] = 'NVD publication sweep: ' + type(exc).__name__ + ': ' + str(exc)[:100]
    return result


def build():
    load_cveorg_cache()
    prior = prior_payload()
    asset_profiles = load_profiles(ASSET_FILE)
    source_rows = load_sources()
    enabled_sources = active_sources(source_rows)
    if not enabled_sources.intersection({'nvd', 'cveorg', 'euvd', 'cvenow'}):
        raise RuntimeError('Mindestens eine strukturierte CVE-Datenquelle muss aktiv sein')
    now = dt.datetime.now(UTC)
    start = now - dt.timedelta(days=DAYS)
    qs = {'pubStartDate': start.strftime('%Y-%m-%dT%H:%M:%S.000'),
          'pubEndDate': now.strftime('%Y-%m-%dT%H:%M:%S.000'), 'resultsPerPage': PAGE_SIZE}
    entries = {}
    warnings = []
    total = None
    start_index = 0
    snapshot = read_snapshot(now) if 'nvd' in enabled_sources else None
    watermark = read_watermark() if 'nvd' in enabled_sources else None
    incremental = bool(snapshot or watermark)
    nvd_entries = dict(snapshot['entries']) if snapshot else {}
    nvd_changed = {}
    # First-ever run and expired/invalid snapshots always use the full window.
    nvd_query_end = now
    if incremental:
        # Watermark is authoritative for gaps; snapshots only accelerate the
        # already-synced recent dashboard window.
        modified_start = (watermark - dt.timedelta(hours=3) if watermark else modified_query_start(snapshot))
        # NVD rejects lastMod ranges exceeding 120 days. Catch up chronologically.
        nvd_query_end = min(now, modified_start + dt.timedelta(days=119))
        qs = {'lastModStartDate': modified_start.strftime('%Y-%m-%dT%H:%M:%S.000'),
              'lastModEndDate': nvd_query_end.strftime('%Y-%m-%dT%H:%M:%S.000'), 'resultsPerPage': PAGE_SIZE}
        if snapshot is None:
            # Without the evictable snapshot, seed the current window from the
            # published CVE archive so unchanged CVEs remain available.
            try:
                for row in read_cve_archive().get('items',[]):
                    if isinstance(row,dict) and row.get('id') and (
                        (row.get('published') or '') >= iso(start.isoformat()) or
                        (row.get('modified') or '') >= iso(start.isoformat())):
                        nvd_entries[row['id']] = row
            except (OSError,ValueError,TypeError):
                pass

    nvd_complete = False
    with stage('nvd_current'):
      try:
        while 'nvd' in enabled_sources and start_index < MAX_ITEMS:
            page = get_json(NVD + '?' + urllib.parse.urlencode({**qs, 'startIndex': start_index}))
            total = int(page.get('totalResults', 0))
            batch = page.get('vulnerabilities', [])
            if not batch:
                nvd_complete = (start_index >= total)
                break
            for row in batch:
                cve = row.get('cve') or {}
                identifier = cve.get('id')
                if identifier and cve.get('vulnStatus') == 'Rejected':
                    nvd_entries.pop(identifier, None)
                elif identifier:
                    nvd_entries[identifier] = nvd_item(cve)
                    nvd_changed[identifier] = nvd_entries[identifier]
            start_index += len(batch)
            if start_index >= total:
                nvd_complete = True
                break
            # get_json() already enforces the NVD interval.
        if 'nvd' in enabled_sources and total == 0:
            nvd_complete = True
        if 'nvd' in enabled_sources and not nvd_complete:
            warnings.append('NVD nicht vollständig verarbeitet; Snapshot nicht aktualisiert')
      except Exception as exc:
        warnings.append('NVD nicht vollständig erreichbar: ' + str(exc)[:120])
    # Preserve snapshot records when a modified-only query was used; prune old
    # entries for the display window. Historical high-impact CVEs are separately
    # discovered by KEV and the priority-product searches below.
    threshold_nvd = iso(start.isoformat())
    nvd_entries = {cid:row for cid,row in nvd_entries.items() if
                   (row.get('published') and row['published'] >= threshold_nvd) or
                   (row.get('modified') and row['modified'] >= threshold_nvd)}
    entries.update(nvd_entries)
    if nvd_complete and nvd_query_end < now:
        warnings.append('NVD: historische Synchronisationsluecke wird in weiteren Laeufen nachgeholt')
    if nvd_complete and 'nvd' in enabled_sources and nvd_query_end >= now:
        try:
            write_snapshot(nvd_entries,now)
        except OSError as exc:
            warnings.append('NVD-Cache konnte nicht geschrieben werden: '+str(exc)[:100])

    for label, url, parser in (
        *((('ENISA EUVD', EUVD + '?page=0&size=100', euvd_candidates),) if 'euvd' in enabled_sources else ()),
        *((('cve.now', NOW, cvenow_candidates),) if 'cvenow' in enabled_sources else ()),
    ):
        try:
            for item in parser(get_json(url)):
                if item['id'] in entries:
                    merge(entries[item['id']], item)
                else:
                    entries[item['id']] = item
        except Exception as exc:
            warnings.append(label + ' nicht erreichbar: ' + str(exc)[:120])

    # A second publication-date query catches newly published records missed by
    # incremental lastMod windows or a stale/partial snapshot. The global top-50
    # ranking and the persistent archive consume these same entries.
    publication_sweep = {'error': 'nvd_disabled', 'complete': False}
    if 'nvd' in enabled_sources:
        with stage('publication_reconciliation'):
            publication_sweep = reconcile_recent_publications(
                entries, now, cna_lookup=(safe_cveorg_lookup if 'cveorg' in enabled_sources
                                           else lambda cid: None))
        if publication_sweep.get('error'):
            warnings.append('NVD-Veroeffentlichungsabgleich: ' + publication_sweep['error'][:100])
        if publication_sweep.get('remainingPages'):
            warnings.append('NVD-Veroeffentlichungsabgleich unvollstaendig: ' +
                            str(publication_sweep['remainingPages']) + ' Seiten ausstehend')

    # Explicit official lookups for historically missed high-impact vendor CVEs.
    # Validate the CVE ID and published state, then accept CNA CVSS >= 9.
    targeted_status = {}
    for cid in (TARGETED_CVE_IDS if 'cveorg' in enabled_sources else []):
        try:
            official = safe_cveorg_lookup(cid)
            if official is None:
                targeted_status[cid] = 'not_published_or_missing'
                continue
            if cid in entries:
                merge(entries[cid], official)
            else:
                entries[cid] = official
            row = entries[cid]
            targeted_status[cid] = ('eligible' if row.get('score') is not None and
                                    row['score'] >= MIN_CVSS else 'no_qualifying_cvss')
        except Exception as exc:
            targeted_status[cid] = 'lookup_failed:' + type(exc).__name__


    vendor_started = time.monotonic()
    # Hersteller-Advisories: offizielle Domains ueber Suchindex entdecken, CVE-ID
    # ausschliesslich ueber NVD validieren. Keine unbestaetigten Treffer anzeigen.
    vendor_hits = {}
    vendor_errors = []
    if MODE == 'deep' and 'nvd' in enabled_sources and os.getenv('CVE_VENDOR_DISCOVERY', '1') == '1':
        vendor_hits, vendor_errors = discover_official_cve_ids(
            json.loads(CONFIG_FILE.read_text(encoding='utf-8')))
        # Zusätzliche konfigurierte IT-Herstellerdomains über den Suchindex.
        extra_hits, extra_errors = discover_extra_sources(source_rows)
        for name, ids in extra_hits.items():
            vendor_hits[name] = sorted(set(vendor_hits.get(name, [])) | set(ids))
        vendor_errors.extend(extra_errors)
    # Cross-vendor discovery compensates for missing advisory-domain settings.
    # Reporting is merely an ID hint; CVE.org must validate every new row.
    generic_ids, generic_errors = ([], [])
    if MODE == 'deep' and 'cveorg' in enabled_sources and os.getenv('CVE_GENERIC_DISCOVERY', '1') == '1':
        generic_ids, generic_errors = discover_recent_public_cve_ids(now=now)
        vendor_hits['Breite CVE-Nachrecherche'] = generic_ids
        if generic_errors:
            warnings.append('Breite CVE-Nachrecherche: ' + str(len(generic_errors)) + ' Suchabfragen fehlgeschlagen')
    generic_discovery_diag = {'found': len(generic_ids), 'queryErrors': generic_errors,
        'method': 'recent_news_index_candidate_ids_verified_via_cveorg',
        'note': 'Suchindex-Treffer sind keine bestaetigten Schwachstellen.'}
    # Separate missing configuration from failed lookups; neither category
    # proves that an official advisory feed itself is unavailable.
    vendor_missing = [x for x in vendor_errors if 'keine verifizierte offizielle Advisory-Domain konfiguriert' in x]
    vendor_invalid = [x for x in vendor_errors if 'ungueltige Domain' in x]
    vendor_failed_sources = [x for x in vendor_errors if x not in vendor_missing and x not in vendor_invalid]
    vendor_diagnostics = {
        'configuredCount': sum(bool(str(p.get('advisoryDomain') or '').strip())
                               for p in json.loads(CONFIG_FILE.read_text(encoding='utf-8')).get('products', [])),
        'missingDomains': [x.split(':', 1)[0] for x in vendor_missing],
        'invalidDomains': [x.split(':', 1)[0] for x in vendor_invalid],
        'failedLookups': [{'product': x.split(':', 1)[0], 'reason': x.split(':', 1)[-1].strip()}
                          for x in vendor_failed_sources],
        'note': 'Google News ist eine Discovery-Quelle und keine offizielle Hersteller-API.'
    }
    if vendor_missing:
        warnings.append(f'Herstellerrecherche: {len(vendor_missing)} Advisory-Domains nicht konfiguriert')
    if vendor_invalid:
        warnings.append(f'Herstellerrecherche: {len(vendor_invalid)} ungueltige Advisory-Domains')
    if vendor_failed_sources:
        warnings.append(f'Herstellerrecherche: {len(vendor_failed_sources)} Quellenabfragen fehlgeschlagen')
    # Prefer known CVEs and recent vendor discoveries. Never silently discard the
    # rest: diagnostics report how many candidates were deferred by the budget.
    discovered_ids = list(dict.fromkeys(generic_ids +
        sorted({cid for ids in vendor_hits.values() for cid in ids}, reverse=True)))
    discovery_stats = {'discovered': len(discovered_ids), 'verified': 0,
                       'notFoundOrUnrated': 0, 'deferred': 0,
                       'byProduct': {k: len(v) for k, v in vendor_hits.items()}}
    vendor_failed = 0
    vendor_verified_ids, vendor_unrated_ids, vendor_deferred_ids = set(), set(), set()
    for cid in discovered_ids:
        if cid in entries and entries[cid].get('score') is not None:
            discovery_stats['verified'] += 1
            vendor_verified_ids.add(cid)
            continue
        if discovery_stats['verified'] + discovery_stats['notFoundOrUnrated'] + vendor_failed >= VENDOR_DISCOVERY_LIMIT:
            discovery_stats['deferred'] += 1
            vendor_deferred_ids.add(cid)
            continue
        try:
            # CNA-first for missing NVD scores; do not require NVD enrichment.
            official = safe_cveorg_lookup(cid) if 'cveorg' in enabled_sources else None
            if official is not None:
                entries[cid] = merge(entries[cid], official) if cid in entries else official
            row = entries.get(cid)
            if row is not None and row.get('score') is not None and row['score'] >= MIN_CVSS:
                discovery_stats['verified'] += 1
                vendor_verified_ids.add(cid)
            else:
                discovery_stats['notFoundOrUnrated'] += 1
                vendor_unrated_ids.add(cid)
        except Exception:
            vendor_failed += 1
            vendor_unrated_ids.add(cid)
    if vendor_failed:
        warnings.append(f'Hersteller-CVE-Abfragen: {vendor_failed} fehlgeschlagen')
    if discovery_stats['deferred']:
        warnings.append(f'Hersteller-CVE-Abfragen: {discovery_stats["deferred"]} auf spaeter verschoben')

    STAGE_TIMES['vendor_discovery'] = round(time.monotonic()-vendor_started,3)
    history_started = time.monotonic()
    # Historical NVD searches are costly and largely stable over an hourly run.
    # Cache successful bounded search results for up to 20 hours, but refresh
    # KEV and EPSS below on EVERY run. An expired/corrupt cache triggers the
    # existing bounded search. Changing terms or budgets invalidates the cache.
    historical_failed = 0
    historical_requests = 0
    historical_deferred = 0
    history_cache_hit = False
    history_cache_age_hours = None
    history_terms = HISTORICAL_SEARCH_TERMS if 'nvd' in enabled_sources else []
    # Cache fingerprint is independent of fast mode's zero runtime lookup budget.
    history_key = fingerprint(history_terms, HISTORICAL_PAGES_PER_TERM,
                              HISTORICAL_RESULTS_PER_TERM,
                              35 if MODE == 'fast' else HISTORICAL_REQUEST_BUDGET)
    cached_history = (read_history(now, history_key, max_age_hours=72) if history_terms and
                      MODE == 'fast' else None)
    history_rows = []
    if cached_history is not None:
        history_cache_hit = True
        historical_deferred = cached_history['deferred']
        history_cache_age_hours = round((now - dt.datetime.fromisoformat(
            cached_history['syncedAt'].replace('Z', '+00:00'))).total_seconds()/3600, 2)
        history_rows = cached_history['rows']
    elif MODE == 'deep':
        history_rows, hstats = resume_history(
            history_terms, HISTORICAL_PAGES_PER_TERM,
            HISTORICAL_RESULTS_PER_TERM, HISTORICAL_REQUEST_BUDGET,
            get_json, nvd_item, priority_products)
        historical_requests = hstats['requests']
        historical_failed = hstats['failures']
        historical_deferred = hstats['deferred']
        HTTP_STATS['historical_cursor'] = hstats['cursor']
        HTTP_STATS['historical_completed_cycles'] = hstats['completedCycles']
        # A separate cache is useful to fast runs but is not authoritative.
        if not historical_failed:
            try:
                write_history(now, history_key, history_rows, historical_deferred)
            except (OSError, ValueError) as exc:
                warnings.append('Historischer NVD-Cache nicht gespeichert: '+str(exc)[:100])
    # Retain previously published product/historical matches in both modes.
    # Daily rotating product searches must not silently delete last day's matches.
    previous_match_ids = {row.get('id') for row in prior.get('assetItems', [])
                          if isinstance(row, dict)}
    retained = {row.get('id') for row in history_rows if isinstance(row, dict)}
    retained_count = 0
    for row in (prior.get('assetItems', []) + prior.get('legacyItems', []) +
                prior.get('exploitedItems', [])):
        if not isinstance(row, dict) or not re.fullmatch(r'CVE-\d{4}-\d{4,}', str(row.get('id', ''))):
            continue
        if row['id'] not in retained and row.get('score') is not None:
            history_rows.append(row)
            retained.add(row['id'])
            retained_count += 1
    HTTP_STATS['previous_matches_retained'] = retained_count
    for raw in history_rows:
        item = dict(raw)
        if item['score'] is None and 'cveorg' in enabled_sources:
            try:
                official = safe_cveorg_lookup(item['id'])
                if official:
                    merge(item, official)
            except Exception:
                pass
        if item['score'] is None:
            continue
        if item['id'] in entries:
            merge(entries[item['id']], item)
        else:
            entries[item['id']] = item
    if historical_failed:
        warnings.append(f'Historische NVD-Suche: {historical_failed} Suchbegriffe fehlgeschlagen')
    if historical_deferred:
        warnings.append('Historische NVD-Suche: Anfragebudget erreicht (unvollstaendige historische Abdeckung)')
    STAGE_TIMES['historical_lookup'] = round(time.monotonic()-history_started,3)
    # Enrich a small selection of newest CVE entries using authoritative CVE.org records.
    # Keep requests bounded and do not block a successful NVD/EUVD result on failure.
    for item in ([x for x in rank(entries.values()) if x['id'].startswith('CVE-') and x.get('score') is None][:20] if 'cveorg' in enabled_sources else []):
        try:
            cveorg_enrich(item)
        except Exception:
            pass

    # Dedicated rotation over configured IT products, separate from global
    # priority products; validated against structured NVD product labels.
    asset_found=[]
    asset_search_diag=dict(prior.get('assetSearchDiagnostics') or {})
    asset_search_diag.update({'configuredProfiles':len(asset_profiles),
                              'attempted':0,'accepted':0,'rejected':0,'failures':0,
                              'queriedTerms':[], 'bounded':True})
    if 'nvd' in enabled_sources and asset_profiles and MODE == 'deep':
        with stage('product_search'):
            asset_found,asset_search_diag=discover_asset_cves(asset_profiles,prior.get('assetSearchDiagnostics'))
        for row in asset_found:
            if row['id'] in entries:merge(entries[row['id']],row)
            else:entries[row['id']]=row
        if asset_search_diag['failures']:
            warnings.append(f'IT-Produktsuche: {asset_search_diag["failures"]} NVD-Abfragen fehlgeschlagen')
    STAGE_TIMES['product_search'] = round(STAGE_TIMES.get('product_search', 0),3)
    enrichment_started = time.monotonic()
    # Public threat intelligence: active exploitation and exploit probability.
    # A source failure never silently turns existing records into confirmed negatives.
    kev = {}
    kev_error = None
    kev_stats = {}
    try:
        kev = load_kev()
        kev_stats = merge_kev_records(
            entries, kev, lambda cid: safe_cveorg_lookup(cid),
            max_missing=max(0,min(int(os.getenv('CVE_KEV_LOOKUP_LIMIT','30')),100)),
            previous_backlog=prior.get('kevBacklog',[]), reference_date=now.date())
    except Exception as exc:
        kev_error = str(exc)[:160]
        warnings.append('CISA KEV nicht erreichbar: '+kev_error)
    epss = {}
    epss_error = None
    try:
        epss = load_epss([cid for cid in entries if cid.startswith('CVE-')])
    except Exception as exc:
        epss_error = str(exc)[:160]
        warnings.append('FIRST EPSS nicht vollständig erreichbar: '+epss_error)
    enrich_risks(list(entries.values()), kev, epss)
    STAGE_TIMES['kev_epss'] = round(time.monotonic()-enrichment_started,3)
    ranking_started = time.monotonic()
    # Include recently modified entries as well as recently published entries.
    # Never substitute ingestion time for a missing source modification timestamp.
    threshold = iso(start.isoformat())
    selected = [x for x in entries.values() if
                (x.get('modified') and x['modified'] >= threshold) or
                (x.get('published') and x['published'] >= threshold)]
    # Include historical matches only for the explicitly prioritised products.
    selected_ids = {x['id'] for x in selected}
    selected.extend(x for x in entries.values() if x['id'] not in selected_ids and
                    (x.get('knownExploited') or (x.get('score') is not None and x['score'] >= 7 and priority_products(x)) or
                     x['id'] in {r['id'] for r in asset_found} or
                     x['id'] in previous_match_ids))
    selected = dedupe_aliases(selected)
    for item in selected:
        backfill_products_from_evidence(item)
        item['priorityProducts'] = priority_products(item)
    selected = [x for x in selected if eligible_risk(x)]
    # Independent top-50 pools, not limited to the global 50.
    for item in selected:
        item['riskScore'] = risk_score(item)
    # Preserve actual eligible candidate count BEFORE the global top-50 limit.
    candidate_count = len(selected)
    current_candidate_count = sum(_current_threat(x,now.date()) for x in selected)
    global_top, top_allocations = select_operational_top(selected, TOP_CVES, now.date())
    legacy_top = select_legacy_top(selected, TOP_CVES, now.date())
    exploited = rank_risk([x for x in selected if x.get('knownExploited')])
    history_excluded = sum(_legacy_cve(x,now.date()) and not _current_threat(x,now.date()) for x in selected)
    for item in selected:
        item['attackPrerequisites'] = attack_prerequisites(item)
        item['exploitationEvidence'] = 'CISA_KEV' if item.get('knownExploited') else 'not_confirmed_by_kev'
    delta = make_delta(prior,global_top,kev)
    # Explain selection and distinguish confirmed exploitation from EPSS forecasts.
    for item in global_top:
        item['selectionReason'] = ('confirmed_exploitation_cisa_kev' if item.get('knownExploited')
                                   else 'epss_forecast_not_confirmed' if item.get('selectionBucket')=='highEpss'
                                   else 'configured_priority_product' if item.get('selectionBucket')=='priorityProducts'
                                   else 'cvss_technical_severity' if item.get('selectionBucket')=='criticalCvss'
                                   else 'risk_based_fallback')
        item['exploitationEvidence'] = 'CISA_KEV' if item.get('knownExploited') else 'not_confirmed_by_kev'
    for item in exploited:
        item['selectionReason']='confirmed_exploitation_cisa_kev'
    for item in legacy_top:
        item['selectionReason']='historical_legacy_view'
        item['exploitationEvidence']='CISA_KEV' if item.get('knownExploited') else 'not_confirmed_by_kev' 
    asset_items, asset_diagnostics = make_asset_view(selected, asset_profiles)
    product_pools = {name: rank_risk([x for x in selected if name in x.get('priorityProducts', [])])[:TOP_CVES]
                     for name in PRIORITY_TERMS}
    unique = {x['id']: x for x in global_top}
    unique.update((x['id'], x) for x in legacy_top)
    unique.update((x['id'], x) for x in exploited)
    for pool in product_pools.values():
        unique.update((x['id'], x) for x in pool)
    unique.update((x['id'], x) for x in asset_items)
    STAGE_TIMES['matching_ranking'] = round(time.monotonic()-ranking_started,3)
    with stage('translation'):
        # Fast path translates the critical dashboard; the deep path covers all
        # additional product records. Previously published translations survive.
        translation_rows = (list(unique.values()) if MODE == 'deep' else
                            list({x['id']: x for x in (global_top + legacy_top + exploited)}.values()))
        translation_stats = translate_descriptions(translation_rows)
        if not isinstance(translation_stats, dict):
            translation_stats = {}
    selected = global_top
    for cid in (TARGETED_CVE_IDS if 'cveorg' in enabled_sources else []):
        if targeted_status.get(cid) == 'eligible':
            targeted_status[cid] = ('in_global_top50' if any(x['id'] == cid for x in global_top)
                                    else 'in_product_pool' if any(x['id'] == cid for pool in product_pools.values() for x in pool)
                                    else 'excluded_by_top50')
    payload = {'updatedAt': iso(now.isoformat()), 'windowDays': DAYS,
               'totalResultsNvd': total, 'count': len(selected),
               'truncated': bool('nvd' in enabled_sources and not nvd_complete),
               'source': ', '.join(x['name'] for x in source_rows if x['enabled']),
               'activeSources': [x['id'] for x in source_rows if x['enabled']],
               'riskScoreMethod': 'heuristic_v2_1_cvss_version_and_recency', 'sort': 'bucket_then_risk_desc', 'priorityMode': 'diversified_threat_v5', 'minimumCvss': None,
               'selectionDiagnostics': {'method':'diversified_threat_v5','candidateCount':candidate_count,
                                        'currentCandidateCount':current_candidate_count,
                                        'legacyCandidateCount':candidate_count-current_candidate_count,
                                        'legacyListCount':len(legacy_top),
                                        'excludedFromGlobalDueToHistory':history_excluded,
                                        'bucketAllocations':top_allocations,
                                        'topKnownExploited':sum(bool(x.get('knownExploited')) for x in global_top),
                                        'topHighEpss':sum(isinstance(x.get('epss'),(int,float)) and x['epss']>=0.15 for x in global_top),
                                        'topPriorityProduct':sum(bool(x.get('priorityProducts')) for x in global_top),
                                        'kevFeedAvailable':kev_error is None,'epssFeedAvailable':epss_error is None,
                                        'epssCoverage':sum(x.get('epss') is not None for x in global_top),
                                        'note':'CISA KEV = nachweislich ausgenutzt; EPSS = Prognose, keine Ausnutzungsbestätigung. Historische CVEs ausserhalb des globalen Rankings, ausser wenn kürzlich neu im KEV-Katalog.'},
                'nvdIncremental': incremental, 'nvdCacheComplete': nvd_complete,
                'nvdWatermarkThrough': nvd_query_end.isoformat() if nvd_complete else watermark.isoformat() if watermark else None,
                'nvdCatchupPending': bool(nvd_complete and nvd_query_end < now),
                'lastDeepAt': now.isoformat() if MODE == 'deep' else prior.get('lastDeepAt'),
                'kevStats': {k:v for k,v in kev_stats.items() if k not in ('backlog','lookups')}, 'kevCount': len(kev), 'epssCount': len(epss),
                'kevError': kev_error, 'epssError': epss_error,
               'warning': ' | '.join(warnings) if warnings else None,
               'items': selected, 'legacyItems': legacy_top,
               'exploitedItems': exploited, 'exploitedCount':len(exploited),
               'assetItems': asset_items, 'assetDiagnostics': asset_diagnostics,
               'assetSearchDiagnostics': asset_search_diag,
               'kevBacklog':kev_stats.get('backlog',prior.get('kevBacklog',[])),
               'deltaReport':delta, 'confirmedExploitationScope':'aufgeloeste_und_geeignete_KEV_Kandidaten', 'priorityItems': product_pools, 'priorityNames': list(PRIORITY_TERMS),
               'vendorDiscovery': discovery_stats, 'vendorSourceDiagnostics': vendor_diagnostics,
               'genericDiscovery': generic_discovery_diag,
               'itSourceResults': vendor_source_summary(vendor_hits, {},
                   vendor_verified_ids, vendor_unrated_ids, vendor_deferred_ids),
               'targetedDiagnostics': targeted_status,
               'publicationReconciliation': publication_sweep,
                'retrievalDiagnostics': {'nvdIncremental':incremental, 'nvdPagesComplete':nvd_complete,
                                         'nvdRetrieved':start_index,
                                         'historicalRequests': historical_requests,
                                         'historicalCacheHit': history_cache_hit,
                                         'historicalCacheAgeHours': history_cache_age_hours,
                                         'historicalCacheRows': len(history_rows),
                                         'historicalDeferred': historical_deferred,
                                         'historicalFailures': historical_failed,
                                         'historicalBudget': HISTORICAL_REQUEST_BUDGET,
                                         'cveorgRequests': HTTP_STATS['cveorg_network_requests'],
                                         'cveorgBudget': CVEORG_LOOKUP_BUDGET},
               'translationCacheDiagnostics':translation_stats,
               'archiveDiagnostics':{'historicalCheckpoint':'historical_progress.json',
                                     'cveArchive':'cve_archive.json'},
               'performanceDiagnostics': {'mode': MODE, 'totalSeconds': round(time.monotonic()-RUN_STARTED, 3),
                                          'stageSeconds': dict(STAGE_TIMES),
                                          'http': dict(HTTP_STATS),
                                          'nvdApiKeyConfigured': bool(_NVD_API_KEY),
                                          'nvdMinimumIntervalSeconds': _NVD_INTERVAL}}
    # Never replace the last valid dataset with an empty/failed run.
    if not selected:
        raise RuntimeError('Keine gueltigen CVE-Daten; bestehende cves.json bleibt unveraendert')
    # Publication archives are additive; fail before overwriting previous data.
    archive_rows=list(entries.values())+list(nvd_changed.values())+ [r for key in ('items','legacyItems','exploitedItems','assetItems')
                                              for r in prior.get(key,[]) if isinstance(r,dict)]
    archive_count = cve_archive(archive_rows, now=now.isoformat())
    payload['archiveDiagnostics']['cveArchiveCount']=archive_count
    destination = Path('cves.json')
    guard_dataset(destination, payload)
    temp = destination.with_suffix('.json.tmp')
    temp.write_text(json.dumps(payload, ensure_ascii=False, separators=(',', ':')), encoding='utf-8')
    temp.replace(destination)
    if nvd_complete and 'nvd' in enabled_sources:
        write_watermark(nvd_query_end)
    try:
        save_cveorg_cache()
    except (OSError, ValueError) as exc:
        print('CVE.org-Cache nicht gespeichert:', type(exc).__name__)
    print(f'Wrote {len(selected)} CVEs from {len(entries)} unique candidates')


if __name__ == '__main__':
    build()
