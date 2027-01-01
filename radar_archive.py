"""Atomic, append-only publication archives; fail loudly before GitHub file size limits.

No archive entries are removed or silently truncated. Users should migrate to
partitioned/external storage when the size warning is raised.
"""
import datetime as dt
import json
import os
from pathlib import Path
from urllib.parse import urlsplit, urlunsplit, parse_qsl, urlencode

MAX_BYTES = 45_000_000
WARN_BYTES = 20_000_000
TRACKERS = {'fbclid', 'gclid', 'mc_cid', 'mc_eid'}


def canonical(url):
    try:
        p = urlsplit(url.strip())
        if p.scheme not in ('http', 'https') or not p.hostname:
            return url.strip()
        query = urlencode(sorted((k,v) for k,v in parse_qsl(p.query,keep_blank_values=True)
                                 if not k.lower().startswith('utm_') and k.lower() not in TRACKERS))
        return urlunsplit(('https', p.netloc.lower(), p.path.rstrip('/') or '/', query, ''))
    except (ValueError, TypeError):
        return str(url)


def read(path, key):
    path = Path(path)
    if not path.exists():
        return {}
    if path.stat().st_size > MAX_BYTES:
        raise ValueError(f'{path}: Archiv zu gross; manuelle Migration erforderlich')
    body = json.loads(path.read_text(encoding='utf-8'))
    if not isinstance(body, dict) or not isinstance(body.get(key), list):
        raise ValueError(f'{path}: Archiv defekt; alte Eintraege nicht ueberschreiben')
    return body


def atomic_write(path, payload):
    path = Path(path)
    encoded = (json.dumps(payload, ensure_ascii=False, separators=(',', ':'))+'\n').encode('utf-8')
    if len(encoded) > MAX_BYTES:
        raise ValueError(f'{path}: {len(encoded)} Bytes; Archiv nicht ueberschrieben (45-MB-Grenze)')
    if len(encoded) > WARN_BYTES:
        print(f'WARN: {path} ist {len(encoded)} Bytes gross; in mehrere Dateien aufteilen')
    path.parent.mkdir(parents=True, exist_ok=True)
    temp = path.with_suffix(path.suffix+'.tmp')
    temp.write_bytes(encoded)
    os.replace(temp, path)


def news_archive(raw, chosen, *, path='news_archive.json', now=None, eligible=None, deduplicate=None):
    if eligible is None or deduplicate is None:
        raise ValueError('Kategorie- und Dublettenfunktionen benoetigt')
    now = now or dt.datetime.now(dt.timezone.utc).isoformat()
    old = read(path, 'items')
    indexed = {canonical(row.get('url','')): row for row in old.get('items', [])
               if isinstance(row,dict) and row.get('url')}
    selected_urls = {canonical(row['url']) for row in chosen}
    from_category = ['Security','Microsoft 365','IT Schweiz','Cloud','Trends','Markt','Firmen','Personen']
    candidates = deduplicate(raw)
    # Keep personnel provenance when an alternative Google News URL was
    # preferred during general deduplication; also seed the existing dashboard.
    candidates += [row for row in deduplicate([r for r in raw if eligible(r,'Personen')])]
    candidates += [row for row in chosen]
    for row in candidates:
        categories = [name for name in from_category if eligible(row, name)]
        if row.get('category') in from_category:
            categories = sorted(set(categories)|{row['category']})
        if not categories:
            continue
        url = canonical(row.get('url',''))
        if not url:
            continue
        prev = indexed.get(url, {})
        output = {k: row.get(k) for k in ('id','title','url','source','published','excerpt')}
        output['url'] = url
        output['categories'] = sorted(set(categories)|set(prev.get('categories', [])))
        output['firstSeen'] = prev.get('firstSeen', now)
        output['lastSeen'] = now
        output['everSelected'] = bool(prev.get('everSelected') or url in selected_urls)
        indexed[url] = output
    items = sorted(indexed.values(), key=lambda x: (x.get('published') or '',x.get('url') or ''),reverse=True)
    atomic_write(path, {'version':1,'updatedAt':now,'count':len(items),'items':items})
    return len(items)


def read_cve_archive(path='cve_archive.json'):
    path = Path(path)
    body = read(path, 'items') if not path.exists() else json.loads(path.read_text(encoding='utf-8'))
    if not body:
        return body
    if body.get('version') == 2:
        items = []
        for part in body['parts']:
            name = part['file']
            if not __import__('re').fullmatch(r'cve_archive_parts/[a-f0-9]{64}\.json', name):
                raise ValueError('Invalid archive part')
            raw = (path.parent / name).read_bytes()
            if __import__('hashlib').sha256(raw).hexdigest() != Path(name).stem:
                raise ValueError('Archive checksum mismatch')
            chunk = json.loads(raw)['items']
            if len(chunk) != part['count']:
                raise ValueError('Archive part count mismatch')
            items.extend(chunk)
        body = dict(body, items=items)
    if not isinstance(body.get('items'), list) or len(body['items']) != body.get('count') or len({r['id'] for r in body['items']}) != body['count']:
        raise ValueError('Invalid CVE archive count or IDs')
    return body


def write_cve_archive(path, values, now):
    import hashlib
    path = Path(path)
    parts = []
    batch = []
    size = 0
    def flush():
        if not batch:
            return
        payload = {'items': list(batch)}
        raw = (json.dumps(payload, ensure_ascii=False, separators=(',', ':'))+'\n').encode('utf-8')
        name = 'cve_archive_parts/' + hashlib.sha256(raw).hexdigest() + '.json'
        atomic_write(path.parent / name, payload)
        parts.append({'file': name, 'count': len(batch)})
    for row in values:
        n = len(json.dumps(row, ensure_ascii=False, separators=(',', ':')).encode('utf-8')) + 1
        if batch and size+n > 8_000_000:
            flush(); batch.clear(); size = 0
        batch.append(row); size += n
    flush()
    atomic_write(path, {'version':2,'updatedAt':now,'count':len(values),'parts':parts})


def cve_archive(rows, *, path='cve_archive.json', now=None):
    now = now or dt.datetime.now(dt.timezone.utc).isoformat()
    old = read_cve_archive(path)
    indexed={r['id']:r for r in old.get('items',[]) if isinstance(r,dict) and r.get('id')}
    for row in rows:
        cid = row.get('id','')
        if not isinstance(cid,str) or not cid.startswith('CVE-'):
            continue
        prev=indexed.get(cid,{})
        updated = dict(prev)
        for k in ('id','score','severity','published','modified','title','description','products','references','sources','knownExploited','epss','url'):
            if row.get(k) is not None and row.get(k) != []:
                updated[k] = row[k]
        if isinstance(updated.get('references'), list):
            updated['references'] = list(dict.fromkeys(updated['references']))
        updated['firstSeen']=prev.get('firstSeen',now)
        updated['lastSeen']=now
        indexed[cid]=updated
    values=sorted(indexed.values(),key=lambda r:r['id'])
    write_cve_archive(path, values, now)
    return len(values)
