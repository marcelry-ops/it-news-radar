#!/usr/bin/env python3
"""IT News Radar V7.3: conservative incident digest, without changing news/CVE data."""
import datetime as dt
import email.utils
import hashlib
import html
import json
import os
import re
import sys
import urllib.parse
import urllib.request
import xml.etree.ElementTree as ET
from concurrent.futures import ThreadPoolExecutor, as_completed
from pathlib import Path

UTC = dt.timezone.utc
ATOM = '{http://www.w3.org/2005/Atom}'
NOW = dt.datetime.now(UTC)
MAX_AGE = int(os.getenv('CYBER_MAX_AGE_DAYS', '21'))
MAX_ARCHIVE = 2500

def google(query, days=21):
    return 'https://news.google.com/rss/search?' + urllib.parse.urlencode({
        'q': query + f' when:{days}d', 'hl': 'de-CH', 'gl': 'CH', 'ceid': 'CH:de'})

# The official BACS and CERT-EU websites are monitored via site-restricted discovery;
# Google News entries are NOT themselves official confirmations.
FEEDS = [
 ('Inside IT', 'https://www.inside-it.ch/rss.xml'),
 ('IT Reseller', 'https://www.itreseller.ch/rss/news.xml'),
 ('BleepingComputer', 'https://www.bleepingcomputer.com/feed/'),
 ('The Record', 'https://therecord.media/feed/'),
 ('The Register / Security', 'https://www.theregister.com/security/headlines.atom'),
 ('heise Security', 'https://www.heise.de/security/rss/news-atom.xml'),
 ('Google News / Schweiz Angriffe', google('Schweiz (Cyberangriff OR Ransomware OR Datenabfluss OR Hackerangriff OR Daten gestohlen OR DDoS)')),
 ('Google News / Schweiz Institutionen', google('(site:swisscybersecurity.net OR site:inside-it.ch OR site:netzwoche.ch OR site:swissinfo.ch) (Cyberangriff OR Datenleck OR Ransomware OR gehackt)')),
 ('Google News / BACS', google('site:bacs.admin.ch (Cyberangriff OR Ransomware OR Datenabfluss OR Phishing OR Schadsoftware)', 30)),
 ('Google News / CERT-EU', google('site:cert.europa.eu (cyber incident OR ransomware OR data breach OR intrusion)', 30)),
 ('Google News / Europa', google('(Deutschland OR Frankreich OR Italien OR Europa OR EU) (Cyberangriff OR Ransomware OR Daten gestohlen OR Hackerangriff)')),
 ('Google News / International', google('(ransomware attack OR cyberattack OR data breach OR hackers stole) (company OR hospital OR government)')),
]

ATTACK = [
 ('Ransomware / Verschlüsselung', r'\b(ransomware|erpressungstrojaner|verschlüssel(?:t|ung|ten)|encrypted (?:files|systems)|encrypting systems)\b'),
 ('Datenabfluss / Datendiebstahl', r'\b(datenklau|datenraub|datenabfluss|datendiebstahl|datenleck|datenpanne|daten gestohlen|daten entwendet|daten erbeutet|(?:erbeuten|erbeutet|entwenden|entwendet) (?:kunden|personen|unternehmens)?daten|(?:stehlen|stiehlt|steal|stole) (?:kunden|personen|unternehmens)?daten|data breach|data leak|data theft|stolen data|data stolen|exfiltrat\w*|leaked (?:data|records)|stole (?:data|files|records))\b'),
 ('DDoS', r'\b(ddos|denial.of.service|überlastungsangriff)\b'),
 ('Phishing / Kontoübernahme', r'\b(phishing|konto(?:übernahme|uebernahme)|account takeover|compromised accounts|credentials stolen|zugangsdaten gestohlen)\b'),
 ('Lieferkettenangriff', r'\b(supply.chain.attack|lieferkettenangriff|dienstleister angegriffen|softwarelieferkette)\b'),
 ('Malware / Sabotage', r'\b(schadsoftware|malware|sabotage|wiper|backdoor|trojaner)\b'),
 ('Systemeinbruch / Hackerangriff', r'\b(cyberangriff|cyberattack|hackerangriff|hacker attack|hacked|gehackt|greifen.{0,75}? an|attackier(?:en|t)|angreifer dringen|hackers breach|intrusion|kompromittiert|kompromittierung|breached|eingedrungen|systems compromised|systems hacked)\b'),
]
ATTACK = [(name, re.compile(p, re.I)) for name,p in ATTACK]
ACTION = re.compile(r'\b(angriff|angriffe|cyberangriff|cyberattack|attack|attacks|attackieren|attackiert|greifen|hacker|hackers|gehackt|hacked|breach|breached|kompromittiert|compromised|dringen|drangen|eingedrungen|erbeuten|erbeutet|entwendet|datenklau|datenraub|gestohlen|stehlen|stiehlt|stole|stolen|leak|geleakt|abfluss|phishing|ddos|ransomware|infected|verschlüsselt|encrypted|abgewehrt|blocked|vereitelt|sabotage|exfiltrat\w*|cybervorfall|cyberincident)\b', re.I)
GENERAL = re.compile(r'\b(wie sie|tipps|ratgeber|so schützen|so schuetzen|schutz vor|studie|statistik|prognose|jahresbericht|lagebericht|marktbericht|trends?|workshop|konferenz|umfrage|threat landscape|cyber brief|patch|schwachstelle|vulnerabilit|cve-\d|critical flaw|zero.day)\b', re.I)
CONFIRMED = re.compile(r'\b(bestätigt|bestaetigt|confirmed|räumt ein|raeumt ein|teilte mit|according to (?:the )?(?:company|agency)|mitteilte)\b', re.I)
CLAIM = re.compile(r'\b(behauptet|behaupten|claims?|allegedly|mutmasslich|vermeintlich|angeblich|unbestätigt|unconfirmed)\b', re.I)
SUCCESS = re.compile(r'\b(erbeutet|entwendet|gestohlen|stehlen|stiehlt|stole|stolen|exfiltrat\w*|datenklau|datenraub|datenabfluss|data (?:was )?stolen|data theft|data breach|compromised|kompromittiert|gehackt|hacked|verschlüsselt|encrypted|drangen ein|eingedrungen)\b', re.I)
DEFENDED = re.compile(r'\b(abgewehrt|vereitelt|erfolglos|blockiert|verhindert|gestoppt|foiled|blocked|thwarted|prevented|unsuccessful|repelled|no (?:data )?breach)\b', re.I)
# Explicit geographic evidence only; the publisher's country does not determine incident location.
# Tiny reviewed victim dictionary: identifies the named victim, never the attackers or publisher.
# Do not treat these company names as evidence that a specific system was compromised.
KNOWN_VICTIMS = [
 (re.compile(r'\b(?:nvidia|nvidia corporation)\b', re.I), 'Welt'),
]

def incident_region(title):
    if CH.search(title): return 'Schweiz'
    if EU.search(title): return 'Europa'
    if OTHER.search(title): return 'Welt'
    for pattern, region in KNOWN_VICTIMS:
        if pattern.search(title): return region
    return 'Unbekannt'

CH = re.compile(r'\b(schweiz|schweizer(?:isch\w*)?|switzerland|swiss|zürich|zuerich|zurich|bern|basel|genf|geneva|lausanne|luzern|zug|st\. ?gallen|aargau|kanton(?:s)?|bundesverwaltung)\b', re.I)
EU = re.compile(r'\b(deutschland|germany|deutsch(?:e|en|er)?|österreich|oesterreich|austria|frankreich|france|italien|italy|spanien|spain|niederlande|netherlands|belgien|belgium|polen|poland|schweden|sweden|norwegen|norway|dänemark|denmark|uk|britain|british|vereinigtes königreich|united kingdom|england|irland|ireland|finnland|finland|portugal|tschechien|czech|rumänien|romania|europ(?:a|e|ean)|eu |eu-)\b', re.I)
OTHER = re.compile(r'\b(usa|u\.s\.|united states|amerikanisch\w*|kanada|canada|japan|china|chinese|indien|india|australien|australia|brasilien|brazil|südkorea|south korea|israel|russland|russia)\b', re.I)

def parse_date(value):
    if not value: return None
    try:
        value = value.strip()
        date = dt.datetime.fromisoformat(value.replace('Z','+00:00'))
    except (ValueError, TypeError):
        try: date = email.utils.parsedate_to_datetime(value)
        except (ValueError, TypeError, IndexError): return None
    if not date: return None
    return date.replace(tzinfo=UTC) if date.tzinfo is None else date.astimezone(UTC)

def clean(value):
    value = re.sub(r'<[^>]+>', ' ', value or '')
    return re.sub(r'\s+', ' ', html.unescape(value)).strip()

def childtext(node, tags):
    for tag in tags:
        element = node.find(tag)
        if element is not None and element.text and element.text.strip():return element.text.strip()
    return ''

def valid_url(url):
    try:
        obj=urllib.parse.urlsplit(url)
        return obj.scheme in ('http','https') and bool(obj.netloc)
    except ValueError:return False

def extract(feed, timeout=16):
    name, url = feed
    req = urllib.request.Request(url, headers={'User-Agent':'IT-News-Radar/7.3 (public feed reader)','Accept':'application/rss+xml,application/atom+xml,application/xml,text/xml,*/*'})
    with urllib.request.urlopen(req, timeout=timeout) as response:
        raw = response.read(3_000_001)
    if len(raw)>3_000_000:raise ValueError('Feed exceeds 3 MB')
    root=ET.fromstring(raw)
    atom=root.tag==ATOM+'feed'
    entries=root.findall(ATOM+'entry') if atom else root.findall('.//item')
    if not entries:raise ValueError('No RSS/Atom entries')
    result=[]
    for item in entries[:90]:
        title=clean(childtext(item,[ATOM+'title','title']))
        summary=clean(childtext(item,[ATOM+'summary',ATOM+'content','description','{http://purl.org/rss/1.0/modules/content/}encoded']))[:1100]
        link=''
        if atom:
            for elem in item.findall(ATOM+'link'):
                if elem.get('rel') in (None,'alternate') and elem.get('href'):
                    link=elem.get('href');break
        else:link=childtext(item,['link'])
        date=parse_date(childtext(item,[ATOM+'published',ATOM+'updated','pubDate','{http://purl.org/dc/elements/1.1/}date']))
        if not(title and link and date and valid_url(link)):continue
        if not NOW-dt.timedelta(days=MAX_AGE)<=date<=NOW+dt.timedelta(hours=4):continue
        publisher=name
        if name.startswith('Google News /') and ' - ' in title:
            head,site=title.rsplit(' - ',1)
            if len(head)>=20 and len(site)<70:title,publisher=head,site
        result.append({'title':title,'summary':summary[:380], 'description':summary, 'source':publisher,'feedSource':name,'url':link,'published':date.isoformat()})
    return result

def classify(item):
    title=item.get('title','')
    summary=item.get('description','')
    text=(title+' '+summary).strip()
    types=[name for name,pattern in ATTACK if pattern.search(text)]
    if not types or not ACTION.search(title):return None
    # No alert-only or generic reporting with no concrete action.
    if GENERAL.search(title) and not re.search(r'\b(angegriffen|gehackt|hacked|breached|bestätigt|bestaetigt|erbeutet|gestohlen|stolen|abgewehrt)\b',title,re.I):return None
    # Geographic classification from title is safest; summary may name attackers outside victim location.
    region=incident_region(title)
    # Do not claim successful exploitation merely from a generic breach/attack headline.
    succeeded=bool(SUCCESS.search(text))
    defended=bool(DEFENDED.search(text))
    # Allegations about theft/encryption are not established successes.
    if CLAIM.search(title): outcome='Unbekannt'
    elif succeeded and defended: outcome='Teilweise erfolgreich / gemischt'
    elif defended: outcome='Abgewehrt'
    elif succeeded and re.search(r'\b(gestohlen|stehlen|stiehlt|stolen|erbeutet|entwendet|exfiltrat\w*|datenklau|datenraub|datenabfluss|data stolen|verschlüsselt|encrypted|drangen ein|eingedrungen|gehackt|hacked|kompromittiert)\b',title,re.I):outcome='Erfolgreich gemeldet'
    else:outcome='Unbekannt'
    if CLAIM.search(text): evidence='Unbestätigte Behauptung'
    elif CONFIRMED.search(text): evidence='Als bestätigt berichtet'
    else:evidence='Medienbericht / nicht unabhängig bestätigt'
    # Do not classify a Google News site-restricted result as official solely by the query.
    url=item.get('url','')
    host=urllib.parse.urlsplit(url).hostname or ''
    if ('bacs.admin.ch' in host or 'cert.europa.eu' in host) and not CLAIM.search(text):
        evidence='Offizielle Quelle (Einzelfall prüfen)'
    canonical=urllib.parse.urlsplit(url)
    canonical_url=urllib.parse.urlunsplit((canonical.scheme,canonical.netloc,canonical.path,'',''))
    return { 'id':hashlib.sha256(canonical_url.encode()).hexdigest()[:20],
       'title':title,'summary':item.get('summary','')[:380], 'published':item['published'],
       'region':region,'attackTypes':types,'outcome':outcome,'evidence':evidence,
       'source':item['source'],'sources':[{'name':item['source'],'url':url}], 'url':url,
       'updatedAt':NOW.isoformat(),'firstSeenAt':NOW.isoformat()}

def normalize_title(title):
    title=re.sub(r'\b(update|breaking|exclusive|neu|aktuell)\b',' ',title.casefold())
    return re.sub(r'[^\w]+',' ',title).strip()

def consolidate(items):
    # High-precision title dedup only; merging unrelated victims is more harmful than duplicates.
    collected={}; by_title={}
    for x in sorted(items,key=lambda x:x['published'],reverse=True):
        key=normalize_title(x['title'])
        owner=by_title.get(key)
        if owner is None:
            by_title[key]=x['id'];collected[x['id']]=x;continue
        target=collected[owner]
        for source in x['sources']:
            if source['url'] not in {s['url'] for s in target['sources']}:target['sources'].append(source)
        if target['region']=='Unbekannt' and x['region']!='Unbekannt':target['region']=x['region']
    return list(collected.values())

def archive(existing, incoming):
    old={r['id']:r for r in existing if isinstance(r,dict) and r.get('id')}
    for row in incoming:
        if row['id'] in old:
            prior=old[row['id']]
            row['firstSeenAt']=prior.get('firstSeenAt',row['firstSeenAt'])
            sources={s.get('url'):s for s in prior.get('sources',[]) if isinstance(s,dict)}
            sources.update({s['url']:s for s in row['sources']})
            row['sources']=list(sources.values())[:15]
            if prior.get('evidence')=='Offizielle Quelle (Einzelfall prüfen)' and row['evidence'].startswith('Medienbericht'):
                row['evidence']=prior['evidence']
        old[row['id']]=row
    result=list(old.values())
    result.sort(key=lambda x:x.get('published',''),reverse=True)
    return result[:MAX_ARCHIVE]

def publish(records, failures, source_counts, *, output=Path('.')):
    output.mkdir(parents=True,exist_ok=True)
    archive_file=output/'cyber_incidents_archive.json'
    try:
        previous=json.loads(archive_file.read_text(encoding='utf-8')).get('items',[])
        if not isinstance(previous,list):previous=[]
    except (OSError,ValueError,TypeError):previous=[]
    current=consolidate(records)
    history=archive(previous,current)
    rank={'Schweiz':0,'Europa':1,'Welt':2,'Unbekannt':3}
    current.sort(key=lambda x:(rank.get(x['region'],4),-parse_date(x['published']).timestamp()))
    summary={'updatedAt':NOW.isoformat(),'count':len(current),'items':current}
    archival={'updatedAt':NOW.isoformat(),'count':len(history),'items':history}
    diagnostics={'updatedAt':NOW.isoformat(),'sourcesConfigured':len(FEEDS),
       'sourcesFailed':failures,'sourcesSuccessful':len(FEEDS)-len(failures),
       'sourceCounts':source_counts,'incidentCount':len(current),'archivedCount':len(history),
       'classificationNote':'Heuristische Kategorisierung; Erfolg und Betroffenheit sind nicht unabhängig verifiziert. Region aus Titel oder eng begrenzter, geprüfter Opfer-Zuordnung.',
       'coverageNote':'Google News ist ein ergänzender Discovery-Kanal. Keine Vollständigkeitsgarantie.'}
    for name,obj in [('cyber_incidents.json',summary),('cyber_incidents_archive.json',archival),('cyber_incidents_diagnostics.json',diagnostics)]:
        (output/name).write_text(json.dumps(obj,ensure_ascii=False,indent=2)+'\n',encoding='utf-8')
    return diagnostics

def main():
    records=[]; failures=[];counts={}
    with ThreadPoolExecutor(max_workers=7) as pool:
        futures={pool.submit(extract,feed):feed for feed in FEEDS}
        for future in as_completed(futures):
            name,_=futures[future]
            try:
                raw=future.result();counts[name]=len(raw)
                for item in raw:
                    result=classify(item)
                    if result:records.append(result)
            except Exception as exc:
                failures.append({'source':name,'error':str(exc)[:170]})
                print(f'WARN {name}: {str(exc)[:170]}',file=sys.stderr)
    # Preserve last good data when all sources failed, do not commit a false empty refresh.
    if len(failures)==len(FEEDS):
        print('All sources failed; keeping last published data',file=sys.stderr)
        raise SystemExit(1)
    diag=publish(records,failures,counts)
    print(f"Cybervorfaelle: {diag['incidentCount']} aktuell, {diag['archivedCount']} archiviert, {len(failures)} Quellenfehler")

if __name__=='__main__':main()
