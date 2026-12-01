"""Checkpointed, budgeted NVD historical scanning with resumable cursor.

Advances only after a successfully retrieved and validated NVD response. The
checkpoint is published alongside the CVE dataset in the same Git commit.
"""
import hashlib
import json
from pathlib import Path
from radar_archive import atomic_write


def run(terms, pages_per_term, results_per_page, budget, fetch, parse_item, accepts,
        *, path='historical_progress.json'):
    path=Path(path)
    settings={'terms':list(terms),'pagesPerTerm':pages_per_term,'perPage':results_per_page}
    identity=hashlib.sha256(json.dumps(settings,ensure_ascii=False,sort_keys=True).encode()).hexdigest()
    prior={}
    if path.exists():
        prior=json.loads(path.read_text(encoding='utf-8'))
        if not isinstance(prior,dict):
            raise ValueError('Historischer Fortschritt ungueltig')
    if prior.get('fingerprint') != identity:
        prior={'version':1,'fingerprint':identity,'cursor':0,'rows':[], 'completedCycles':0}
    cursor=int(prior['cursor'])
    rows={row['id']:row for row in prior['rows'] if isinstance(row,dict) and row.get('id')}
    total_positions=len(terms)*pages_per_term
    requests=failures=0
    while requests < budget and terms and total_positions:
        index=cursor % total_positions
        term=terms[index // pages_per_term]
        page_no=index % pages_per_term
        from urllib.parse import urlencode
        url='https://services.nvd.nist.gov/rest/json/cves/2.0?'+urlencode({
            'keywordSearch':term,'resultsPerPage':results_per_page,
            'startIndex':page_no*results_per_page})
        requests+=1
        try:
            response=fetch(url)
            if not isinstance(response,dict) or not isinstance(response.get('vulnerabilities'),list):
                raise ValueError('Ungueltige NVD-Antwort')
            total=response.get('totalResults')
            if not isinstance(total,int) or total<0:
                raise ValueError('NVD-Gesamtzahl fehlt')
            for record in response['vulnerabilities']:
                cve=record.get('cve',{})
                if not isinstance(cve,dict) or not cve.get('id') or cve.get('vulnStatus')=='Rejected':
                    continue
                item=parse_item(cve)
                if accepts(item):
                    rows[item['id']]=item
            # Skip remaining pages when this keyword has fewer results.
            pages_left=pages_per_term-page_no
            actual_pages=max(1,(total+results_per_page-1)//results_per_page)
            advance=pages_left if page_no+1 >= actual_pages else 1
            cursor=(cursor+advance)%total_positions
            if cursor==0:
                prior['completedCycles']=prior.get('completedCycles',0)+1
        except Exception as exc:
            failures+=1
            print('WARN: Historischer NVD-Checkpoint nicht weitergestellt:',type(exc).__name__,str(exc)[:90])
            break
    result={'version':1,'fingerprint':identity,'cursor':cursor,'rows':list(rows.values()),
            'completedCycles':prior.get('completedCycles',0)}
    # Do not persist a corrupted/failed page cursor. A successful earlier page
    # in the same run is retained, and failed page will be retried next time.
    atomic_write(path,result)
    return list(rows.values()),{'requests':requests,'failures':failures,
        'deferred':max(0,total_positions-requests),'cursor':cursor,
        'completedCycles':result['completedCycles'],'positions':total_positions}
