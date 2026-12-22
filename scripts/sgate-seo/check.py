"""Daily, unprivileged checks. Never treat access logs as index evidence."""
import base64
import datetime as dt
import json
import os
from pathlib import Path
import re
import time
from urllib import request, parse, robotparser, error
import xml.etree.ElementTree as ET

SITE = 'https://sgate.cc/'
MAP = SITE + 'sitemap.xml'
PATHS = ['/', '/index.en.html', '/docs.html', '/docs.en.html', '/about.html', '/about.en.html']
STATE = Path(os.environ['STATE_DIRECTORY'])


def fetch(url):
    with request.urlopen(url, timeout=12) as r:
        if r.url != url or r.status != 200:
            raise ValueError('unexpected redirect or status')
        return r.headers, r.read(2000000).decode()


def public_check(path):
    head, text = fetch(SITE[:-1] + path)
    if path == '/sitemap.xml':
        root = ET.fromstring(text)
        ns = '{http://www.sitemaps.org/schemas/sitemap/0.9}'
        urls = [el.findtext(ns+'loc') for el in root.findall(ns+'url')]
        if root.tag != ns+'urlset' or sorted(urls) != sorted(SITE[:-1]+p for p in PATHS):
            raise ValueError('unexpected sitemap URL set')
    elif path == '/robots.txt':
        rules = robotparser.RobotFileParser()
        rules.parse(text.splitlines())
        if MAP not in (rules.site_maps() or []) or not all(
            rules.can_fetch(agent, SITE[:-1]+p) for agent in ['Googlebot','Baiduspider']
            for p in PATHS+['/sitemap.xml']):
            raise ValueError('robots rules or sitemap declaration')
    elif ('noindex' in (head.get('X-Robots-Tag','') + text).lower()
          or f'rel="canonical" href="{SITE[:-1]+path}"' not in text):
        raise ValueError('check indexing directives or canonical')
    return 200


def google():
    from cryptography.hazmat.primitives import serialization, hashes
    from cryptography.hazmat.primitives.asymmetric import padding
    def enc(data):
        return base64.urlsafe_b64encode(data).rstrip(b'=')
    now = int(time.time())
    endpoint = 'https://oauth2.googleapis.com/token'
    claims = dict(iss='sitemap-reader@sgate-cc-search-monitor.iam.gserviceaccount.com',
                  scope='https://www.googleapis.com/auth/webmasters.readonly',
                  aud=endpoint, iat=now, exp=now+600)
    key = serialization.load_pem_private_key(
        (Path(os.environ['CREDENTIALS_DIRECTORY'])/'reader.key').read_bytes(), None)
    payload = enc(b'{"alg":"RS256","typ":"JWT"}') + b'.' + enc(json.dumps(claims).encode())
    jwt = payload+b'.'+enc(key.sign(payload, padding.PKCS1v15(), hashes.SHA256()))
    data = parse.urlencode(dict(grant_type='urn:ietf:params:oauth:grant-type:jwt-bearer',
                                assertion=jwt)).encode()
    with request.urlopen(endpoint, data, timeout=15) as res:
        token = json.load(res)['access_token']
    url = ('https://www.googleapis.com/webmasters/v3/sites/' + parse.quote(SITE,safe='')
           + '/sitemaps/' + parse.quote(MAP,safe=''))
    query = request.Request(url, headers={'Authorization':'Bearer '+token})
    with request.urlopen(query,timeout=15) as res:
        item = json.load(res)
    return {k:item.get(k) for k in ('path','lastSubmitted','lastDownloaded','isPending',
                                    'errors','warnings','type','contents')}


def recent_logs():
    # Shared virtual-host log. Keep aggregate hints only, never proof of indexing.
    hits = {}
    with open('/opt/soft/nginx/logs/access.log','rb') as log:
        log.seek(max(0,os.fstat(log.fileno()).st_size-32000000))
        for line in log:
            if not any(tag in line for tag in (b'Googlebot',b'Baiduspider',b'Google-InspectionTool')):
                continue
            match = re.search(rb'\[([^]]+)\] "GET ([^ ]+) HTTP/[^"]+" (\d+) \S+ "[^"]*" "[^"]*?(Googlebot|Baiduspider|Google-InspectionTool)',line)
            if match:
                stamp,path,status,agent = [s.decode(errors='replace') for s in match.groups()]
                if path in PATHS+['/sitemap.xml','/robots.txt']:
                    hits[agent+' '+path] = [stamp,status]
    return hits


def check(fn,*args):
    try:
        return fn(*args)
    except error.HTTPError as ex:
        if ex.code==403 and parse.urlsplit(ex.url).hostname=='www.googleapis.com':
            try:
                info=json.load(ex)['error']
                return {'error':403,'reason':info['errors'][0]['reason'],
                        'detail':info['message'][:240]}
            except (KeyError,IndexError,TypeError,ValueError):
                pass
        return {'error':ex.code,'host':parse.urlsplit(ex.url).hostname}
    except Exception as ex:
        return {'error':type(ex).__name__, 'detail':str(ex)[:125] if isinstance(ex,ValueError) else ''}


URLS = [SITE[:-1]+p for p in PATHS]


def search(url, key):
    body = dict(messages=[dict(role='user',content=url)],
                search_source='baidu_search_v2',edition='standard',
                resource_type_filter=[dict(type='web',top_k=20)],
                search_filter=dict(match=dict(site=['sgate.cc'])))
    req = request.Request('https://qianfan.baidubce.com/v2/ai_search/web_search',
                          json.dumps(body).encode(),
                          {'Content-Type':'application/json','Authorization':'Bearer '+key})
    class NoRedirect(request.HTTPRedirectHandler):
        def redirect_request(self,*args):
            return None
    with request.build_opener(NoRedirect).open(req,timeout=8) as res:
        data = json.load(res)
    if not isinstance(data,dict) or 'error' in data or not isinstance(data.get('references'),list):
        raise ValueError('Baidu search response unavailable')
    return [r.get('url') for r in data['references'] if isinstance(r,dict)
            and r.get('type','web')=='web' and isinstance(r.get('url'),str)]


def baidu(today):
    # Require a dedicated free allocation. Reserve each attempt before network I/O.
    cred = Path(os.environ['CREDENTIALS_DIRECTORY'])/'baidu-free.key'
    if not cred.exists():
        return {'status':'free_search_not_configured','matches':[]}
    cache = STATE/'baidu-search.json'
    date = today.date().isoformat()
    info = json.loads(cache.read_text()) if cache.exists() else {}
    if info.get('date') != date:
        info = dict(date=date, attempts=[],matches=[])
    def save():
        tmp = STATE/'baidu-search.tmp'
        tmp.write_text(json.dumps(info))
        tmp.replace(cache)
    last_call = None
    for url in URLS:
        if len(info['attempts']) >= 6:
            break
        if url in info['attempts'] or url in info['matches']:
            continue
        if last_call is not None:
            time.sleep(max(0,0.5-(time.monotonic()-last_call)))
        info['attempts'].append(url)
        save()
        last_call = time.monotonic()
        results = check(search,url,cred.read_text().strip())
        if not isinstance(results,list):
            info['status'] = 'request_failed'
            info['error'] = results.get('error','unexpected response')
            save()
            return info
        info['matches'] = sorted(set(info['matches']) | (set(URLS) & set(results)))
        info['status'] = 'checked'
        info.pop('error',None)
        save()
    return info


def finished(report):
    g = report['google']
    return bool(g.get('path') == MAP and g.get('lastDownloaded')
                and g.get('isPending') is False and str(g.get('errors'))=='0'
                and g.get('type')=='sitemap'
                and report['baidu_search'].get('status')=='checked'
                and set(report['baidu_search']['matches'])==set(URLS)
                and all(report['public'].get(p)==200 for p in PATHS+['/sitemap.xml','/robots.txt']))


def main():
    today = dt.datetime.now(dt.timezone(dt.timedelta(hours=8)))
    report = dict(time=today.isoformat(), public={p:check(public_check,p)
                  for p in PATHS+['/robots.txt','/sitemap.xml']}, google=check(google),
                  unverified_shared_log=check(recent_logs), baidu_submission='unknown')
    report['baidu_search'] = check(baidu,today)
    matches = report['baidu_search'].get('matches',[])
    report['baidu'] = {url:'exact_search_hit' if url in matches else 'unknown' for url in URLS}
    report['complete'] = finished(report)
    report['baidu_query_status'] = report['baidu_search'].get('status','error')
    output = json.dumps(report,ensure_ascii=False,indent=2)
    for dest in ['latest.json',today.date().isoformat()+'.json']:
        tmp = STATE/(dest+'.tmp')
        tmp.write_text(output)
        tmp.replace(STATE/dest)
    print(output)
    if report['complete']:
        (STATE/'complete').touch()


if __name__=='__main__':
    main()
