"""Real HTTP static scan + SSE + filters + report smoke check against an isolated running API.
Usage: python scripts/smoke-http.py /absolute/authorized/test-project [http://127.0.0.1:8765]
Never applies patches or uses AI; use disposable projects and a private test data-dir.
"""
import json, sys, urllib.request
from urllib.parse import urlparse
root=sys.argv[1]; origin=sys.argv[2] if len(sys.argv)>2 else 'http://127.0.0.1:8765'
assert urlparse(origin).hostname in ('127.0.0.1','localhost','::1')
opener=urllib.request.build_opener(urllib.request.ProxyHandler({}))
def req(path, data=None, method='GET', headers=None):
    h={'Origin':origin, **(headers or {})}
    if data is not None: h['Content-Type']='application/json'
    return opener.open(urllib.request.Request(origin+'/api/v1'+path, data=json.dumps(data).encode() if data is not None else None,method=method,headers=h), timeout=30)
assert json.load(req('/health'))['ready']
with opener.open(origin) as r: assert b'<div id="root">' in r.read()
token=json.load(req('/session/bootstrap',method='POST',headers={'X-CodeGuard-Client':'codeguard-smoke'}))
auth={token['header']:token['token']}
scan=json.load(req('/scans',{'target_path':root,'ai_enabled':False},'POST',auth));sid=scan['scan_id']
with req('/scans/'+sid+'/events') as r:
    stream=r.read().decode(); assert 'event: scan.completed' in stream
s=json.load(req('/scans/'+sid));assert s['status']=='completed'
p=json.load(req('/scans/'+sid+'/findings?language=python&sort=confidence&page_size=1'));assert p['total']>0
finding=json.load(req('/findings/'+p['items'][0]['id']));assert finding['context']['lines']
reports={}
for fmt in ('json','markdown','sarif'):
    with req('/scans/'+sid+'/report?format='+fmt) as r:
        body=r.read();assert body;assert 'attachment' in r.headers['Content-Disposition'];reports[fmt]=len(body)
print(json.dumps({'status':s['status'],'files':s['files_scanned'],'findings':s['findings_count'],'SSE':'completed','context':finding['context']['source'],'report_bytes':reports,'AI':'not requested'},indent=2))
