"""Loopback-only preview of the public build with static-host headers (no cloud deployment)."""
from http.server import SimpleHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from functools import partial
import argparse
parser=argparse.ArgumentParser();parser.add_argument('--port',type=int,default=4174);args=parser.parse_args()
root=Path(__file__).resolve().parents[1]/'frontend/dist/marketing'
assert (root/'index.html').is_file(), 'Build marketing first'
headers=[]
for line in (root/'_headers').read_text().splitlines():
 if line.startswith('  ') and ': ' in line:
  key,value=line.strip().split(': ',1)
  if key=='Strict-Transport-Security':continue # HTTPS only, no global localhost HSTS
  value=value.replace('; upgrade-insecure-requests','')
  headers.append((key,value))
class Handler(SimpleHTTPRequestHandler):
 def end_headers(self):
  for k,v in headers:self.send_header(k,v)
  super().end_headers()
 def list_directory(self,path):self.send_error(404);return None
 def send_error(self,code,message=None,explain=None):
  if code==404:
   content=(root/'404.html').read_bytes();self.send_response(404);self.send_header('Content-Type','text/html; charset=utf-8');self.send_header('Content-Length',str(len(content)));self.end_headers();
   if self.command!='HEAD':self.wfile.write(content)
  else:super().send_error(code,message,explain)
print(f'Public static preview on http://127.0.0.1:{args.port}',flush=True)
ThreadingHTTPServer(('127.0.0.1',args.port),partial(Handler,directory=str(root))).serve_forever()
