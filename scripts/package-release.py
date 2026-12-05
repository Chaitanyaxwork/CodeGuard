"""Create a sanitized source release, refusing to overwrite existing destinations.
Usage: python scripts/package-release.py /absolute/output/directory
"""
from pathlib import Path
import argparse, hashlib, shutil, tempfile, zipfile
parser=argparse.ArgumentParser();parser.add_argument('output',type=Path);args=parser.parse_args()
root=Path(__file__).resolve().parents[1];out=args.output.expanduser().resolve()
name='CodeGuard-Public-Ready';folder=out/name;archive=out/(name+'.zip')
if folder.exists() or archive.exists():raise SystemExit('Refusing to overwrite an existing release directory or ZIP.')
blocked={'.venv','node_modules','.qa','sample-project','__pycache__','.pytest_cache','.mypy_cache','.ruff_cache','.git','.pnpm-store','.vite','__MACOSX'}
def permitted(p):
 r=p.relative_to(root)
 return not(any(x in blocked or x.endswith('.egg-info') for x in r.parts) or r.parts[:2] in [('backend','build'),('backend','dist')] or p.name=='.DS_Store' or p.name.startswith('.env') or p.suffix in {'.pyc','.pyo','.log','.db','.sqlite','.sqlite3','.zip','.whl','.pem','.key','.gguf','.tsbuildinfo'})
files=sorted(p for p in root.rglob('*') if p.is_file() and permitted(p))
required=['INSTALLATION-README.md','docs/BROWSER_MODE.md','frontend/dist/marketing/scan/index.html','README.md','backend/pyproject.toml','backend/src/codeguard/api/app.py','frontend/pnpm-lock.yaml','frontend/dashboard/src/App.tsx','frontend/brand/codeguard-mark.svg','frontend/dist/dashboard/index.html','frontend/dist/marketing/index.html','frontend/dist/marketing/downloads/index.html','frontend/dist/marketing/_headers','frontend/dist/marketing/404.html','docs/PUBLIC_DEPLOYMENT.md','docs/MULTI_USER_ARCHITECTURE.md','docs/BRAND_GUIDELINES.md','docs/RELEASE_CHECKLIST.md','docs/VALIDATION.md']
for rel in required:
 if root/rel not in files:raise SystemExit('Missing release file: '+rel)
for p in files:
 if p.is_symlink():raise SystemExit('Refusing symlink: '+str(p.relative_to(root)))
 # The original security tests intentionally contain fake PEM headers for redaction assertions.
 if p.relative_to(root).as_posix()!='backend/tests/test_security.py' and any(s in p.read_bytes() for s in [b'-----BEGIN '+b'PRIVATE KEY-----',b'-----BEGIN RSA '+b'PRIVATE KEY-----']):raise SystemExit('Review unexpected key material: '+str(p.relative_to(root)))
out.mkdir(parents=True,exist_ok=True)
for p in files:
 dest=folder/p.relative_to(root);dest.parent.mkdir(parents=True,exist_ok=True);shutil.copy2(p,dest)
with zipfile.ZipFile(archive,'x',zipfile.ZIP_DEFLATED,compresslevel=9) as z:
 for p in files:z.write(folder/p.relative_to(root),str(Path(name)/p.relative_to(root)))
with tempfile.TemporaryDirectory(prefix='codeguard-extract-') as tmp,zipfile.ZipFile(archive) as z:
 if z.testzip() is not None:raise RuntimeError('ZIP CRC failure')
 z.extractall(tmp)
 for p in files:
  if (Path(tmp)/name/p.relative_to(root)).read_bytes()!=p.read_bytes():raise RuntimeError('Extraction mismatch')
digest=hashlib.sha256(archive.read_bytes()).hexdigest()
(out/(name+'.zip.sha256')).write_text(f'{digest}  {archive.name}\n')
(out/(name+'-manifest.txt')).write_text('\n'.join(f'{hashlib.sha256(p.read_bytes()).hexdigest()}  {p.relative_to(root)}' for p in files)+'\n')
print(f'{archive}\n{archive.stat().st_size} bytes; {len(files)} files\nSHA-256 {digest}\nAll files extracted and compared successfully.')
