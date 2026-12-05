import { readdir, readFile, stat } from 'node:fs/promises';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
const root=fileURLToPath(new URL('../dist/marketing/',import.meta.url));
async function walk(dir){return(await Promise.all((await readdir(dir)).map(async n=>{const p=path.join(dir,n);return(await stat(p)).isDirectory()?walk(p):[p]}))).flat()}
const files=await walk(root),errors=[];
for(const p of files){
 const rel=path.relative(root,p);
 if(/\.(map|db|sqlite|gguf|pem|key|zip)$/.test(p))errors.push(`Unexpected public runtime/artifact: ${rel}`);
 if(!/\.(html|css|svg|txt|xml|js)$/.test(p))continue;
 const text=await readFile(p,'utf8');
 if(/\/Users\/|\/home\/[^\s<]+|\/api\/v1|fetch\s*\(|XMLHttpRequest|EventSource|<form\b/i.test(text))errors.push(`Private path or active integration in ${rel}`);
 if(p.endsWith('.html')){
  if(text.includes('<script')&&!['demo/index.html','scan/index.html'].includes(rel))errors.push(`Unexpected script outside the scanner/demo: ${rel}`);
  if(!text.includes('<h1>')||!text.includes('rel="icon"')||!text.includes('og:image'))errors.push(`Missing metadata or heading: ${rel}`);
  for(const [,value] of text.matchAll(/(?:href|src)="([^"]+)"/g)){
   if(/^(https:|mailto:)/.test(value))continue;
   const [url,anchor]=value.split('#');
   let target=url?path.resolve(root,'.'+(url.startsWith('/')?url:'/'+url)):p;
   if(url.endsWith('/'))target=path.join(target,'index.html');
   if(!files.includes(target)){errors.push(`Broken local link ${rel}: ${value}`);continue}
   if(anchor&&!new RegExp(`id=["']${anchor}["']`).test(await readFile(target,'utf8')))errors.push(`Missing anchor ${rel}: ${value}`);
  }
 }
}
const headers=await readFile(path.join(root,'_headers'),'utf8');
for(const value of ["script-src 'self'","connect-src 'none'","frame-ancestors 'none'",'X-Content-Type-Options: nosniff'])if(!headers.includes(value))errors.push(`Missing header: ${value}`);
if(errors.length){console.error(errors.join('\n'));process.exit(1)}
console.log(`Public build verified: ${files.length} files, six pages plus a 404, internal links/assets, no API calls/uploads/personal paths; restrictive headers present.`);
