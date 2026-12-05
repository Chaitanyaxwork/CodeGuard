import test from 'node:test';
import assert from 'node:assert/strict';
import { mkdtemp, cp, mkdir, readFile, writeFile, rm, access } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import path from 'node:path';
import { spawnSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';
const source=fileURLToPath(new URL('../',import.meta.url));
async function withProject(run){
 const tmp=await mkdtemp(path.join(tmpdir(),'cg-public-config-'));
 try{
  for(const item of ['brand','marketing/templates','scripts/prepare-site.mjs','release.config.json']){await mkdir(path.dirname(path.join(tmp,item)),{recursive:true});await cp(path.join(source,item),path.join(tmp,item),{recursive:true})}
  const config=JSON.parse(await readFile(path.join(tmp,'release.config.json'),'utf8'));
  const build=async changes=>{await writeFile(path.join(tmp,'release.config.json'),JSON.stringify({...config,...changes}));const env={...process.env};for(const k of Object.keys(env))if(k.startsWith('CODEGUARD_'))delete env[k];return spawnSync(process.execPath,['scripts/prepare-site.mjs'],{cwd:tmp,encoding:'utf8',env})};
  await run(tmp,build);
 }finally{await rm(tmp,{recursive:true,force:true})}
}
test('unconfigured release emits no fake links, dates, domain or sitemap',()=>withProject(async(tmp,build)=>{
 assert.equal((await build({})).status,0);const page=await readFile(path.join(tmp,'marketing/downloads/index.html'),'utf8');assert.match(page,/Public download coming soon/);assert.match(page,/Not yet published/);assert.doesNotMatch(page,/rel="canonical"|Download source ·|<script/);await assert.rejects(access(path.join(tmp,'marketing/public/sitemap.xml')));
}));
test('configured release generates verified metadata and real configuration links',()=>withProject(async(tmp,build)=>{
 assert.equal((await build({siteUrl:'https://example.com',sourceArchiveUrl:'https://example.com/release.zip',sourceArchiveSha256:'a'.repeat(64),releaseDate:'2026-12-04'})).status,0);const page=await readFile(path.join(tmp,'marketing/downloads/index.html'),'utf8');assert.match(page,/href="https:\/\/example.com\/release.zip"/);assert.match(page,/content="https:\/\/example.com\/brand\/codeguard-og-image.png"/);const sitemap=await readFile(path.join(tmp,'marketing/public/sitemap.xml'),'utf8');assert.match(sitemap,/https:\/\/example.com\/downloads\//);assert.doesNotMatch(sitemap,/404/);
}));
test('rejects unsafe or incomplete public release configuration',()=>withProject(async(tmp,build)=>{
 for(const config of [{siteUrl:'http://example.com'},{siteUrl:'https://localhost'},{siteUrl:'https://example.com/subpath'},{sourceArchiveUrl:'https://example.com/release.zip'},{releaseDate:'2026-02-30'}])assert.notEqual((await build(config)).status,0);
}));
