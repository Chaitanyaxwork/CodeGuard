import {scanFiles} from './scanner-core.mjs';
const el=id=>document.getElementById(id);
let selection=[], report=null, busy=false, stopped=false;
const node=(tag,text)=>{const n=document.createElement(tag);n.textContent=text;return n;};
function controls(){for(const id of ['scan-files','scan-folder','scan-sample','scan-clear'])el(id).disabled=busy;el('scan-start').disabled=busy||!selection.length;el('scan-cancel').disabled=!busy;el('scan-export').disabled=busy||!report;}
function select(event){selection=Array.from(event.target.files);report=null;el('scan-results').replaceChildren();el('scan-skipped').textContent='No scan yet.';el('scan-progress').value=0;el('scan-status').textContent=`${selection.length} files selected. Click Scan selected files to read them locally.`;controls();}
for(const id of ['scan-files','scan-folder'])el(id).addEventListener('change',select);
if(!('webkitdirectory' in el('scan-folder')))el('folder-control').hidden=true;
function render(){
 const container=el('scan-results');container.replaceChildren();if(!report)return;
 const rows=report.findings.filter(f=>el('scan-severity').value==='all'||f.severity===el('scan-severity').value);
 container.append(node('p',`${rows.length} of ${report.findings.length} findings shown.`));
 if(!rows.length)container.append(node('p','No matching findings. This does not establish that the code is safe; review coverage and skipped files.'));
 // Bound DOM size without dropping exported findings.
 for(const f of rows.slice(0,200)){const card=node('article','');card.className='scan-finding';const badge=node('span',f.severity);badge.className='severity';card.append(badge,node('h3',f.title),node('code',`${f.file}:${f.line} · ${f.rule} · ${f.language}`),node('p',f.recommendation));container.append(card);}
 if(rows.length>200)container.append(node('p','Showing the first 200 matches. Download JSON for every finding.'));
 el('scan-skipped').replaceChildren();
 for(const item of report.skipped)el('scan-skipped').append(node('p',`${item.file}: ${item.reason}`));
 for(const warning of report.warnings)el('scan-skipped').append(node('p',warning));
 if(!report.skipped.length&&!report.warnings.length)el('scan-skipped').textContent='No files skipped and no scan limits reached.';
}
async function run(files){busy=true;stopped=false;report=null;render();controls();el('scan-progress').max=Math.max(files.length,1);el('scan-progress').value=0;el('scan-status').textContent='Reading selected files locally…';
 try{report=await scanFiles(files,{cancelled:()=>stopped,onProgress:n=>{el('scan-progress').value=n;el('scan-status').textContent=`Processed ${n} of ${files.length} files locally…`;}});el('scan-status').textContent=`${report.cancelled?'Cancelled — partial results':'Scan finished'}: ${report.scanned} scanned, ${report.skipped.length} skipped, ${report.findings.length} findings.${report.warnings.length?' Analysis limits reached; see details.':''}`;render();}
 catch(error){el('scan-status').textContent=error.message;}
 finally{busy=false;controls();}
}
el('scan-start').addEventListener('click',()=>run(selection));
el('scan-sample').addEventListener('click',()=>run([new File(['import subprocess\ndef calculate(value):\n    return eval(value)\nsubprocess.run(command, shell=True)\n'], 'example.py',{type:'text/plain'})]));
el('scan-cancel').addEventListener('click',()=>{stopped=true;el('scan-status').textContent='Cancelling after the current file read…';});
el('scan-clear').addEventListener('click',()=>{selection=[];report=null;for(const id of ['scan-files','scan-folder'])el(id).value='';el('scan-results').replaceChildren();el('scan-skipped').textContent='No scan yet.';el('scan-progress').value=0;el('scan-status').textContent='Files and results cleared.';controls();});
el('scan-severity').addEventListener('change',render);
el('scan-export').addEventListener('click',()=>{if(!report)return;const url=URL.createObjectURL(new Blob([JSON.stringify(report,null,2)],{type:'application/json'}));const link=node('a','');link.href=url;link.download='codeguard-browser-report.json';document.body.append(link);link.click();link.remove();setTimeout(()=>URL.revokeObjectURL(url),1000);});
