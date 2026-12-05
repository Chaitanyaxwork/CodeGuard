import sample from './demo-fixture.json';
const list=document.getElementById('demo-list');
const detail=document.getElementById('demo-detail');
const filter=document.getElementById('demo-severity');
const summary=document.getElementById('demo-summary');
let selected=null;
function element(tag,text,className){const el=document.createElement(tag);el.textContent=text??'';if(className)el.className=className;return el}
function show(f){
 selected=f;detail.replaceChildren();
 detail.append(element('span',f.severity,'severity'),element('h3',f.title),element('p',`${f.file_path}:${f.start_line} · Static rule · ${f.rule_id??'rule-based finding'}`));
 const pre=element('pre','');pre.append(element('code',f.code_excerpt||'See the location and recommendation below.'));detail.append(pre);
 for(const [heading,value] of [['Explanation',f.explanation],['Impact',f.impact],['Recommendation',f.recommendation]])if(value)detail.append(element('h4',heading),element('p',value));
 detail.append(element('p','Pattern finding, not proof of exploitability. This demo cannot modify files.','subtle'));
 for(const button of list.querySelectorAll('button'))button.setAttribute('aria-pressed',String(button.dataset.title===f.title));
}
function render(){
 const findings=sample.findings.filter(f=>filter.value==='all'||f.severity===filter.value);
 summary.textContent=`${sample.files} sample file · ${findings.length} of ${sample.findings.length} recorded findings · Static analysis`;
 list.replaceChildren();
 for(const f of findings){const b=element('button','');b.type='button';b.dataset.title=f.title;b.append(element('span',f.severity,'severity'),element('strong',f.title),element('small',`${f.file_path}:${f.start_line}`));b.addEventListener('click',()=>show(f));list.append(b)}
 if(findings.length)show(findings.includes(selected)?selected:findings[0]);else detail.replaceChildren(element('p','No recorded findings match this filter.'));
}
filter.addEventListener('change',render);
document.getElementById('demo-provenance').textContent=`${sample.provenance} CodeGuard ${sample.version} · Recorded ${sample.recorded}.`;
render();
