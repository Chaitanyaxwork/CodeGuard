// Deliberately bounded, line-based heuristics, not the Python analyzer or a parser.
export const LIMITS = {fileBytes: 1024 * 1024, totalBytes: 20 * 1024 * 1024, files: 1000, findings: 2000, lineChars: 10000};
const extensions = {py:'Python',js:'JavaScript',jsx:'JavaScript',mjs:'JavaScript',cjs:'JavaScript',ts:'TypeScript',tsx:'TypeScript',c:'C',h:'C',cpp:'C++',hpp:'C++',java:'Java',php:'PHP',rb:'Ruby',go:'Go',rs:'Rust'};
const excluded = new Set(['node_modules','.git','.venv','venv','vendor','dist','build','__pycache__']);
export function language(path) { return extensions[path.split('.').pop().toLowerCase()] || null; }
export function skipReason(file) {
 const path = file.webkitRelativePath || file.name;
 if(path.split(/[\\/]/).some(p=>excluded.has(p))) return 'Dependency, generated, or hidden runtime directory';
 if(!language(path)) return 'Unsupported extension (archives must be extracted first)';
 if(file.size > LIMITS.fileBytes) return 'Larger than 1 MiB';
 return null;
}
const rules = [
 ['CG-B001','HIGH','Dynamic code execution', ['Python','JavaScript','TypeScript','PHP','Ruby'], /\b(?:eval|exec)\s*\(/, 'Avoid evaluating input as code. Use a parser or an explicit dispatch table.'],
 ['CG-B002','HIGH','Shell execution enabled', ['Python'], /\bshell\s*=\s*True\b/, 'Use an argument array with shell=False; validate arguments.'],
 ['CG-B003','HIGH','HTML injection sink', ['JavaScript','TypeScript'], /(?:\.innerHTML\s*=|\.outerHTML\s*=|\bdocument\.write\s*\(|dangerouslySetInnerHTML\s*=)/, 'Prefer textContent. If HTML is required, sanitize untrusted content with a maintained sanitizer.'],
 ['CG-B004','MEDIUM','Weak hash algorithm', ['Python','JavaScript','TypeScript','PHP','Go'], /(?:\b(?:hashlib\.)?(?:md5|sha1)\s*\(|createHash\s*\(\s*['"](?:md5|sha1)['"]|\b(?:md5|sha1)\.New\s*\()/, 'Review the use. Use a modern hash for integrity and a password-specific hash for passwords.'],
 ['CG-B005','HIGH','TLS certificate verification disabled', ['Python','JavaScript','TypeScript'], /(?:\bverify\s*=\s*False\b|\brejectUnauthorized\s*:\s*false\b)/, 'Enable certificate verification and configure the appropriate trust roots.'],
 ['CG-B006','HIGH','Unsafe C buffer operation', ['C','C++'], /\b(?:gets|strcpy|strcat|sprintf)\s*\(/, 'Use size-bounded operations and check capacity and return values.'],
 ['CG-B007','HIGH','Possible hardcoded credential', null, /\b(?:password|passwd|api_key|apiKey|secret|access_token)\s*[:=]\s*['"][^'"\r\n]{4,}['"]/, 'Remove credentials from source, load them securely at runtime, and rotate real exposed credentials.'],
 ['CG-B008','HIGH','Unsafe deserialization', ['Python'], /\b(?:pickle\.loads?|yaml\.load)\s*\(/, 'Never deserialize untrusted pickle data. Use safe_load for YAML and validate the resulting structure.'],
 ['CG-B009','MEDIUM','Dynamic SQL construction', ['Python','JavaScript','TypeScript','PHP','Java'], /(?:\bexecute\s*\(\s*f['"]|\b(?:SELECT|INSERT|UPDATE|DELETE)\b.{0,250}(?:\$\{|['"]\s*\+|%s))/, 'Use parameterized queries. Review whether this is already safe parameter binding.'],
 ['CG-B010','HIGH','Private key marker', null, /-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----/, 'Remove private keys from source and rotate any real exposed key.'],
 ['CG-B011','MEDIUM','Shell command API', ['Python','JavaScript','TypeScript','PHP','Ruby','Java'], /(?:\bos\.system\s*\(|\bchild_process\.exec\s*\(|\bRuntime\.getRuntime\(\)\.exec\s*\()/, 'Avoid passing untrusted strings to command execution. Use explicit arguments and allowlists.']
];
export const RULE_COUNT = rules.length;
export function analyzeText(path, source, maxFindings=LIMITS.findings) {
 const lang=language(path); const findings=[]; let longLines=0;
 if(!lang) return {findings,longLines};
 for(const [index,raw] of source.split(/\r\n|\n|\r/).entries()) {
  if(raw.length>LIMITS.lineChars) {longLines++;continue;}
  const line=raw.trimStart();
  if(/^(?:#|\/\/|\/\*|\*)/.test(line)) continue;
  for(const [id,severity,title,languages,pattern,recommendation] of rules) {
   if((!languages||languages.includes(lang)) && pattern.test(line)) {
    if(findings.length>=maxFindings) return {findings,longLines,truncated:true};
    findings.push({rule:id,severity,title,file:path,line:index+1,language:lang,recommendation});
   }
  }
 }
 return {findings,longLines,truncated:false};
}
export async function scanFiles(files, {onProgress=()=>{}, cancelled=()=>false, yieldControl=()=>new Promise(r=>setTimeout(r,0))}={}) {
 const report={engine:'CodeGuard Browser Rules 1',rules:RULE_COUNT,selected:files.length,scanned:0,bytes:0,findings:[],skipped:[],warnings:[],cancelled:false};
 if(files.length>LIMITS.files) throw new Error('Select at most 1,000 files. Choose a smaller source folder.');
 for(const file of files) {
  if(cancelled()) {report.cancelled=true;break;}
  const path=file.webkitRelativePath||file.name; let reason=skipReason(file);
  if(!reason && report.bytes+file.size>LIMITS.totalBytes) reason='20 MiB total read limit reached';
  if(!reason && report.findings.length>=LIMITS.findings) reason='2,000 finding limit reached';
  if(reason) report.skipped.push({file:path,reason});
  else {
   report.bytes+=file.size;
   try {
    const source=await file.text();
    if(cancelled()) {report.cancelled=true;break;}
    if(source.includes('\0')) report.skipped.push({file:path,reason:'Binary content'});
    else {
     const result=analyzeText(path,source,LIMITS.findings-report.findings.length);
     report.scanned++;report.findings.push(...result.findings);
     if(result.longLines)report.warnings.push(`${path}: ${result.longLines} lines over 10,000 characters were not analyzed.`);
     if(result.truncated)report.warnings.push(`${path}: finding limit reached; analysis is partial.`);
    }
   } catch { report.skipped.push({file:path,reason:'Could not read this file'}); }
  }
  onProgress(report.scanned+report.skipped.length,files.length);await yieldControl();
 }
 return report;
}
