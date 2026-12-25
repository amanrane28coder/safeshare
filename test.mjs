import { scan, classifyToken, verhoeffValid, luhnValid, aiWouldLearn,
  exportGitHub, exportDiscord, exportEnvExample, SAMPLE_MESSY, SAMPLE_CLEAN } from './safeshare.mjs';
import { readFileSync, writeFileSync, mkdtempSync } from 'node:fs';
import { execFileSync } from 'node:child_process';
import { tmpdir } from 'node:os'; import { join } from 'node:path';

let pass=0, fail=0;
const ok=(name,cond)=>{ cond?pass++:(fail++,console.log('FAIL:',name)); };
const has=(r,t)=>r.findings.some(f=>f.type===t);

// Detectors fire
const cases=[
 ['openai_key','key sk-proj-FAKEFAKEFAKE1234567890abcdefghij'],
 ['stripe_key','sk_live_FAKEFAKEFAKE1234567890'],
 ['github_token','ghp_FAKEFAKEFAKEFAKEFAKEFAKE1234567890'],
 ['aws_key','AKIAFAKEFAKEFAKE1234'],
 ['google_key','AIza'+'FAKE'.repeat(8)+'123'],
 ['slack_token','xoxb-FAKEFAKEFAKE1234'],
 ['jwt','eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.FAKEsignature123456'],
 ['bearer','Authorization: Bearer FAKEtokenFAKEtoken1234567890'],
 ['db_password','postgres://admin:FAKEpassw0rd@db.example.com:5432/prod'],
 ['private_key','-----BEGIN PRIVATE KEY-----\nFAKEFAKEFAKE\n-----END PRIVATE KEY-----'],
 ['generic_secret','MY_API_SECRET=FAKEvalue1234567890'],
 ['aadhaar','Aadhaar 2345 6789 0124'],
 ['pan','PAN ABCDE1234F'],
 ['upi','pay aman@okaxis please'],
 ['mobile_in','call +91 9876543210'],
 ['ifsc','IFSC HDFC0001234'],
 ['email','mail aman.real@gmail.com'],
 ['card','card 4111 1111 1111 1111'],
 ['internal_ip','server 192.168.1.42'],
];
for(const [t,s] of cases) ok('detects '+t, has(scan(s),t));

// Checksums
ok('verhoeff valid', verhoeffValid('234567890124'));
ok('verhoeff invalid rejected', !verhoeffValid('234567890123') && !has(scan('id 2345 6789 0123'),'aadhaar'));
ok('luhn valid', luhnValid('4111111111111111'));
ok('luhn invalid rejected', !has(scan('card 4111 1111 1111 1112'),'card'));

// False-positive discipline
const clean=scan(SAMPLE_CLEAN);
ok('clean sample score 0', clean.score===0 && clean.findings.length===0);
ok('placeholders not flagged', scan('OPENAI_API_KEY=your-api-key-here\nTOKEN=xxxxxxxxxxxx\nmail dev@example.com').findings.length===0);
ok('git sha not flagged', scan('commit 9e5619942f0a1b3c4d5e6f708192a3b4c5d6e7f8').findings.length===0);
ok('uuid not flagged', scan('request 550e8400-e29b-41d4-a716-446655440000').findings.length===0);
ok('public ip not flagged', scan('dns 8.8.8.8').findings.length===0);

// Messy sample + consistent placeholders + no full secret anywhere
const messy=scan(SAMPLE_MESSY);
ok('messy score 100 critical', messy.score===100 && messy.risk==='critical');
ok('messy >=12 findings', messy.findings.length>=12);
const aiPh=messy.findings.filter(f=>f.type==='openai_key').map(f=>f.placeholder);
ok('same value same placeholder', aiPh.length===2 && aiPh[0]===aiPh[1]);
ok('redacted re-scan clean', scan(messy.redacted).score===0 && scan(messy.redacted).findings.length===0);
ok('redacted has placeholders', messy.redacted.includes('[AI_API_KEY_1]') && messy.redacted.includes('[AADHAAR_1]'));
const secrets=['sk-proj-FAKEFAKEFAKE1234567890abcdefghij','ghp_FAKEFAKEFAKEFAKEFAKEFAKE1234567890','FAKEpassw0rd','2345 6789 0124','4111 1111 1111 1111'];
const blob=JSON.stringify(messy)+exportGitHub(messy)+exportDiscord(messy)+exportEnvExample(messy)+aiWouldLearn(messy).join(' ');
for(const s of secrets) ok('full secret absent: '+s.slice(0,8), !blob.includes(s) && !messy.redacted.includes(s));

// Confidence + why on every finding
ok('confidence+why present', messy.findings.every(f=>['certain','likely'].includes(f.confidence)&&f.why.length>5));
ok('aadhaar certain', messy.findings.find(f=>f.type==='aadhaar').confidence==='certain');
ok('pan likely', messy.findings.find(f=>f.type==='pan').confidence==='likely');

// Modes
ok('team keeps email', !has(scan('mail aman.real@gmail.com','team'),'email'));
ok('ai flags email', has(scan('mail aman.real@gmail.com','ai'),'email'));
ok('team still kills secrets', has(scan('sk-proj-FAKEFAKEFAKE1234567890abcdefghij','team'),'openai_key'));
ok('public mobile high', scan('call 9876543210','public').findings.find(f=>f.type==='mobile_in').severity==='high');

// AI panel + exports
const learn=aiWouldLearn(messy).join(' ');
ok('aiWouldLearn credentials', /credentials/i.test(learn));
ok('aiWouldLearn identity', /Aadhaar\/PAN/.test(learn));
ok('aiWouldLearn local note', /retained nothing/i.test(learn));
ok('github export table+redacted', exportGitHub(messy).includes('| Severity |') && exportGitHub(messy).includes('[AI_API_KEY_1]'));
ok('discord export <=2000', exportDiscord(messy).length<=2000);
ok('discord truncates long', exportDiscord(scan('x '.repeat(3000)+' aman.real@gmail.com')).length<=2000);
const env=exportEnvExample(messy);
ok('env example names blank', env.includes('OPENAI_API_KEY=\n') && env.includes('DATABASE_URL=\n') && !env.includes('FAKE'));

// --- ML classifier ---
ok('ml unknown-format flagged', has(scan('here is the thing Zx9Qw8Er7Ty6Ui5Op4As3Df2Gh1JkLz do not share'),'ml_secret'));
const mlF=scan('here is the thing Zx9Qw8Er7Ty6Ui5Op4As3Df2Gh1JkLz do not share').findings[0];
ok('ml explainable contributions', mlF.mlScore>=0.8 && mlF.contributions.length>=3);
ok('ml sha low', classifyToken('9e5619942f0a1b3c4d5e6f708192a3b4c5d6e7f8','commit ').score<0.5);
ok('ml uuid low', classifyToken('550e8400-e29b-41d4-a716-446655440000','request id ').score<0.5);
ok('ml example low', classifyToken('your-api-key-here','OPENAI_API_KEY=').score<0.5);
ok('ml known prefix high', classifyToken('sk-proj-FAKEFAKEFAKE1234567890abcdefghij','').score>0.9);

// Seeded synthetic held-out set: precision/recall (synthetic only)
function mulberry32(a){return()=>{a|=0;a=a+0x6D2B79F5|0;let t=Math.imul(a^a>>>15,1|a);t=t+Math.imul(t^t>>>7,61|t)^t;return((t^t>>>14)>>>0)/4294967296;}}
const rnd=mulberry32(20261225);
const pick=s=>s[Math.floor(rnd()*s.length)];
const randStr=(chars,n)=>Array.from({length:n},()=>pick(chars)).join('');
const B62='ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789';
const B64=B62+'+/';
const positives=[], negatives=[];
for(let i=0;i<200;i++){
  const kind=i%4;
  const tok= kind===0?randStr(B62,24+Math.floor(rnd()*20))
    : kind===1?randStr(B64,24+Math.floor(rnd()*16))
    : kind===2?'acme_live_'+randStr(B62,24)
    : randStr('0123456789abcdef',32);
  positives.push([tok, i%2?'api_key = ':'']);
}
const words=['user','profile','database','config','handler','service','request','response','manager','factory','builder','parser','render','update','delete','create','fetch','store','cache','queue'];
for(let i=0;i<200;i++){
  const kind=i%5;
  const tok= kind===0? Array.from({length:4},()=>{const w=pick(words);return w[0].toUpperCase()+w.slice(1);}).join('')
    : kind===1? 'src/components/'+pick(words)+'Panel.tsx'
    : kind===2? randStr('0123456789abcdef',40)
    : kind===3? [8,4,4,4,12].map(n=>randStr('0123456789abcdef',n)).join('-')
    : Array.from({length:3},()=>pick(words)).join('-')+'-guide';
  negatives.push([tok, kind===2?'commit ':'']);
}
let tp=0,fp=0,fn=0,tn=0;
for(const [t,c] of positives) classifyToken(t,c).score>=0.8?tp++:fn++;
for(const [t,c] of negatives) classifyToken(t,c).score>=0.8?fp++:tn++;
const precision=tp/(tp+fp), recall=tp/(tp+fn);
console.log(`ML synthetic held-out: precision=${precision.toFixed(3)} recall=${recall.toFixed(3)} tp=${tp} fp=${fp} fn=${fn} tn=${tn}`);
ok('ml precision >=0.85 synthetic', precision>=0.85);
ok('ml recall >=0.75 synthetic', recall>=0.75);

// CLI exit codes
const dir=mkdtempSync(join(tmpdir(),'safeshare-'));
writeFileSync(join(dir,'messy.txt'),SAMPLE_MESSY);
writeFileSync(join(dir,'clean.txt'),SAMPLE_CLEAN);
const runCli=(f,...extra)=>{ try{ return {code:0,out:execFileSync('node',['safeshare.mjs',f,...extra],{encoding:'utf8'})}; }
  catch(e){ return {code:e.status,out:e.stdout?.toString()||''}; } };
const cliMessy=runCli(join(dir,'messy.txt')), cliClean=runCli(join(dir,'clean.txt'));
ok('cli messy exit 1', cliMessy.code===1);
ok('cli clean exit 0', cliClean.code===0);
ok('cli no full secret', !cliMessy.out.includes('sk-proj-FAKEFAKEFAKE1234567890abcdefghij'));

// CLI --json: parseable summary, masked only, exit codes unchanged
const cliJson=runCli(join(dir,'messy.txt'),'--json');
let parsed=null; try{ parsed=JSON.parse(cliJson.out); }catch{}
ok('cli --json messy exit 1 + parses', cliJson.code===1 && parsed?.score===100 && parsed.findings.length>=12);
ok('cli --json fields masked only', !!parsed && parsed.findings.every(f=>f.type&&f.severity&&f.confidence&&f.masked&&!('value' in f))
  && !cliJson.out.includes('sk-proj-FAKEFAKEFAKE1234567890abcdefghij') && !cliJson.out.includes('FAKEpassw0rd'));
const cliJsonClean=runCli(join(dir,'clean.txt'),'--json');
ok('cli --json clean exit 0', cliJsonClean.code===0 && JSON.parse(cliJsonClean.out).findings.length===0);

// Web/CLI parity: extract embedded engine from index.html, compare
const html=readFileSync(new URL('./index.html',import.meta.url),'utf8');
const m=html.match(/\/\/ __ENGINE_START__([\s\S]*?)\/\/ __ENGINE_END__/);
ok('index embeds engine', !!m);
if(m){
  const web=new Function(m[1]+'; return {scan, SAMPLE_MESSY, SAMPLE_CLEAN};')();
  const a=scan(SAMPLE_MESSY), b=web.scan(web.SAMPLE_MESSY);
  ok('web/cli parity messy', a.score===b.score && a.findings.length===b.findings.length && a.redacted===b.redacted);
  ok('web/cli parity clean', web.scan(web.SAMPLE_CLEAN).score===0);
  ok('index zero external refs', !/(src|href)\s*=\s*"https?:/i.test(html));
  ok('index CSP connect-src none', html.includes('Content-Security-Policy') && html.includes("connect-src 'none'"));
}

console.log(`PASS: ${pass}/${pass+fail} checks`);
process.exit(fail?1:0);
