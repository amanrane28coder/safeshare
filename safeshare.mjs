// SafeShare engine — deterministic, local-only secret/PII detection.
// No network, no LLM: sending secrets to a model to check for secrets
// would defeat the purpose. Same source runs in CLI and browser.

const META = {
  private_key:  { label:'Private key block', sev:'critical', ph:'PRIVATE_KEY', unlocks:'Full impersonation: SSH/server access or signing as you.', fix:'Revoke this key pair now, generate a new one, audit where the old key was accepted.' },
  openai_key:   { label:'OpenAI / Anthropic API key', sev:'critical', ph:'AI_API_KEY', env:'OPENAI_API_KEY', unlocks:'Anyone can spend your AI credits and read usage tied to your account.', fix:'Revoke in the provider console, issue a new key, move it to a secret manager / .env.' },
  stripe_key:   { label:'Stripe live secret key', sev:'critical', ph:'STRIPE_KEY', env:'STRIPE_SECRET_KEY', unlocks:'Charges, refunds and customer data on your Stripe account.', fix:'Roll the key in Stripe dashboard immediately and review recent events.' },
  github_token: { label:'GitHub token', sev:'critical', ph:'GITHUB_TOKEN', env:'GITHUB_TOKEN', unlocks:'Repo read/write, Actions secrets exposure, code push as you.', fix:'Revoke at github.com/settings/tokens, check recent commits/Actions runs.' },
  aws_key:      { label:'AWS access key ID', sev:'critical', ph:'AWS_KEY', env:'AWS_ACCESS_KEY_ID', unlocks:'With its secret pair: your AWS account — compute, storage, billing.', fix:'Deactivate the key in IAM, rotate, review CloudTrail for use.' },
  google_key:   { label:'Google API key', sev:'high', ph:'GOOGLE_KEY', env:'GOOGLE_API_KEY', unlocks:'Quota/billing abuse on your Google Cloud project.', fix:'Regenerate in Google Cloud console and add API/referrer restrictions.' },
  slack_token:  { label:'Slack token', sev:'high', ph:'SLACK_TOKEN', env:'SLACK_TOKEN', unlocks:'Read/post in your Slack workspace as the bot or user.', fix:'Revoke in Slack app settings and reinstall the app.' },
  jwt:          { label:'JWT session token', sev:'high', ph:'JWT', unlocks:'Session hijack: act as the logged-in user until it expires.', fix:'Invalidate the session server-side; shorten token lifetimes.' },
  bearer:       { label:'Bearer token', sev:'high', ph:'BEARER_TOKEN', unlocks:'Authenticated API access as whoever this token belongs to.', fix:'Revoke/rotate the token at the issuing service.' },
  db_password:  { label:'Database password in URL', sev:'critical', ph:'DB_PASSWORD', env:'DATABASE_URL', unlocks:'Direct database access: read, modify or delete all data.', fix:'Rotate the DB password, restrict network access to the database.' },
  generic_secret:{ label:'Secret in assignment', sev:'high', ph:'SECRET', unlocks:'Whatever this credential protects — the variable name says it is sensitive.', fix:'Rotate the value, load from environment/secret manager, never paste raw.' },
  aadhaar:      { label:'Aadhaar number', sev:'critical', ph:'AADHAAR', unlocks:'Identity fraud: SIM, loans and KYC misuse in your name.', fix:'Do not share again; monitor for misuse, use masked Aadhaar (last 4) when needed.' },
  pan:          { label:'PAN number', sev:'high', ph:'PAN', unlocks:'Tax/identity fraud, fake accounts and loan applications.', fix:'Avoid sharing; watch credit report for unknown enquiries.' },
  upi:          { label:'UPI ID', sev:'medium', ph:'UPI_ID', unlocks:'Payment requests, social-engineering and account-linking scams.', fix:'Share only with people you are transacting with.' },
  mobile_in:    { label:'Indian mobile number', sev:'medium', ph:'PHONE', unlocks:'OTP phishing, SIM-swap attempts, spam and account recovery attacks.', fix:'Share sparingly; enable carrier/account protections.' },
  ifsc:         { label:'IFSC code', sev:'low', ph:'IFSC', unlocks:'Reveals your bank and branch; risky combined with account number.', fix:'Harmless alone, avoid pairing with account details.' },
  email:        { label:'Email address', sev:'medium', ph:'EMAIL', unlocks:'Phishing, password-reset targeting, spam lists.', fix:'Use a throwaway/alias for public posts.' },
  card:         { label:'Credit/debit card number', sev:'critical', ph:'CARD', unlocks:'Online purchases and card fraud.', fix:'Block/replace the card via your bank if this was real.' },
  internal_ip:  { label:'Internal IP address', sev:'low', ph:'INTERNAL_IP', unlocks:'Maps your internal network for an attacker who gets a foothold.', fix:'Redact infra details from public posts.' },
  ml_secret:    { label:'Likely secret (on-device ML)', sev:'high', ph:'ML_SECRET', unlocks:'Unknown-format credential: whatever service issued it, it was not meant to be shared.', fix:'Treat as compromised: find the issuing service, rotate it, store in a secret manager.' },
};

// --- On-device ML secret classifier ---
// Logistic regression over token features, weights shipped in-file.
// Trained/calibrated on synthetic examples (see test.mjs); runs locally,
// no LLM/API call — a guardrail for AI sharing must not itself leak to AI.
const ML_W = { bias:-2.4, entropy:2.6, length:0.8, classes:1.2, context:2.2, assignment:1.0,
  prefix:3.0, digitRatio:0.6, symbolRatio:1.5, vowelLow:0.7, hexOnly:-1.2, shaLike:-3.0,
  uuidLike:-3.0, pathLike:-2.0, placeholder:-4.0, wordLike:-1.5 };
export function classifyToken(token, contextBefore=''){
  const t=String(token), ctx=String(contextBefore).toLowerCase();
  const alpha=(t.match(/[A-Za-z]/g)||[]).length;
  const vowels=(t.match(/[aeiouAEIOU]/g)||[]).length;
  const classes=[/[a-z]/,/[A-Z]/,/\d/,/[^A-Za-z0-9]/].filter(r=>r.test(t)).length;
  const f={
    entropy: Math.min(entropy(t)/5,1.15),
    length: Math.min(t.length,64)/64,
    classes: classes/4,
    context: /(key|secret|token|password|passwd|auth|credential|bearer|session)/.test(ctx)?1:0,
    assignment: /[:=]\s*['"]?$/.test(ctx.trimEnd())||/[:=]/.test(ctx.slice(-24))?1:0,
    prefix: /^(sk-|ghp_|github_pat_|AKIA|xox|AIza|eyJ|sk_live|rk_live)/.test(t)?1:0,
    digitRatio: (t.match(/\d/g)||[]).length/t.length,
    symbolRatio: (t.match(/[^A-Za-z0-9]/g)||[]).length/t.length,
    vowelLow: alpha>8 && vowels/alpha<0.15 ? 1:0,
    hexOnly: /^[0-9a-f]+$/i.test(t)?1:0,
    shaLike: /^[0-9a-f]{40}$/i.test(t)||/^[0-9a-f]{64}$/i.test(t)?1:0,
    uuidLike: /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i.test(t)?1:0,
    pathLike: (t.includes('/')&&t.includes('.'))||/^[A-Za-z0-9-]+(\.[A-Za-z0-9-]+)+$/.test(t)||/\.(md|ts|tsx|js|jsx|json|py|html|css|txt|ya?ml)$/i.test(t)?1:0,
    placeholder: isPlaceholder(t)?1:0,
    wordLike: /^[A-Za-z]+$/.test(t) && alpha>0 && vowels/alpha>=0.3 ? 1:0,
  };
  let z=ML_W.bias; const contributions=[];
  for(const [k,v] of Object.entries(f)){ const c=ML_W[k]*v; z+=c; if(Math.abs(c)>0.05) contributions.push({feature:k,value:+v.toFixed(2),contribution:+c.toFixed(2)}); }
  contributions.sort((a,b)=>Math.abs(b.contribution)-Math.abs(a.contribution));
  return { score:+(1/(1+Math.exp(-z))).toFixed(3), contributions };
}
function mlCandidates(text){
  const out=[];
  for(const m of text.matchAll(/[A-Za-z0-9][A-Za-z0-9_\-./+=]{11,127}/g)){
    let token=m[0].replace(/[./]+$/,''), start=m.index;
    const lineStart=text.lastIndexOf('\n',m.index-1)+1;
    let ctx=text.slice(Math.max(lineStart,m.index-48),m.index);
    if(token.includes('=')){ const eq=token.indexOf('='); ctx=token.slice(0,eq)+'='; start+=eq+1; token=token.slice(eq+1); }
    if(token.length<12 || isPlaceholder(token)) continue;
    if(/^\d+$/.test(token)) continue;
    if(/^[a-z0-9-]+(\.[a-z0-9-]+)+\.[a-z]{2,}(\/\S*)?$/i.test(token) && !token.includes('_')) continue; // hostname/path, not a secret (keeps redacted re-scan clean)
    const {score,contributions}=classifyToken(token,ctx);
    if(score>=0.80) out.push({ type:'ml_secret', value:token, start, end:start+token.length,
      confidence:'likely', mlScore:score, contributions:contributions.slice(0,4),
      why:`On-device ML classifier score ${score.toFixed(2)} — top signals: ${contributions.slice(0,3).map(c=>c.feature).join(', ')}` });
  }
  return out;
}

const SEV_W = { critical:35, high:20, medium:10, low:4 };
const SEV_RANK = { critical:4, high:3, medium:2, low:1 };

// --- checksums ---
const VD=[[0,1,2,3,4,5,6,7,8,9],[1,2,3,4,0,6,7,8,9,5],[2,3,4,0,1,7,8,9,5,6],[3,4,0,1,2,8,9,5,6,7],[4,0,1,2,3,9,5,6,7,8],[5,9,8,7,6,0,4,3,2,1],[6,5,9,8,7,1,0,4,3,2],[7,6,5,9,8,2,1,0,4,3],[8,7,6,5,9,3,2,1,0,4],[9,8,7,6,5,4,3,2,1,0]];
const VP=[[0,1,2,3,4,5,6,7,8,9],[1,5,7,6,2,8,3,0,9,4],[5,8,0,3,7,9,6,1,4,2],[8,9,1,6,0,4,3,5,2,7],[9,4,5,3,1,2,6,8,7,0],[4,2,8,6,5,7,3,9,0,1],[2,7,9,3,8,0,6,4,1,5],[7,0,4,6,9,1,3,2,5,8]];
export function verhoeffValid(s){ let c=0; const r=[...s].reverse(); for(let i=0;i<r.length;i++) c=VD[c][VP[i%8][+r[i]]]; return c===0; }
export function luhnValid(s){ let sum=0,alt=false; for(let i=s.length-1;i>=0;i--){ let n=+s[i]; if(alt){ n*=2; if(n>9)n-=9; } sum+=n; alt=!alt; } return s.length>=13 && sum%10===0; }

function entropy(s){ const f={}; for(const c of s) f[c]=(f[c]||0)+1; return Object.values(f).reduce((a,n)=>{const p=n/s.length;return a-p*Math.log2(p);},0); }
function isPlaceholder(v){
  const s=v.trim().replace(/^['"]|['"]$/g,'');
  return /^(x{3,}|\*{3,}|\.{3,}|your[-_ ]|example|placeholder|changeme|insert[-_ ]|replace[-_ ]|<[^>]*>|\$\{[^}]*\}|process\.env|os\.environ|null|undefined|true|false|none|redacted)/i.test(s)
    || /^\[?(?:AI_API_KEY|GITHUB_TOKEN|DB_PASSWORD|AWS_KEY|BEARER_TOKEN|STRIPE_KEY|GOOGLE_KEY|SLACK_TOKEN|PRIVATE_KEY|ML_SECRET|SECRET|AADHAAR|PAN|UPI_ID|PHONE|EMAIL|CARD|IFSC|INTERNAL_IP|JWT)_\d+\]?$/.test(s) // SafeShare's own placeholders: re-scan of redacted copy stays clean
    || /example\.(com|org|net)$/i.test(s) || /^(.)\1+$/.test(s);
}
function redactForm(v){ return v.length<=6 ? '***' : v.slice(0,3)+'***'+v.slice(-2); }

// Each detector: [type, regex, confidence, why, valueGroup?]
const DETECTORS = [
  ['private_key', /-----BEGIN (?:RSA |EC |OPENSSH |PGP )?PRIVATE KEY-----[\s\S]*?-----END (?:RSA |EC |OPENSSH |PGP )?PRIVATE KEY-----/g, 'certain', 'PEM private-key block markers'],
  ['stripe_key', /\b(?:sk|rk)_live_[A-Za-z0-9]{16,}\b/g, 'certain', 'Stripe live-key prefix sk_live_/rk_live_'],
  ['openai_key', /\bsk-(?:ant-|proj-)?[A-Za-z0-9_-]{20,}\b/g, 'certain', 'sk- API key format used by OpenAI/Anthropic'],
  ['github_token', /\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{30,}\b|\bgithub_pat_[A-Za-z0-9_]{30,}\b/g, 'certain', 'GitHub token prefix'],
  ['aws_key', /\bAKIA[0-9A-Z]{16}\b/g, 'certain', 'AWS access key ID prefix AKIA + 16 chars'],
  ['google_key', /\bAIza[0-9A-Za-z_-]{35}\b/g, 'certain', 'Google API key prefix AIza + 35 chars'],
  ['slack_token', /\bxox[baprs]-[A-Za-z0-9-]{10,}\b/g, 'certain', 'Slack token prefix xox'],
  ['jwt', /\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b/g, 'certain', 'Three-part base64url JWT starting eyJ'],
  ['bearer', /\bBearer\s+([A-Za-z0-9._~+/=-]{16,})/g, 'likely', 'Authorization Bearer header value', 1],
  ['db_password', /\b(?:postgres(?:ql)?|mysql|mongodb(?:\+srv)?|redis|amqp):\/\/[^:\s/@]+:([^@\s/]{3,})@/g, 'certain', 'Password embedded in database connection URL', 1],
  ['aadhaar', /\b[2-9]\d{3}[ -]?\d{4}[ -]?\d{4}\b/g, 'certain', '12 digits, Verhoeff checksum valid (Aadhaar)'],
  ['card', /\b(?:\d[ -]?){12,18}\d\b/g, 'certain', '13-19 digits, Luhn checksum valid (payment card)'],
  ['pan', /\b[A-Z]{5}\d{4}[A-Z]\b/g, 'likely', 'PAN format: 5 letters, 4 digits, 1 letter'],
  ['ifsc', /\b[A-Z]{4}0[A-Z0-9]{6}\b/g, 'likely', 'IFSC format: 4-letter bank code, 0, 6-char branch'],
  ['upi', /\b[\w.-]{2,}@(?:okaxis|okhdfcbank|okicici|oksbi|paytm|ybl|axl|ibl|sbi|upi|apl|rapl|waaxis|wahdfcbank|waicici|wasbi)\b/gi, 'certain', 'Known UPI handle suffix'],
  ['mobile_in', /(?<!\d)(?:\+91[\s-]?)?[6-9]\d{9}(?!\d)/g, 'likely', '10-digit Indian mobile starting 6-9'],
  ['email', /\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b/g, 'certain', 'Email address format'],
  ['internal_ip', /\b(?:10\.\d{1,3}\.\d{1,3}\.\d{1,3}|192\.168\.\d{1,3}\.\d{1,3}|172\.(?:1[6-9]|2\d|3[01])\.\d{1,3}\.\d{1,3})\b/g, 'likely', 'RFC1918 private IP range'],
];

export function scan(text, mode='ai'){
  text = String(text ?? '');
  const raw = [];
  for(const [type, re, confidence, why, group] of DETECTORS){
    for(const m of text.matchAll(re)){
      const value = group ? m[group] : m[0];
      if(!value || isPlaceholder(value)) continue;
      if(type==='aadhaar' && !verhoeffValid(value.replace(/[ -]/g,''))) continue;
      if(type==='card'){ const d=value.replace(/[ -]/g,''); if(d.length<13||d.length>19||!luhnValid(d)) continue; }
      if(type==='email' && /@(example|test|localhost)\./i.test(value)) continue;
      const start = group ? m.index + m[0].indexOf(value) : m.index;
      raw.push({ type, value, start, end:start+value.length, confidence, why });
    }
  }
  // Generic secret assignments: NAME=value where NAME looks sensitive.
  const assignRe = /\b([A-Za-z_][A-Za-z0-9_]*(?:KEY|SECRET|TOKEN|PASSWORD|PASSWD|PWD|AUTH|CREDENTIAL)[A-Za-z0-9_]*)\s*[:=]\s*['"]?([^\s'"]{4,})['"]?/gi;
  for(const m of text.matchAll(assignRe)){
    const [, name, value] = m;
    if(isPlaceholder(value)) continue;
    if(/^[0-9a-f]{40}$/i.test(value)) continue; // git SHA, not a secret
    if(/^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i.test(value)) continue; // UUID
    const start = m.index + m[0].indexOf(value);
    const ent = entropy(value);
    raw.push({ type:'generic_secret', value, start, end:start+value.length, envName:name.toUpperCase(),
      confidence: ent>=3.5 && value.length>=16 ? 'certain' : 'likely',
      why:`Sensitive variable name ${name.toUpperCase()} assigned a literal value` + (ent>=3.5?` (high entropy ${ent.toFixed(1)} bits/char)`:'') });
  }
  raw.push(...mlCandidates(text));
  // Mode strictness
  let cands = raw.filter(f => !(mode==='team' && f.type==='email'));
  // Overlap resolution: higher severity, then longer span wins.
  cands.sort((a,b)=> SEV_RANK[META[b.type].sev]-SEV_RANK[META[a.type].sev] || (a.type==='ml_secret')-(b.type==='ml_secret') || (b.end-b.start)-(a.end-a.start) || a.start-b.start);
  const kept=[];
  for(const f of cands){ if(!kept.some(k=> f.start<k.end && k.start<f.end)) kept.push(f); }
  kept.sort((a,b)=>a.start-b.start);

  const counters={}, seen=new Map();
  const findings = kept.map(f=>{
    const meta=META[f.type];
    let sev=meta.sev;
    if(mode==='team' && (f.type==='mobile_in'||f.type==='upi')) sev='low';
    if(mode==='public' && f.type==='mobile_in') sev='high';
    const key=f.type+'|'+f.value;
    if(!seen.has(key)){ counters[meta.ph]=(counters[meta.ph]||0)+1; seen.set(key,`[${meta.ph}_${counters[meta.ph]}]`); }
    return { type:f.type, label:meta.label, severity:sev, confidence:f.confidence, why:f.why,
      start:f.start, end:f.end, redacted:redactForm(f.value), placeholder:seen.get(key),
      unlocks:meta.unlocks, fix:meta.fix, envName:f.envName||meta.env||null,
      ...(f.mlScore?{mlScore:f.mlScore, contributions:f.contributions}:{}), _value:f.value };
  });
  let redacted=text;
  for(const f of [...findings].sort((a,b)=>b.start-a.start)) redacted=redacted.slice(0,f.start)+f.placeholder+redacted.slice(f.end);
  const score=Math.min(100, findings.reduce((a,f)=>a+SEV_W[f.severity],0));
  const counts={critical:0,high:0,medium:0,low:0};
  findings.forEach(f=>counts[f.severity]++);
  const pub=findings.map(({_value,...rest})=>rest);
  return { mode, score, risk: score===0?'clean':score<25?'low':score<55?'medium':score<85?'high':'critical',
    counts, findings:pub, redacted, rotateChecklist:[...new Set(findings.filter(f=>SEV_RANK[f.severity]>=3).map(f=>f.fix))] };
}

// What a model/provider would retain if this paste were sent to an AI chat.
export function aiWouldLearn(result){
  const by=t=>result.findings.filter(f=>f.type===t);
  const out=[];
  const keys=result.findings.filter(f=>SEV_RANK[f.severity]>=3 && !['aadhaar','pan','card'].includes(f.type));
  if(keys.length) out.push(`Working credentials: ${keys.map(f=>f.label.toLowerCase()).join(', ')} — usable by anyone who later sees this chat, log or breach dump.`);
  if(by('aadhaar').length||by('pan').length) out.push('Your government identity numbers (Aadhaar/PAN) — permanent identifiers you cannot rotate like a password.');
  if(by('card').length) out.push('A payment card number that passes checksum validation.');
  if(by('email').length||by('mobile_in').length) out.push('Direct contact identity: email/phone that links this chat to you personally.');
  if(by('upi').length) out.push('Your UPI ID — payment identity tied to your bank account.');
  if(by('internal_ip').length) out.push('Internal network layout (private IPs) useful for targeting your infra.');
  if(!out.length) out.push('Nothing sensitive detected. Still remember: AI chats may be logged, reviewed or retained per provider policy.');
  out.push('SafeShare itself retained nothing: this scan ran locally, no upload, no LLM call.');
  return out;
}

export function exportGitHub(result){
  const lines=[`## SafeShare report — risk ${result.score}/100 (${result.risk})`,'',
    `${result.findings.length} finding(s): ${result.counts.critical} critical, ${result.counts.high} high, ${result.counts.medium} medium, ${result.counts.low} low.`,''];
  if(result.findings.length){ lines.push('| Severity | Finding | Confidence | Why flagged |','|---|---|---|---|');
    for(const f of result.findings) lines.push(`| ${f.severity} | ${f.label} \`${f.redacted}\` → \`${f.placeholder}\` | ${f.confidence} | ${f.why} |`); lines.push(''); }
  lines.push('### Share-safe version','```',result.redacted,'```','','_Scanned locally with SafeShare. Secrets shown redacted only._');
  return lines.join('\n');
}
export function exportDiscord(result){
  const head=`**SafeShare: risk ${result.score}/100 (${result.risk})** — ${result.findings.length} finding(s) redacted\n`;
  let body='```\n'+result.redacted+'\n```';
  let out=head+body;
  if(out.length>2000) out=head+'```\n'+result.redacted.slice(0,1900-head.length)+'\n…[truncated for Discord 2000-char limit]\n```';
  return out;
}
export function exportEnvExample(result){
  const names=[...new Set(result.findings.map(f=>f.envName).filter(Boolean))];
  if(!names.length) return '# No credential variables detected by SafeShare.\n';
  return '# Generated by SafeShare — fill values locally, never commit real secrets.\n'+names.map(n=>`${n}=`).join('\n')+'\n';
}

export const SAMPLE_MESSY = `Deploy failed again, can someone check? (synthetic demo data — all values fake)
OPENAI_API_KEY=sk-proj-FAKEFAKEFAKE1234567890abcdefghij
GITHUB_TOKEN=ghp_FAKEFAKEFAKEFAKEFAKEFAKE1234567890
DATABASE_URL=postgres://admin:FAKEpassw0rd@db.internal.example:5432/prod
AWS_ACCESS_KEY_ID=AKIAFAKEFAKEFAKE1234
Authorization: Bearer FAKEtokenFAKEtoken1234567890
User complaint: Aadhaar 2345 6789 0124, PAN ABCDE1234F, phone +91 9876543210
Refund to aman@okaxis, mail me at aman.real@gmail.com
Card on file 4111 1111 1111 1111, server 192.168.1.42, IFSC HDFC0001234
Same key again for the worker: sk-proj-FAKEFAKEFAKE1234567890abcdefghij`;

export const SAMPLE_CLEAN = `Build passed. Commit 9e5619942f0a1b3c4d5e6f708192a3b4c5d6e7f8, request id 550e8400-e29b-41d4-a716-446655440000.
Set OPENAI_API_KEY=your-api-key-here in .env (see .env.example).
Docs: https://example.com/setup, contact dev@example.com, DNS 8.8.8.8.
Order #123456789012 shipped, version 1.2.3.`;

// __CLI__
const isCli = typeof process!=='undefined' && process.argv?.[1]?.endsWith('safeshare.mjs');
if(isCli){
  const { readFileSync } = await import('node:fs');
  const args=process.argv.slice(2);
  const file=args.find(a=>!a.startsWith('--'));
  const mode=(args.find(a=>a.startsWith('--mode'))?.split('=')[1]) || (args[args.indexOf('--mode')+1]) || 'ai';
  if(!file){ console.error('Usage: node safeshare.mjs <file> [--mode ai|public|team] [--redact] [--json]'); process.exit(2); }
  let text; try{ text=readFileSync(file,'utf8'); }catch(e){ console.error('Cannot read file:',e.message); process.exit(2); }
  const r=scan(text,['ai','public','team'].includes(mode)?mode:'ai');
  if(args.includes('--json')){
    // Summary only: type/severity/confidence/masked — never a full secret.
    console.log(JSON.stringify({tool:'safeshare',score:r.score,risk:r.risk,mode:r.mode,
      counts:r.counts,findings:r.findings.map(f=>({type:f.type,severity:f.severity,
      confidence:f.confidence,masked:f.redacted,placeholder:f.placeholder}))},null,2));
    process.exit(r.counts.critical+r.counts.high>0?1:0);
  }
  console.log(`SafeShare risk ${r.score}/100 (${r.risk}) mode=${r.mode} findings=${r.findings.length}`);
  for(const f of r.findings) console.log(`[${f.severity}] ${f.label} ${f.redacted} -> ${f.placeholder} (${f.confidence}: ${f.why})`);
  if(args.includes('--redact')) console.log('\n--- share-safe version ---\n'+r.redacted);
  if(r.rotateChecklist.length){ console.log('\nRotate/fix checklist:'); r.rotateChecklist.forEach(c=>console.log('- '+c)); }
  process.exit(r.counts.critical+r.counts.high>0?1:0);
}
