// Extracted inline script 1

(() => {
"use strict";
const $ = (id) => document.getElementById(id);
const STORE = "phishlens_local_v1";
const defaults = () => ({version:1,theme:"dark",caseTitle:"CASE-2026-041 — Suspicious Campaign",notes:"",items:[],rules:[],autoRedact:false});
let state = defaults();
let currentReport = null;
let toastTimer = 0;
let stream = null;
let scanFrame = 0;
let audioUrl = "";

function toast(message){
  const el=$("toast"); el.textContent=message; el.classList.add("show");
  clearTimeout(toastTimer); toastTimer=setTimeout(()=>el.classList.remove("show"),2200);
}
function alertInput(message, ok=false){
  const el=$("input-alert"); el.textContent=message; el.className="alert show "+(ok?"ok":"error");
}
function clearAlert(){ $("input-alert").className="alert"; }
function saveState(){
  try{ localStorage.setItem(STORE,JSON.stringify(state)); }catch{}
}
function loadState(){
  try{
    const d=JSON.parse(localStorage.getItem(STORE)||"null");
    if(!d||d.version!==1)return;
    if(d.theme==="light"||d.theme==="dark")state.theme=d.theme;
    if(typeof d.caseTitle==="string")state.caseTitle=d.caseTitle.slice(0,140);
    if(typeof d.notes==="string")state.notes=d.notes.slice(0,12000);
    if(Array.isArray(d.items))state.items=d.items.slice(-50);
    if(Array.isArray(d.rules))state.rules=d.rules.filter(r=>r&&typeof r.domain==="string"&&["ALLOW","BLOCK"].includes(r.action)).slice(0,100);
    if(typeof d.autoRedact==="boolean")state.autoRedact=d.autoRedact;
  }catch{}
}
function setTheme(){
  document.body.classList.toggle("light",state.theme==="light");
  document.querySelectorAll("[data-theme]").forEach(b=>b.setAttribute("aria-pressed",String(b.dataset.theme===state.theme)));
}
function severity(score){return score>=60?"high":score>=30?"medium":"low";}
function makeSignal(type,severity,title,detail){return {type,severity,title,detail};}
function reportBase(data){return {...data,timestamp_utc:new Date().toISOString()};}
function levenshtein(a,b){
  const row=Array.from({length:b.length+1},(_,i)=>i);
  for(let i=1;i<=a.length;i++){
    let prev=row[0];row[0]=i;
    for(let j=1;j<=b.length;j++){const old=row[j];row[j]=Math.min(row[j]+1,row[j-1]+1,prev+(a[i-1]===b[j-1]?0:1));prev=old;}
  }
  return row[b.length];
}
const brands=[
  {key:"paypal",domain:"paypal.com"},{key:"apple",domain:"apple.com"},{key:"google",domain:"google.com"},
  {key:"microsoft",domain:"microsoft.com",aliases:["microsoftonline"]},{key:"amazon",domain:"amazon.com"},
  {key:"github",domain:"github.com"},{key:"facebook",domain:"facebook.com"},{key:"instagram",domain:"instagram.com"},
  {key:"netflix",domain:"netflix.com"},{key:"hdfc",domain:"hdfcbank.com",aliases:["hdfcbank"]},
  {key:"icici",domain:"icicibank.com",aliases:["icici"]},{key:"sbi",domain:"onlinesbi.sbi",aliases:["onlinesbi"]}
];
const confusables={"а":"a","е":"e","о":"o","р":"p","с":"c","х":"x","у":"y","і":"i","ӏ":"l","ԁ":"d","α":"a","ο":"o","ρ":"p","ι":"i","ν":"v"};
function normalizeLookalike(s){return Array.from(s.toLowerCase()).map(c=>confusables[c]||c).join("").replace(/1/g,"l").replace(/0/g,"o").replace(/3/g,"e").replace(/5/g,"s");}
const shorteners=new Set(["bit.ly","tinyurl.com","t.co","goo.gl","ow.ly","is.gd","buff.ly","rb.gy","cutt.ly"]);
const riskyTlds=new Set(["xyz","top","tk","ml","ga","cf","gq","work","click","zip","mov","support","cam","rest","icu","online","site"]);
const lureWords=["login","signin","verify","update","secure","account","banking","wallet","confirm","suspend","urgent","password","kyc","otp","unlock","billing"];
function roughDomain(host){
  const p=host.split(".").filter(Boolean);if(p.length<2)return host;
  const two=p.slice(-2).join(".");
  const compound=new Set(["co.uk","org.uk","gov.uk","ac.uk","com.au","co.in","edu.in","co.nz","com.br","co.jp","com.sg","co.za"]);
  return compound.has(two)&&p.length>2?p.slice(-3).join("."):two;
}
function matchingPolicy(host){
  return state.rules.find(r=>host===r.domain||(r.mode==="subdomains"&&host.endsWith("."+r.domain)))||null;
}
function analyzeUrl(input){
  let raw=String(input||"").trim();if(!raw)return {error:"Enter a URL to inspect."};
  if(/^upi:\/\//i.test(raw))return analyzeUpi(raw);
  const assumed=!/^[a-z][a-z0-9+.-]*:\/\//i.test(raw);
  const prepared=assumed?"https://"+raw:raw;
  let u;try{u=new URL(prepared)}catch{return {error:"That does not look like a valid URL or hostname."};}
  if(!["http:","https:"].includes(u.protocol))return {error:"Only HTTP and HTTPS URLs are supported by this local check."};
  const authority=(prepared.match(/^[a-z][a-z0-9+.-]*:\/\/([^/?#]*)/i)||[])[1]||"";
  const rawAuthority=authority.split("@").pop();
  const rawHost=rawAuthority.replace(/:\d+$/,"").replace(/^\[|\]$/g,"")||u.hostname;
  const host=u.hostname.toLowerCase();
  const labels=host.split(".");
  const tld=labels.length>1?labels.at(-1):"";
  const signals=[makeSignal("Observed","PASS","URL parsed locally",`Browser parsed the hostname as '${host}'. No destination connection was made.`)];
  let score=5;
  if(assumed)signals.push(makeSignal("Observed","PASS","Scheme assumed","No scheme was supplied; HTTPS was assumed for parsing. This is not a connection check."));
  if(u.protocol==="http:"){score+=12;signals.push(makeSignal("Observed","MEDIUM","HTTP scheme","The URL specifies unencrypted HTTP. This tool did not submit data or test the endpoint."));}
  if(u.username||u.password){score+=22;signals.push(makeSignal("Heuristic","HIGH","URL contains user information","Credentials embedded before the hostname can be used to disguise the apparent destination."));}
  const ip=/^(?:\d{1,3}\.){3}\d{1,3}$/.test(host)||host.startsWith("[");
  if(ip){score+=28;signals.push(makeSignal("Observed","MEDIUM","Direct IP address","The URL uses an IP literal rather than a conventional hostname."));}
  if(u.port&&!(u.protocol==="https:"&&u.port==="443")&&!(u.protocol==="http:"&&u.port==="80")){score+=8;signals.push(makeSignal("Observed","MEDIUM","Non-default port",`The URL specifies port ${u.port}. This alone does not establish maliciousness.`));}
  if(rawHost!==host&&rawHost.toLowerCase()!==host){signals.push(makeSignal("Observed","PASS","Hostname normalized",`Displayed host '${rawHost}' is normalized by the browser to '${host}'.`));}
  const hasUnicode=/[^\x00-\x7F]/.test(rawHost);
  if(hasUnicode){score+=12;signals.push(makeSignal("Heuristic","MEDIUM","Internationalized hostname","Unicode hostnames can be legitimate, but visually similar characters deserve careful review."));}
  let brandMatch=null;
  for(const b of brands){
    const official=host===b.domain||host.endsWith("."+b.domain);
    if(official)continue;
    const tokens=[b.key,...(b.aliases||[])];
    const lookLabels=[...labels.map(normalizeLookalike),normalizeLookalike(rawHost)];
    const match=tokens.some(t=>lookLabels.some(l=>l.includes(t)||levenshtein(l,t)<=1));
    if(match){brandMatch=b;break;}
  }
  if(brandMatch){
    score+=hasUnicode?28:30;
    signals.push(makeSignal("Heuristic","HIGH","Brand-like text outside official domain",`Hostname resembles ${brandMatch.domain}, but its authority does not end in that domain. Similarity checks can produce false positives.`));
  }else if(hasUnicode){
    const folded=normalizeLookalike(rawHost);
    if(brands.some(b=>folded.includes(b.key))){score+=20;signals.push(makeSignal("Heuristic","HIGH","Possible confusable brand text","Unicode characters resemble a protected brand; verify the exact hostname independently."));}
  }
  if(riskyTlds.has(tld)){score+=10;signals.push(makeSignal("Heuristic","MEDIUM",`TLD heuristic (.${tld})`,"This suffix is on a small local heuristic list. A TLD alone is not evidence of phishing."));}
  if(shorteners.has(host)){score+=14;signals.push(makeSignal("Observed","MEDIUM","Known URL shortener","The destination was not resolved. This app does not follow redirects."));}
  const lower=raw.toLowerCase(), hits=lureWords.filter(w=>lower.includes(w));
  if(hits.length){score+=Math.min(12,hits.length*3);signals.push(makeSignal("Heuristic","MEDIUM","Credential or urgency wording",`URL text contains: ${hits.slice(0,4).join(", ")}. Keywords can be benign in some contexts.`));}
  if(host.length>60){score+=6;signals.push(makeSignal("Heuristic","MEDIUM","Long hostname","Unusually long hostnames can make the actual authority harder to inspect."));}
  score=Math.min(100,score);
  const level=severity(score);
  const policy=matchingPolicy(host);
  const domain=roughDomain(host);
  return reportBase({
    scan_type:"url",source:"URL & hostname review",target:prepared,hostname:host,rawHostname:rawHost,
    score,level,verdict:level==="high"?"Multiple concerning URL indicators":"Some URL indicators need review",
    purpose:brandMatch?`Hostname resembles ${brandMatch.domain} without matching its domain authority.`:"Local structural URL review; no remote reputation check was performed.",
    action:level==="high"?"Do not enter credentials or payment details. Verify through a known official app or bookmark.":"Open only if you independently trust the source and destination; no safety guarantee is implied.",
    signals,policy,meta:[["Scheme",u.protocol.replace(":","").toUpperCase()+(assumed?" (assumed)":"")],["Host",host],["Rough domain estimate",domain],["Redirects","Not fetched"],["TLS / reputation","Not checked"]]
  });
}
function analyzeUpi(raw){
  const query=raw.includes("?")?raw.slice(raw.indexOf("?")+1):"";
  const p=new URLSearchParams(query);const pa=(p.get("pa")||"Unknown recipient").trim();
  const pn=(p.get("pn")||"Unspecified").trim();const amount=(p.get("am")||"").trim();
  const note=(p.get("tn")||"").trim();const code=(p.get("mc")||"").trim();const currency=(p.get("cu")||"INR").trim();
  let score=12;const signals=[makeSignal("Observed","PASS","UPI payment payload decoded locally",`Recipient VPA: ${pa}. No payment app was opened.`)];
  if(/cashback|refund|reward|prize|lottery|claim|bonus/i.test(pa+" "+pn+" "+note)){score+=48;signals.push(makeSignal("Heuristic","HIGH","Reward / refund wording","A QR asking for a UPI PIN to receive a refund or reward is a common payment scam pattern."));}
  if(amount&&Number(amount)>0){score+=8;signals.push(makeSignal("Observed","MEDIUM","Amount pre-filled",`The payload includes ${currency} ${amount}; confirm the payee and amount before any payment.`));}
  if(!code||code==="0000"){score+=8;signals.push(makeSignal("Heuristic","MEDIUM","Merchant code not present","No merchant category code was found. This is not proof the recipient is fraudulent."));}
  const level=severity(Math.min(100,score));
  return reportBase({scan_type:"upi",source:"QR / UPI payload review",target:raw,hostname:pa,score:Math.min(100,score),level,verdict:level==="high"?"Payment request needs strong caution":"Review recipient and payment details",
    purpose:`Outgoing payment request to ${pn} (${pa})${amount?` for ${currency} ${amount}`:""}.`,
    action:"Never enter a UPI PIN to receive money. Verify the recipient and amount in your payment app before authorizing anything.",
    signals,meta:[["Payee VPA",pa],["Recipient",pn],["Amount",amount?`${currency} ${amount}`:"Not specified"],["Merchant code",code||"Not present"],["App behavior","Never opened"]]
  });
}
function parseHeaders(text){
  const boundary=text.search(/\r?\n\r?\n/);const head=(boundary<0?text:text.slice(0,boundary)).replace(/\r?\n[ \t]+/g," ");
  const map={};for(const line of head.split(/\r?\n/)){const i=line.indexOf(":");if(i>0){const k=line.slice(0,i).trim().toLowerCase();(map[k]??=[]).push(line.slice(i+1).trim());}}
  return map;
}
function emailDomain(v){const m=String(v||"").match(/[A-Z0-9._%+-]+@([A-Z0-9.-]+\.[A-Z]{2,})/i);return m?m[1].toLowerCase():"";}
function analyzeEmail(text){
  if(!String(text||"").trim())return {error:"Paste email headers or choose a local .eml file first."};
  const h=parseHeaders(text);const from=(h.from||[""])[0],reply=(h["reply-to"]||[""])[0],subject=(h.subject||["(no subject)"])[0],auth=(h["authentication-results"]||[]).join(" ").toLowerCase();
  let score=10;const signals=[makeSignal("Observed","PASS","Headers parsed locally",`From: ${from||"not present"}. Sender authentication and source server were not independently verified.`)];
  const fd=emailDomain(from),rd=emailDomain(reply);
  if(fd&&rd&&fd!==rd){score+=32;signals.push(makeSignal("Observed","HIGH","From and Reply-To domains differ",`From domain is ${fd}; Reply-To domain is ${rd}. This can be legitimate, but warrants verification.`));}
  if(/(?:spf|dmarc)=fail/.test(auth)){score+=32;signals.push(makeSignal("Unverified supplied header","HIGH","Authentication failure reported",`Pasted Authentication-Results contains a fail result. This app cannot verify who added that header.`));}
  else if(/(?:spf|dmarc)=pass/.test(auth)){signals.push(makeSignal("Unverified supplied header","PASS","Authentication pass reported","Pasted text reports a pass result; this is not independently validated."));}
  if(/urgent|suspend|verify|password|payment|immediately|locked/i.test(subject)){score+=10;signals.push(makeSignal("Heuristic","MEDIUM","Urgency or account wording","Subject contains common urgency or account-action language."));}
  score=Math.min(100,score);const level=severity(score);
  return reportBase({scan_type:"email",source:"Email header review",target:`${subject} — ${from||"Unknown sender"}`,hostname:fd||"email",score,level,verdict:level==="high"?"Email indicators need investigation":"Review email source and context",
    purpose:"Local inspection of supplied email text; no mailbox connection or trusted-server verification occurred.",
    action:"Do not reply or open attachments based only on this report. Verify with the sender through a separate known channel.",
    signals,meta:[["From domain",fd||"Not found"],["Reply-To domain",rd||"Not found"],["Auth header","User-supplied / unverified"],["Remote content","Not loaded"]]
  });
}
function analyzeMessage(text){
  if(!String(text||"").trim())return {error:"Paste a message first."};
  const urls=text.match(/https?:\/\/[^\s<>"']+/gi)||[];const phones=text.match(/(?:\+\d[\d\s().-]{7,}\d|\b\d{10,13}\b)/g)||[];
  let score=10;const signals=[makeSignal("Observed","PASS","Message inspected locally",`Found ${urls.length} link(s) and approximately ${phones.length} phone-like string(s).`)];
  if(urls.length){score+=22;signals.push(makeSignal("Observed","MEDIUM","External link included",`First extracted link: ${urls[0]}. It was not opened or followed.`));}
  if(/disconnect|electricity|power|kyc|block|suspend|parcel|customs|penalty|urgent|account locked/i.test(text)){score+=32;signals.push(makeSignal("Heuristic","HIGH","Urgency or service-threat wording","The message includes common pressure tactics. Evaluate the sender through a known channel."));}
  if(/otp|pin|password|bank details|remote access|screen share/i.test(text)){score+=20;signals.push(makeSignal("Heuristic","HIGH","Sensitive information requested","Never share a one-time code, payment PIN, or password with an unsolicited contact."));}
  score=Math.min(100,score);const level=severity(score);
  return reportBase({scan_type:"message",source:"SMS & chat triage",target:text.slice(0,110)+(text.length>110?"…":""),hostname:urls[0]||"message",score,level,verdict:level==="high"?"Message contains high-risk social-engineering cues":"Review message context before acting",
    purpose:"Local text-only review. Links and phone numbers were extracted but not contacted.",
    action:"Do not tap urgent links or call unverified numbers. Redact personal details before sharing the message.",
    signals,meta:[["Links found",String(urls.length)],["Phone-like strings",String(phones.length)],["Network requests","None"],["PII storage","Not added unless saved to case"]]
  });
}
function analyzeCall(text){
  if(!String(text||"").trim())return {error:"Paste a call transcript first."};
  let score=10;const signals=[makeSignal("Observed","PASS","Transcript reviewed",`${text.trim().split(/\s+/).length} words. Audio, voice identity, and deepfake authenticity were not analyzed.`)];
  if(/digital arrest|cyber crime|narcotics|warrant|police|customs|aadhaar/i.test(text)){score+=42;signals.push(makeSignal("Heuristic","HIGH","Law-enforcement impersonation cue","Real agencies do not conduct arrests or demand transfers through a video call."));}
  if(/anydesk|teamviewer|quicksupport|screen share|otp|one-time password/i.test(text)){score+=38;signals.push(makeSignal("Heuristic","HIGH","Remote access or OTP request","Do not install remote-control tools or share one-time codes at a caller’s request."));}
  score=Math.min(100,score);const level=severity(score);
  return reportBase({scan_type:"call transcript",source:"Call transcript triage",target:text.slice(0,110)+(text.length>110?"…":""),hostname:"transcript",score,level,verdict:level==="high"?"Transcript contains coercion indicators":"No matching coercion cues found locally",
    purpose:"Text-only social-engineering review; no acoustic or speaker-authenticity analysis.",
    action:level==="high"?"End the call and contact the relevant organization using a number you already trust.":"No matching phrases were found; that does not verify the caller.",
    signals,meta:[["Audio analysis","Not performed"],["Word count",String(text.trim().split(/\s+/).length)],["Voice identity","Unverified"],["Processing","Local text"]]
  });
}
async function sha256(bytes){
  try{if(globalThis.crypto?.subtle){const hash=await crypto.subtle.digest("SHA-256",bytes);return Array.from(new Uint8Array(hash),b=>b.toString(16).padStart(2,"0")).join("");}}catch{}
  return "";
}
async function analyzeFile(file){
  if(!file)return {error:"Choose a file first."};
  if(file.size>50*1024*1024)return {error:"File exceeds the 50 MB inspection limit."};
  $("file-state").textContent=`Reading ${file.name} locally…`;
  try{
    const bytes=new Uint8Array(await file.arrayBuffer());const sample=bytes.subarray(0,Math.min(bytes.length,2*1024*1024));
    const text=new TextDecoder("windows-1252").decode(sample);const lowerName=file.name.toLowerCase();
    const hex=Array.from(bytes.subarray(0,12),b=>b.toString(16).padStart(2,"0").toUpperCase()).join(" ");
    const zip=bytes[0]===0x50&&bytes[1]===0x4b;let score=5;
    const signals=[makeSignal("Observed","PASS","Read-only file metadata",`Read ${file.name} (${file.size.toLocaleString()} bytes). No file was executed.`)];
    if(/\.(pdf|docx?|xlsx?|jpg)\.(exe|apk|scr|bat|vbs)$/i.test(lowerName)){score+=45;signals.push(makeSignal("Observed","HIGH","Double-extension filename","Filename ends with a document-like extension followed by an executable-like extension."));}
    if(zip){signals.push(makeSignal("Observed","PASS","ZIP-family signature","Archive contents were not extracted; static text scanning can miss compressed content."));}
    if(/vbaProject\.bin/i.test(text)){score+=35;signals.push(makeSignal("Observed","HIGH","VBA macro marker visible","A VBA project marker appears in bytes scanned. Macro behavior was not analyzed."));}
    if(/AndroidManifest\.xml|RECEIVE_SMS|READ_SMS|BIND_ACCESSIBILITY_SERVICE|REQUEST_INSTALL_PACKAGES/i.test(text)){score+=30;signals.push(makeSignal("Observed","HIGH","Android-related marker visible","A manifest or sensitive-permission string is visible in the scanned bytes. APK manifests are not decoded."));}
    if(/\/JavaScript|\/JS\b|\/OpenAction|\/Launch\b|\/EmbeddedFile/i.test(text)&&/\.pdf$/i.test(lowerName)){score+=25;signals.push(makeSignal("Observed","HIGH","PDF active-content marker","A PDF-related active-content token appears in scanned bytes; this is a clue, not a verdict."));}
    const links=(text.match(/https?:\/\/[a-z0-9.-]+\.[a-z]{2,}[^\s"'<>]*/gi)||[]).slice(0,4);
    if(links.length){score+=12;signals.push(makeSignal("Observed","MEDIUM","URL-like string in file",`Found ${links.length} URL-like string(s) in the scanned bytes. They were not opened.`));}
    const hash=await sha256(bytes);const level=severity(Math.min(100,score));$("file-state").textContent=`Loaded ${file.name} · ${file.size.toLocaleString()} bytes`;
    return reportBase({scan_type:"file",source:"Local file triage",target:file.name,hostname:file.name,score:Math.min(100,score),level,
      verdict:level==="high"?"Static indicators need review":"Limited static review completed",
      purpose:"Bounded byte and filename checks only; this is not malware analysis and cannot establish file safety.",
      action:level==="high"?"Do not install, execute, or enable macros until verified through trusted security tooling.":"No matching local markers found in scanned bytes; contents may be compressed or otherwise missed.",
      signals,sha256:hash||"",meta:[["File size",`${file.size.toLocaleString()} bytes`],["Header bytes",hex||"Unavailable"],["Archive extraction","Not performed"],["Bytes scanned",`${sample.length.toLocaleString()} max`],["SHA-256",hash?"Computed from actual file bytes":"Unavailable in this browser context"]]
    });
  }catch(e){$("file-state").textContent="Could not read file.";return {error:"The browser could not read that file."};}
}
function policyFor(host){return state.rules.find(r=>host&&(host===r.domain||(r.mode==="subdomains"&&host.endsWith("."+r.domain))))||null;}
function render(data){
  if(!data)return;
  if(data.error){alertInput(data.error);return;}
  clearAlert();currentReport=data;
  const badge=$("rep-badge");badge.className="badge "+data.level;badge.textContent=data.level==="high"?"HIGH INDICATORS":data.level==="medium"?"REVIEW":"LOW SIGNAL";
  $("rep-title").textContent=data.verdict;$("rep-target").textContent=data.target;
  $("rep-score").textContent=String(data.score);$("score-fill").style.width=data.score+"%";
  $("report-empty").hidden=true;$("report-body").hidden=false;
  $("rep-purpose").textContent=data.purpose;$("rep-action").textContent=data.action;
  const policy=data.scan_type==="url"?policyFor(data.hostname):null;
  const policyEl=$("rep-policy");policyEl.hidden=!policy;
  if(policy)policyEl.textContent=`Local policy: ${policy.action} (${policy.domain}). This is your personal rule, not threat intelligence; the technical score is unchanged.`;
  const meta=$("rep-meta");meta.replaceChildren();
  (data.meta||[]).forEach(([k,v])=>{const box=document.createElement("div");box.className="meta";const s=document.createElement("span");s.textContent=k;const b=document.createElement("b");b.textContent=v;box.append(s,b);meta.append(box);});
  const list=$("rep-signals");list.replaceChildren();
  (data.signals||[]).forEach(sig=>{const item=document.createElement("div");item.className="signal";item.dataset.severity=sig.severity;const dot=document.createElement("i");dot.className="signal-dot";const content=document.createElement("div");const title=document.createElement("strong");title.textContent=sig.title;const detail=document.createElement("p");detail.textContent=sig.detail;content.append(title,detail);const kind=document.createElement("span");kind.className="signal-kind";kind.textContent=sig.type;item.append(dot,content,kind);list.append(item);});
  $("rep-hash").textContent=data.sha256?`SHA-256 (file bytes): ${data.sha256}`:"";
  $("review-json").value=JSON.stringify(data,null,2);
}
function switchTab(id){
  document.querySelectorAll(".tab").forEach(b=>b.setAttribute("aria-selected",String(b.dataset.tab===id)));
  document.querySelectorAll(".module").forEach(p=>{if(p.id.startsWith("mod-"))p.hidden=p.id!==id;});
}
function runAuto(value){
  const v=String(value||"").trim();if(!v){alertInput("Paste something to analyze first.");return;}
  if(/^upi:\/\//i.test(v)){render(analyzeUpi(v));return;}
  if(/^[a-f0-9]{64}$/i.test(v)){render(reportBase({scan_type:"hash",source:"SHA-256 format check",target:v,score:0,level:"low",verdict:"Valid SHA-256 format; reputation not checked",purpose:"The value has 64 hexadecimal characters. No file was hashed and no external index was queried.",action:"To hash a file, use the local File module. This format check does not identify the file.",signals:[makeSignal("Observed","PASS","Digest format valid","No reputation lookup was performed.")],meta:[["Digest type","SHA-256 format"],["External query","None"],["File match","Not checked"]]}));return;}
  if(/^(from|received|authentication-results|return-path):/im.test(v)){render(analyzeEmail(v));return;}
  if(v.split(/\s+/).length>=6&&!/^(https?:\/\/)?[^\s/]+\.[^\s/]+\/?$/i.test(v)){render(analyzeMessage(v));return;}
  render(analyzeUrl(v));
}
function addToCase(){
  if(!currentReport)return;
  if(state.items.length>=50){toast("Case limit reached (50 artifacts).");return;}
  state.items.push(JSON.parse(JSON.stringify(currentReport)));saveState();renderCase();toast("Added to local case.");
}
function renderCase(){
  $("case-count").textContent=String(state.items.length);$("case-count-label").textContent=`· ${state.items.length} artifacts`;
  $("case-title").value=state.caseTitle;$("case-notes").value=state.notes;
  const list=$("case-list");list.replaceChildren();
  if(!state.items.length){const e=document.createElement("div");e.className="case-empty";e.textContent="No artifacts yet. Add a report to group it in this local case.";list.append(e);return;}
  state.items.forEach((item,i)=>{const row=document.createElement("div");row.className="case-item";const label=document.createElement("span");label.className="case-label";label.textContent=`${i+1}. [${item.scan_type||"item"}] ${item.target||"Artifact"}`;const del=document.createElement("button");del.className="button small subtle";del.type="button";del.textContent="×";del.setAttribute("aria-label",`Remove artifact ${i+1}`);del.addEventListener("click",()=>{state.items.splice(i,1);saveState();renderCase();});row.append(label,del);list.append(row);});
}
function redact(text){
  return text.replace(/[A-Z0-9._%+-]+@[A-Z0-9.-]+\.[A-Z]{2,}/gi,"[REDACTED-EMAIL]")
    .replace(/\+\d[\d\s().-]{7,}\d/g,"[REDACTED-PHONE]");
}
function download(name,text,type="application/json"){
  const blob=new Blob([text],{type});const url=URL.createObjectURL(blob);const a=document.createElement("a");a.href=url;a.download=name;a.click();setTimeout(()=>URL.revokeObjectURL(url),1200);
}
function uuid(){
  if(crypto?.randomUUID)return crypto.randomUUID();
  return "xxxxxxxx-xxxx-4xxx-yxxx-xxxxxxxxxxxx".replace(/[xy]/g,c=>{const r=Math.random()*16|0;return(c==="x"?r:(r&3|8)).toString(16);});
}
function escapeStix(s){return String(s).replace(/\\/g,"\\\\").replace(/'/g,"\\'");}

document.querySelectorAll(".tab").forEach(b=>b.addEventListener("click",()=>switchTab(b.dataset.tab)));
$("omnibox-form").addEventListener("submit",e=>{e.preventDefault();runAuto($("omnibox").value);});
document.addEventListener("keydown",e=>{if((e.metaKey||e.ctrlKey)&&e.key.toLowerCase()==="k"){e.preventDefault();$("omnibox").focus();$("omnibox").select();}if(e.key==="Escape")document.querySelectorAll(".modal-back").forEach(m=>m.hidden=true);});
document.querySelectorAll("[data-url]").forEach(b=>b.addEventListener("click",()=>{$("omnibox").value=b.dataset.url;runAuto(b.dataset.url);}));
$("privacy-toggle").addEventListener("click",()=>{$("privacy-note").hidden=!$("privacy-note").hidden;});

$("upi-scam-sample").addEventListener("click",()=>{$("qr-payload").value="upi://pay?pa=cashback.bonus@oksbi&pn=Reward%20Claim&am=2500&cu=INR&tn=Claim%20Cashback";});
$("upi-safe-sample").addEventListener("click",()=>{$("qr-payload").value="upi://pay?pa=campus.cafe@okicici&pn=Campus%20Cafe&mc=5812&cu=INR";});
$("analyze-qr").addEventListener("click",()=>render(analyzeUpi($("qr-payload").value)));

$("email-sample").addEventListener("click",()=>{$("email-input").value="From: Security Desk <alerts@paypal.com>\\nReply-To: support@paypa1-verify.example.test\\nSubject: Account Restricted\\nAuthentication-Results: spf=fail; dmarc=fail";});
$("analyze-email").addEventListener("click",()=>render(analyzeEmail($("email-input").value)));
$("eml-file").addEventListener("change",async e=>{const f=e.target.files?.[0];if(!f)return;if(f.size>5*1024*1024){alertInput("Email file exceeds 5 MB.");return;}try{$("email-input").value=await f.text();render(analyzeEmail($("email-input").value));}catch{alertInput("Could not read that email file.");}});

$("sms-power-sample").addEventListener("click",()=>{$("sms-input").value="Your electricity will be disconnected tonight. Update your bill now at http://power-update.example.test and call +1-202-555-0104.";});
$("sms-courier-sample").addEventListener("click",()=>{$("sms-input").value="Your parcel is held due to an incomplete address. Confirm delivery now at http://parcel-check.example.test.";});
$("redact-sms").addEventListener("click",()=>{$("sms-input").value=redact($("sms-input").value);toast("Best-effort masking applied locally.");});
$("analyze-sms").addEventListener("click",()=>render(analyzeMessage($("sms-input").value)));
$("call-sample").addEventListener("click",()=>{$("call-input").value="This is Cyber Crime Branch. You are under Digital Arrest. Install AnyDesk and read me the OTP to clear your case.";});
$("analyze-call").addEventListener("click",()=>render(analyzeCall($("call-input").value)));

$("audio-file").addEventListener("change",e=>{const f=e.target.files?.[0];if(!f)return;if(audioUrl)URL.revokeObjectURL(audioUrl);audioUrl=URL.createObjectURL(f);$("audio-player").src=audioUrl;$("audio-player").hidden=false;toast("Audio loaded for local playback only.");});
$("local-file").addEventListener("change",async e=>{const f=e.target.files?.[0];if(f)render(await analyzeFile(f));});
$("file-drop").addEventListener("dragover",e=>{e.preventDefault();$("file-drop").classList.add("dragover");});
$("file-drop").addEventListener("dragleave",()=> $("file-drop").classList.remove("dragover"));
$("file-drop").addEventListener("drop",async e=>{e.preventDefault();$("file-drop").classList.remove("dragover");const f=e.dataTransfer.files?.[0];if(f)render(await analyzeFile(f));});
$("file-demo").addEventListener("click",async()=>{const f=new File(["Example text fixture. No executable content."],"sample-note.txt",{type:"text/plain"});render(await analyzeFile(f));});

$("add-case-item").addEventListener("click",addToCase);
$("case-title").addEventListener("input",e=>{state.caseTitle=e.target.value.slice(0,140);saveState();});
$("case-notes").addEventListener("input",e=>{state.notes=e.target.value.slice(0,12000);saveState();});
$("jump-case").addEventListener("click",()=>$("case-workspace").scrollIntoView({behavior:"smooth",block:"center"}));
$("export-case").addEventListener("click",()=>{
  const obj={case_title:state.caseTitle,exported_at_utc:new Date().toISOString(),analyst_notes:state.notes,total_artifacts:state.items.length,artifacts:state.items};
  let text=JSON.stringify(obj,null,2);if(state.autoRedact)text=redact(text);download("phishlens-case.json",text);toast(state.autoRedact?"Exported with best-effort masking.":"Case JSON downloaded.");
});
$("clear-case").addEventListener("click",()=>{state.items=[];saveState();renderCase();});
$("copy-defanged").addEventListener("click",async()=>{
  if(!currentReport)return;const value=String(currentReport.target||"").replace(/^https?:\/\//i,m=>m.toLowerCase().replace("http","hxxp")).replace(/\./g,"[.]");
  try{await navigator.clipboard.writeText(value);toast("Defanged text copied.");}catch{toast(value);}
});
$("review-export").addEventListener("click",()=>{$("review-json").value=JSON.stringify(currentReport,null,2);$("review-redact").checked=state.autoRedact;$("review-status").textContent="";$("review-modal").hidden=false;});
$("download-reviewed").addEventListener("click",()=>{
  try{let text=$("review-json").value;JSON.parse(text);if($("review-redact").checked)text=redact(text);JSON.parse(text);download("phishlens-reviewed-report.json",text);$("review-status").textContent="Reviewed JSON downloaded.";}
  catch{$("review-status").textContent="Invalid JSON. Fix the text before downloading.";}
});
$("download-stix").addEventListener("click",()=>{
  if(!currentReport||currentReport.scan_type!=="url"){$("review-status").textContent="URL indicator export is available only for a URL report.";return;}
  const now=new Date().toISOString();const val=escapeStix(currentReport.target);
  const bundle={type:"bundle",id:"bundle--"+uuid(),objects:[{type:"indicator",spec_version:"2.1",id:"indicator--"+uuid(),created:now,modified:now,name:currentReport.verdict,description:"Generated by PhishLens local heuristic triage; unverified indicator.",pattern:`[url:value = '${val}']`,pattern_type:"stix",valid_from:now}]};
  download("phishlens-url-indicator.json",JSON.stringify(bundle,null,2),"application/stix+json");
});
$("print-report").addEventListener("click",()=>window.print());

$("open-settings").addEventListener("click",()=>$("settings-modal").hidden=false);
document.querySelectorAll("[data-close]").forEach(b=>b.addEventListener("click",()=>$(`${b.dataset.close}`).hidden=true));
document.querySelectorAll(".modal-back").forEach(m=>m.addEventListener("click",e=>{if(e.target===m)m.hidden=true;}));
document.querySelectorAll("[data-theme]").forEach(b=>b.addEventListener("click",()=>{state.theme=b.dataset.theme;setTheme();saveState();}));
$("auto-redact").addEventListener("change",e=>{state.autoRedact=e.target.checked;saveState();});
function renderRules(){
  const list=$("rule-list");list.replaceChildren();
  if(!state.rules.length){const n=document.createElement("div");n.className="note";n.textContent="No personal rules added.";list.append(n);return;}
  state.rules.forEach((r,i)=>{const row=document.createElement("div");row.className="rule-row";const text=document.createElement("code");text.textContent=`${r.action} · ${r.domain} (${r.mode})`;const del=document.createElement("button");del.className="button small subtle";del.type="button";del.textContent="Remove";del.addEventListener("click",()=>{state.rules.splice(i,1);saveState();renderRules();});row.append(text,del);list.append(row);});
}
function addRule(action){
  let raw=$("rule-domain").value.trim().toLowerCase();if(!raw){toast("Enter a hostname first.");return;}
  try{if(raw.includes("://"))raw=new URL(raw).hostname;else raw=new URL("https://"+raw).hostname;}catch{toast("Enter a valid hostname.");return;}
  const mode=$("rule-mode").value;state.rules=state.rules.filter(r=>r.domain!==raw);state.rules.unshift({domain:raw,mode,action});state.rules=state.rules.slice(0,100);$("rule-domain").value="";saveState();renderRules();toast("Personal rule saved.");
}
$("rule-allow").addEventListener("click",()=>addRule("ALLOW"));
$("rule-block").addEventListener("click",()=>addRule("BLOCK"));
$("reset-data").addEventListener("click",()=>{
  if(!confirm("Clear PhishLens local data and reset this workspace?"))return;
  localStorage.removeItem(STORE);state=defaults();currentReport=null;setTheme();renderCase();renderRules();
  $("auto-redact").checked=false;$("report-body").hidden=true;$("report-empty").hidden=false;
  $("rep-badge").className="badge";$("rep-badge").textContent="READY";$("rep-title").textContent="Your report will appear here";$("rep-target").textContent="Paste an indicator or choose a module to begin.";$("rep-score").textContent="—";$("score-fill").style.width="0%";
  $("settings-modal").hidden=true;toast("Local data cleared.");
});

let detector=null;
async function stopCamera(){
  if(scanFrame)cancelAnimationFrame(scanFrame);scanFrame=0;
  if(stream){stream.getTracks().forEach(t=>t.stop());stream=null;}
  $("qr-video").srcObject=null;$("qr-start").disabled=false;$("qr-stop").disabled=true;
}
$("qr-start").addEventListener("click",async()=>{
  if(!("BarcodeDetector" in window)){ $("qr-status").textContent="This browser does not support native QR decoding.";return;}
  if(!navigator.mediaDevices?.getUserMedia){$("qr-status").textContent="Camera access is unavailable. Use an image or paste the QR payload.";return;}
  try{
    detector=new BarcodeDetector({formats:["qr_code"]});stream=await navigator.mediaDevices.getUserMedia({video:{facingMode:"environment"}});
    $("qr-video").srcObject=stream;await $("qr-video").play();$("qr-start").disabled=true;$("qr-stop").disabled=false;$("qr-status").textContent="Camera active; point it at a QR code.";
    const tick=async()=>{if(!stream)return;try{const found=await detector.detect($("qr-video"));if(found.length){$("qr-payload").value=found[0].rawValue;await stopCamera();$("qr-status").textContent="QR decoded locally.";render(analyzeUpi(found[0].rawValue));return;}}catch{}scanFrame=requestAnimationFrame(tick);};tick();
  }catch{$("qr-status").textContent="Camera permission denied or unavailable.";await stopCamera();}
});
$("qr-stop").addEventListener("click",stopCamera);
window.addEventListener("pagehide",()=>{stopCamera();if(audioUrl)URL.revokeObjectURL(audioUrl);});
$("qr-image").addEventListener("change",async e=>{
  const f=e.target.files?.[0];if(!f)return;
  if(!("BarcodeDetector" in window)||!window.createImageBitmap){$("qr-status").textContent="Native image QR decoding is unavailable in this browser.";return;}
  try{const bitmap=await createImageBitmap(f);const d=new BarcodeDetector({formats:["qr_code"]});const codes=await d.detect(bitmap);bitmap.close();if(!codes.length){$("qr-status").textContent="No QR code found in that image.";return;}$("qr-payload").value=codes[0].rawValue;$("qr-status").textContent="QR decoded locally.";render(analyzeUpi(codes[0].rawValue));}
  catch{$("qr-status").textContent="Could not decode this image in the current browser.";}
});
$("auto-redact").checked=state.autoRedact;
loadState();
setTheme();
$("case-title").value=state.caseTitle;$("case-notes").value=state.notes;
$("auto-redact").checked=state.autoRedact;renderCase();renderRules();
})();
