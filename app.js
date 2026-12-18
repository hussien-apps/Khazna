"use strict";
/*PURE_START*/
const KDF_ITERATIONS = 600000;
function b64encode(bytes){
  let s=""; const CH=0x8000;
  for(let i=0;i<bytes.length;i+=CH) s+=String.fromCharCode.apply(null,bytes.subarray(i,i+CH));
  return btoa(s);
}
function b64decode(str){
  const bin=atob(str); const out=new Uint8Array(bin.length);
  for(let i=0;i<bin.length;i++) out[i]=bin.charCodeAt(i);
  return out;
}
function newId(){
  const b=new Uint8Array(16); crypto.getRandomValues(b);
  return Array.from(b,x=>x.toString(16).padStart(2,"0")).join("");
}
async function deriveKey(password,saltBytes,iterations){
  const base=await crypto.subtle.importKey("raw",new TextEncoder().encode(password),"PBKDF2",false,["deriveKey"]);
  return crypto.subtle.deriveKey(
    {name:"PBKDF2",salt:saltBytes,iterations:iterations||KDF_ITERATIONS,hash:"SHA-256"},
    base,{name:"AES-GCM",length:256},false,["encrypt","decrypt"]);
}
const SAFE_ID=/^[A-Za-z0-9_-]{1,64}$/;
function safeId(id,seen){
  let s=String(id||"");
  if(!SAFE_ID.test(s)||(seen&&seen.has(s))) s=newId();
  if(seen)seen.add(s);
  return s;
}
function validateVault(v){
  if(!v||typeof v!=="object"||!Array.isArray(v.items)) throw new Error("بيانات خزنة غير صالحة");
  const seenIds=new Set();
  /* Compat (phase 4 step 1): unknown fields on items, tombstones and the
     vault itself are preserved verbatim, so an older client never deletes
     fields it does not understand (e.g. future history/totp). */
  v.items=v.items.filter(it=>it&&typeof it==="object"&&typeof it.title==="string").map(it=>{
    const o=Object.assign({},it);
    o.id=safeId(it.id,seenIds);o.title=it.title;o.url=String(it.url||"");
    o.username=String(it.username||"");o.password=effectivePassword(it);
    o.notes=String(it.notes||"");o.category=String(it.category||"عام");o.favorite=!!it.favorite;
    o.createdAt=it.createdAt||new Date().toISOString();
    o.updatedAt=it.updatedAt||it.createdAt||new Date().toISOString();
    return o;});
  v.deleted=Array.isArray(v.deleted)?v.deleted.filter(d=>d&&SAFE_ID.test(String(d.id||""))&&d.at)
    .map(d=>Object.assign({},d,{id:String(d.id),at:d.at})):[];
  if(typeof v.version!=="number")v.version=1;
  v.updatedAt=v.updatedAt||new Date().toISOString();
  return v;
}
async function encryptWithKey(vault,key,saltB64,iterations){
  const iv=new Uint8Array(12); crypto.getRandomValues(iv);
  const plain=new TextEncoder().encode(JSON.stringify(vault));
  const ct=await crypto.subtle.encrypt({name:"AES-GCM",iv},key,plain);
  return {app:"KHAZNA",kind:"encrypted-vault",version:1,
    kdf:{name:"PBKDF2",hash:"SHA-256",iterations:iterations||KDF_ITERATIONS,salt:saltB64},
    cipher:{name:"AES-GCM",iv:b64encode(iv)},
    ciphertext:b64encode(new Uint8Array(ct)),
    updatedAt:new Date().toISOString()};
}
async function decryptWithKey(envelope,key){
  const pt=await crypto.subtle.decrypt(
    {name:"AES-GCM",iv:b64decode(envelope.cipher.iv)},key,b64decode(envelope.ciphertext));
  return validateVault(JSON.parse(new TextDecoder().decode(pt)));
}
/* ---- compat release (phase 4 step 1): envelope version guard ----
   The envelope-version check is the REAL protection: a client that meets
   a newer envelope than it understands refuses to write over it (cloud or
   local replacement) and asks for an update. The minimum app version in
   app-version.json is only a UX improvement on top of this. Local editing
   of the existing v1 vault stays allowed without sync. */
const SUPPORTED_ENVELOPE_VERSION=1;
const NEWER_ENVELOPE_MSG="خزنتك محدّثة بصيغة أحدث من هذا الإصدار. حدّث خزنة على هذا الجهاز أولًا — لن نكتب فوق بياناتك ولن نمسح شيئًا. يمكنك فتح نسختك المحلية والتحرير محليًا دون مزامنة حتى تحدّث.";
function envelopeVersionOf(env){
  return env&&typeof env.version==="number"?env.version:null;
}
function isNewerEnvelope(env){
  const v=envelopeVersionOf(env);
  return v!==null&&v>SUPPORTED_ENVELOPE_VERSION;
}
function newerEnvelopeError(){
  const e=new Error(NEWER_ENVELOPE_MSG);e.newerEnvelope=true;return e;
}
function assertSupportedEnvelope(env){
  if(isNewerEnvelope(env))throw newerEnvelopeError();
  return env;
}
function cloudNewerBlocked(cloudVersion){
  return typeof cloudVersion==="number"&&cloudVersion>SUPPORTED_ENVELOPE_VERSION;
}
/* Lowest-layer local-save guard: a newer/invalid envelope is never written
   over the local vault. Locally generated v1 envelopes pass. */
function assertCanSaveLocalEnvelope(str){
  if(!str)return true;
  let env;try{env=JSON.parse(str)}catch(e){throw new Error("ملف خزنة غير صالح")}
  assertSupportedEnvelope(env);
  if(!env||env.version!==SUPPORTED_ENVELOPE_VERSION)
    throw new Error("ملف خزنة غير صالح");
  return true;
}
/* Lowest-layer push guard: never upload over a newer cloud envelope.
   gate: "ok"|"min-blocked"|"unreachable"|"unknown". Only a known
   below-minimum version blocks sync; unreachable app-version.json skips
   the minimum check and sync continues (phase 4 step 1.5) — the
   envelope-version check is the real protection. */
function assertCanPushEnvelope(str,cloudVersion,gate){
  assertCanSaveLocalEnvelope(str);
  if(cloudNewerBlocked(cloudVersion))throw newerEnvelopeError();
  if(gate==="min-blocked"){
    const e=new Error("هذا الإصدار أقدم من الحد الأدنى المدعوم — حدّث خزنة أولًا. خزنتك المحلية سليمة ويمكنك فتحها والتحرير محليًا دون مزامنة.");
    e.versionGate=true;throw e;
  }
  return true; /* unreachable/unknown gate: sync continues */
}
function versionGateDecision(o){
  if(!o||!o.fetched)return "unreachable";
  if(typeof o.min==="number"&&o.current<o.min)return "min-blocked";
  return "ok";
}
/* ---- conditional push (phase 4 step 1.5) ----
   updated_at is owned by the server (trigger). The client never sends
   it, never parses it into a Date for comparison: the literal string
   returned by the server is compared and sent back verbatim, query-
   encoded (+ becomes %2B). PATCH is conditional on user_id AND that
   literal updated_at; zero rows = another device wrote first. */
const CONDITIONAL_PUSH_MAX_ATTEMPTS=3;
const SYNC_CONFLICT_MSG="تعارضت المزامنة مع جهاز آخر أكثر من مرة — تعديلك محفوظ على هذا الجهاز ولم يُكتب فوق نسخة السحابة. حاول المزامنة مرة أخرى.";
function encodeQueryValue(v){return encodeURIComponent(String(v))}
function conditionalPatchPath(uid,updatedAt){
  return "/rest/v1/khazna_vault?user_id=eq."+encodeQueryValue(uid)+
    "&updated_at=eq."+encodeQueryValue(updatedAt);
}
function syncConflictError(){
  const e=new Error(SYNC_CONFLICT_MSG);e.syncConflict=true;return e;
}
/* Generic conditional-write loop, transport injected for tests.
   o.fetchRow() -> {data,updated_at}|null (throws newer-envelope)
   o.write(row,str) -> {updatedAt} on success, {conflict:true} on zero
     rows / insert key race; throws on network/other errors.
   o.merge(row,str) -> merged envelope string (throws if undecryptable)
   o.baseline: last known server updated_at literal, or null.
   A fetched row that diverged from baseline is merged BEFORE writing,
   so a fresh fetch can never silently overwrite another device. */
async function conditionalPushLoop(o){
  let str=o.str;
  let row=await o.fetchRow();
  if(row&&row.data!==str&&row.updated_at!==o.baseline)
    str=await o.merge(row,str);
  for(let attempt=1;attempt<=CONDITIONAL_PUSH_MAX_ATTEMPTS;attempt++){
    const res=await o.write(row,str);
    if(res&&res.updatedAt)return {str,updatedAt:res.updatedAt,attempts:attempt};
    if(attempt===CONDITIONAL_PUSH_MAX_ATTEMPTS)break;
    row=await o.fetchRow();
    if(row&&row.data===str)
      return {str,updatedAt:row.updated_at,attempts:attempt};
    if(row)str=await o.merge(row,str);
  }
  throw syncConflictError();
}
/* ---- light change check (phase 4 step 1.6, read-only) ----
   Periodic checks fetch select=updated_at only and compare the server
   literal verbatim (never parsed into a Date) with the last known
   value. known === null means "no known value yet" (first run) and
   forces one full fetch; known === "" means "row known missing", so a
   still-missing row is not a change. The check itself never writes
   and never touches the cloud-newer state: a detected change goes
   through the existing full fetch with its envelope-version guard. */
const LIGHT_CHECK_BASE_MS=30000;
const LIGHT_CHECK_MAX_BACKOFF_MS=300000;
function lightCheckPath(uid){
  return "/rest/v1/khazna_vault?select=updated_at&user_id=eq."+
    encodeQueryValue(uid);
}
function lightCheckDecision(known,remote){
  if(known===null||known===undefined)return "fetch";
  if(remote===null||remote===undefined)return known===""?"none":"fetch";
  return remote===known?"none":"fetch"; /* literal, microsecond-exact */
}
/* Delay before the next periodic check: ~30s with small jitter so
   devices do not align; silent exponential backoff on network failure
   (60s, 120s, ... capped at 5min), reset by the caller on success.
   jitter01 is injected (Math.random in the app) for tests. */
function lightCheckDelay(failures,jitter01){
  const j=Math.min(1,Math.max(0,typeof jitter01==="number"?jitter01:0));
  if(!failures||failures<1)return Math.round(27000+j*6000);
  const base=Math.min(LIGHT_CHECK_BASE_MS*Math.pow(2,failures),
    LIGHT_CHECK_MAX_BACKOFF_MS);
  return Math.round(base+j*5000);
}
/* Pure gate for running a light check now. Hidden tab, offline, busy
   sync/upload, an in-flight check, or a focus+visibility double-fire
   inside 3s all skip without any request. */
function shouldLightCheck(o){
  if(!o||!o.hasSession||!o.hasEnvelope)return false;
  if(!o.visible||!o.online)return false;
  if(o.uploading||o.syncing||o.inFlight||o.blocked)return false;
  if(typeof o.msSinceLast==="number"&&o.msSinceLast<3000)return false;
  return true;
}
/* Generic light-check loop, transport injected for tests.
   o.fetchUpdatedAt() -> literal string | null (row missing); throws
     on network failure (caller backs off silently).
   o.fullSync() -> existing full fetch/sync path (envelope guard).
   o.known: last known literal, "" for known-missing, null unknown.
   Returns "none" (no full fetch) or "fetch" (full sync ran once). */
async function lightCheckLoop(o){
  const remote=await o.fetchUpdatedAt();
  if(lightCheckDecision(o.known,remote)==="none")return "none";
  await o.fullSync();
  return "fetch";
}
function checkEnvelope(env){
  if(env&&env.app==="KHAZNA"&&env.kind==="encrypted-vault")assertSupportedEnvelope(env);
  if(!env||env.app!=="KHAZNA"||env.kind!=="encrypted-vault"||env.version!==1||!env.kdf||!env.cipher||
     typeof env.ciphertext!=="string"||typeof env.kdf.salt!=="string"||
     typeof env.cipher.iv!=="string"||!(env.kdf.iterations>=100000))
    throw new Error("ملف خزنة غير صالح");
  return env;
}
async function makeEnvelope(vault,password){
  const salt=new Uint8Array(32); crypto.getRandomValues(salt);
  const saltB64=b64encode(salt);
  const key=await deriveKey(password,salt,KDF_ITERATIONS);
  const envelope=await encryptWithKey(vault,key,saltB64,KDF_ITERATIONS);
  return {envelope,key,saltB64,iterations:KDF_ITERATIONS};
}
async function openEnvelope(envelope,password){
  checkEnvelope(envelope);
  const key=await deriveKey(password,b64decode(envelope.kdf.salt),envelope.kdf.iterations);
  const vault=await decryptWithKey(envelope,key); /* throws on wrong password */
  return {vault,key,saltB64:envelope.kdf.salt,iterations:envelope.kdf.iterations};
}
function secureRandInt(max){
  const limit=Math.floor(4294967296/max)*max;
  const buf=new Uint32Array(1);
  do{ crypto.getRandomValues(buf); }while(buf[0]>=limit);
  return buf[0]%max;
}
function generatePassword(length,opts){
  opts=opts||{};
  const lower="abcdefghijkmnpqrstuvwxyz", upper="ABCDEFGHJKLMNPQRSTUVWXYZ",
        digits="23456789", symbols="!@#$%^&*()-_=+[]{};:,.?";
  const sets=[lower,upper];
  if(opts.digits!==false) sets.push(digits);
  if(opts.symbols) sets.push(symbols);
  const all=sets.join("");
  const len=Math.max(8,Math.min(64,length||16));
  const chars=sets.map(s=>s[secureRandInt(s.length)]);
  while(chars.length<len) chars.push(all[secureRandInt(all.length)]);
  for(let i=chars.length-1;i>0;i--){ const j=secureRandInt(i+1); [chars[i],chars[j]]=[chars[j],chars[i]]; }
  return chars.join("");
}
function mergeVaults(a,b){
  const byId=new Map();
  for(const src of [a,b]) for(const it of (src.items||[])){
    const cur=byId.get(it.id);
    if(!cur||String(it.updatedAt)>String(cur.updatedAt)) byId.set(it.id,it);
  }
  const del=new Map();
  for(const src of [a,b]) for(const d of (src.deleted||[])){
    if(!del.has(d.id)||String(d.at)>String(del.get(d.id).at)) del.set(d.id,d);
  }
  const items=[];
  for(const it of byId.values()){
    const tomb=del.get(it.id);
    if(tomb&&String(tomb.at)>=String(it.updatedAt)) continue;
    items.push(it);
  }
  /* Unknown vault-level fields survive the merge (newer vault wins). */
  const older=String(a.updatedAt||"")>String(b.updatedAt||"")?b:a;
  const newer=older===a?b:a;
  const base=Object.assign({},older,newer);
  base.updatedAt=new Date().toISOString();base.items=items;
  base.deleted=Array.from(del.values());
  if(typeof base.version!=="number")base.version=1;
  return validateVault(base);
}
function syncDecision(o){
  if(!o.localExists&&!o.cloudExists) return "create";
  if(o.localExists&&!o.cloudExists) return "upload";
  if(!o.localExists&&o.cloudExists) return "download";
  if(o.sameEnvelope) return "none";
  if(o.localChanged&&o.cloudChanged) return "conflict";
  if(o.cloudChanged) return "download";
  if(o.localChanged) return "upload";
  return "conflict"; /* differ but no sync baseline: never guess */
}
const SNAPSHOT_MAX=5;
function addSnapshot(list,snap){
  const out=(Array.isArray(list)?list:[]).filter(x=>x&&typeof x.envelope==="string");
  if(out.length&&out[out.length-1].envelope===snap.envelope)return out.slice(-SNAPSHOT_MAX);
  out.push(snap);
  return out.slice(-SNAPSHOT_MAX);
}
function uploadGuardTripped(newCount,lastSyncedCount){
  if(typeof newCount!=="number"||typeof lastSyncedCount!=="number")return false;
  if(lastSyncedCount<=0)return false;
  return newCount===0||newCount<lastSyncedCount*0.5;
}
function cloudUnavailableMessage(status){
  return status>=500?"خدمة السحابة غير متاحة مؤقتًا — خزنتك المحلية سليمة ولم يُمسح أي شيء. حاول مرة أخرى لاحقًا.":null;
}
function envelopeHash(s){
  let h1=5381,h2=52711;
  for(let i=0;i<s.length;i++){const c=s.charCodeAt(i);
    h1=((h1<<5)+h1+c)>>>0; h2=((h2<<5)+h2+c)>>>0;}
  return s.length+":"+h1.toString(36)+":"+h2.toString(36);
}
function effectivePassword(it){
  if(!it)return "";
  let pw=String(it.password||"");
  if(pw)return pw;
  /* alternative known fields (raw/legacy items) */
  const alt=[it.pass,it.pwd,it.secret,it.pin,
    it.login&&it.login.password,it.card&&it.card.number];
  for(const a of alt)if(a)return String(a);
  /* Bitwarden custom fields are appended to notes as "name: value" */
  for(const line of String(it.notes||"").split("\n")){
    const m=line.match(/^\s*([^:：]{1,40})[:：]\s*(\S.*)$/);
    if(m&&/password|passwd|pwd|pin|كلمة السر|كلمة المرور|الرقم السري|رمز الدخول/i.test(m[1]))
      return m[2].trim();
  }
  return "";
}
function vaultHealth(items){
  const counts={};let weak=0;
  for(const it of items||[]){
    const pw=effectivePassword(it);
    if(pw)counts[pw]=(counts[pw]||0)+1;
    if(pw&&(pw.length<12||!/[A-Z]/.test(pw)||!/[a-z]/.test(pw)||!/\d/.test(pw)))weak++;
  }
  let reused=0;for(const k in counts)if(counts[k]>1)reused+=counts[k];
  return {total:(items||[]).length,weak,reused};
}
function parseAuthHash(hash){
  const out={};const h=String(hash||"").replace(/^#/,"");
  if(!h)return out;
  for(const part of h.split("&")){const i=part.indexOf("=");
    if(i>0)out[decodeURIComponent(part.slice(0,i))]=decodeURIComponent(part.slice(i+1).replace(/\+/g," "));}
  return out;
}
function convertBitwarden(data,existingItems){
  if(!data||typeof data!=="object")throw new Error("ملف Bitwarden غير صالح");
  if(data.encrypted)throw new Error("هذا تصدير مشفر — صدّر من Bitwarden بصيغة JSON غير مشفرة ثم استورد، واحذف الملف بعدها");
  const list=Array.isArray(data.items)?data.items:null;
  if(!list)throw new Error("لا توجد عناصر في ملف Bitwarden");
  const folders={};
  for(const f of (Array.isArray(data.folders)?data.folders:[]))
    if(f&&f.id)folders[f.id]=String(f.name||"");
  const keyOf=it=>[it.title,it.username,it.password,it.url]
    .map(x=>String(x||"").trim().toLowerCase()).join("|");
  const seen=new Set((existingItems||[]).map(keyOf));
  const items=[];let duplicates=0,skipped=0;
  const counts={login:0,note:0,card:0,identity:0,other:0};
  const now=new Date().toISOString();
  for(const bw of list){
    if(!bw||typeof bw!=="object"||bw.deletedDate){skipped++;continue}
    const type=bw.type||1;
    let username="",password="",url="",notes=String(bw.notes||"");
    const extra=[];
    if(type===1&&bw.login){
      username=String(bw.login.username||"");password=String(bw.login.password||"");
      const uris=Array.isArray(bw.login.uris)?bw.login.uris:[];
      url=uris.length?String(uris[0].uri||""):"";
      for(const u of uris.slice(1))if(u&&u.uri)extra.push("رابط إضافي: "+u.uri);
      if(bw.login.totp)extra.push("رمز التحقق بخطوتين (TOTP): "+bw.login.totp);
      counts.login++;
    }else if(type===2){counts.note++}
    else if(type===3&&bw.card){
      username=String(bw.card.cardholderName||"");
      password=String(bw.card.number||"");
      if(bw.card.brand)extra.push("نوع البطاقة: "+bw.card.brand);
      if(bw.card.expMonth||bw.card.expYear)extra.push("الانتهاء: "+(bw.card.expMonth||"")+"/"+(bw.card.expYear||""));
      if(bw.card.code)extra.push("رمز الأمان CVV: "+bw.card.code);
      counts.card++;
    }else if(type===4&&bw.identity){
      const idn=bw.identity;username=String(idn.username||idn.email||"");
      const fields=[["الاسم",[idn.firstName,idn.middleName,idn.lastName].filter(Boolean).join(" ")],
        ["الشركة",idn.company],["الإيميل",idn.email],["الهاتف",idn.phone],
        ["العنوان",[idn.address1,idn.address2,idn.address3,idn.city,idn.state,idn.postalCode,idn.country].filter(Boolean).join("، ")],
        ["رقم الهوية/الجواز",idn.passportNumber||idn.licenseNumber||idn.ssn]];
      for(const [k,v] of fields)if(v)extra.push(k+": "+v);
      counts.identity++;
    }else{counts.other++}
    for(const f of (Array.isArray(bw.fields)?bw.fields:[]))
      if(f&&f.name)extra.push(String(f.name)+": "+String(f.value||""));
    if(extra.length)notes=(notes?notes+"\n":"")+extra.join("\n");
    const folder=bw.folderId?folders[bw.folderId]:"";
    const item={id:newId(),title:String(bw.name||"بدون اسم"),url,username,password,notes,
      category:folder||(type===3?"بنوك":"عام"),favorite:!!bw.favorite,
      createdAt:bw.creationDate||now,updatedAt:bw.revisionDate||now};
    const k=keyOf(item);
    if(seen.has(k)){duplicates++;continue}
    seen.add(k);items.push(item);
  }
  return {items,duplicates,skipped,counts,total:list.length};
}


/* ---- Google Password Manager CSV import/update (pure, testable) ----
   File is read locally only. Existing items match by site domain/package
   + username (www/case normalized): differing passwords update, identical
   stay, new accounts are added, nothing is ever deleted. */
function googleHostOf(s){
  if(!s)return "";
  let t=String(s).trim().toLowerCase();
  t=t.replace(/^[a-z][a-z0-9+.-]*:\/\//,"");
  t=t.split(/[\/?#\s]/)[0];
  if(t.includes("@"))t=t.slice(t.lastIndexOf("@")+1);
  if(t.includes(":"))t=t.slice(0,t.indexOf(":"));
  if(t.startsWith("www."))t=t.slice(4);
  if(!/^[a-z0-9-]+(\.[a-z0-9-]+)+$/.test(t))return "";
  if(!/^[a-z]{2,}$/.test(t.slice(t.lastIndexOf(".")+1)))return "";
  return t;
}
function googlePackageOf(u){
  const m=/^androidapp:\/\/([^\/?#\s]+)/i.exec(String(u||"").trim());
  if(!m)return "";
  const pkg=m[1].toLowerCase();
  return /^[a-z][a-z0-9_]*(\.[a-z][a-z0-9_]*)+$/.test(pkg)?pkg:"";
}
function googleDerivedDomain(pkg){
  const labels=pkg.split(".");
  if(labels.length>=2&&/^(com|org|net|io|co|app|sa|eg|ae|me|info)$/.test(labels[0])){
    const cand=labels[1]+"."+labels[0];
    if(googleHostOf(cand))return cand;
  }
  return "";
}
function googleKeysOf(title,url,username){
  const bases=new Set();
  const pkg=googlePackageOf(url);
  if(pkg){
    bases.add("pkg:"+pkg);
    const d=googleDerivedDomain(pkg);
    if(d)bases.add("host:"+d);
  }else{
    const h=googleHostOf(url);
    if(h)bases.add("host:"+h);
  }
  const th=googleHostOf(title);
  if(th)bases.add("host:"+th);
  const norm=x=>String(x||"").trim().toLowerCase().replace(/\s+/g," ");
  if(!bases.size)bases.add("name:"+norm(title));
  const user=norm(username);
  return Array.from(bases,b=>b+"\n"+user);
}
function parseCsv(text){
  if(text==null)throw new Error("ملف فارغ");
  let s=String(text);
  if(s.charCodeAt(0)===0xFEFF)s=s.slice(1);
  /* delimiter from header line, outside quotes */
  let comma=0,semi=0,tab=0,q=false;
  for(let i=0;i<s.length;i++){
    const c=s[i];
    if(c==='"')q=!q;
    else if(!q&&(c==="\n"||c==="\r"))break;
    else if(!q&&c===",")comma++;
    else if(!q&&c===";")semi++;
    else if(!q&&c==="\t")tab++;
  }
  const delim=(semi>comma&&semi>=tab)?";":(tab>comma&&tab>semi)?"\t":",";
  const rows=[];let row=[],f="",inQuotes=false,fieldStart=true,dirty=false;
  for(let i=0;i<s.length;i++){
    const c=s[i];
    if(inQuotes){
      if(c==='"'){
        if(s[i+1]==='"'){f+='"';i++}else inQuotes=false;
      }else f+=c;
      continue;
    }
    if(c==='"'&&fieldStart){inQuotes=true;fieldStart=false;dirty=true}
    else if(c===delim){row.push(f);f="";fieldStart=true;dirty=true}
    else if(c==="\r"||c==="\n"){
      if(c==="\r"&&s[i+1]==="\n")i++;
      row.push(f);f="";fieldStart=true;rows.push(row);row=[];dirty=false;
    }else{f+=c;fieldStart=false;dirty=true}
  }
  if(inQuotes)throw new Error("ملف CSV تالف — علامة اقتباس غير مغلقة");
  if(dirty||f||row.length){row.push(f);rows.push(row)}
  return rows;
}
function planGoogleImport(text,existingItems,now){
  const rows=parseCsv(text);
  if(!rows.length)throw new Error("ملف Google Passwords فارغ");
  const col={};
  rows[0].forEach((h,i)=>{
    const key=String(h).replace(/\uFEFF/g,"").trim().toLowerCase().replace(/[\s_-]+/g,"");
    const map={name:"name",title:"name",site:"name",sitename:"name",
      url:"url",website:"url",weburl:"url",link:"url",
      username:"username",user:"username",login:"username",email:"username",account:"username",
      password:"password",pass:"password",pwd:"password",
      note:"note",notes:"note",comment:"note"};
    if(map[key]&&!(map[key] in col))col[map[key]]=i;
  });
  if(!("password" in col)||(!("url" in col)&&!("name" in col)))
    throw new Error("هذا ليس ملف Google Passwords (CSV) — الأعمدة المتوقعة: name,url,username,password,note");
  const stamp=now||new Date().toISOString();
  const items=(existingItems||[]).map(it=>Object.assign({},it));
  const byKey=new Map();
  const register=(keys,work)=>{
    for(const k of keys){
      if(!byKey.has(k))byKey.set(k,[]);
      byKey.get(k).push(work);
    }
  };
  for(const it of items)
    register(googleKeysOf(it.title,it.url,it.username),
      {item:it,current:effectivePassword(it),isNew:false});
  const counts={total:0,added:0,updated:0,unchanged:0,invalid:0};
  const field=(row,key)=>(key in col&&col[key]<row.length)?row[col[key]]:"";
  for(let r=1;r<rows.length;r++){
    const row=rows[r].slice();
    if(row.every(f=>!String(f).trim()))continue;
    counts.total++;
    if(row.length>rows[0].length){counts.invalid++;continue}
    while(row.length<rows[0].length)row.push("");
    const name=field(row,"name").trim(),url=field(row,"url").trim(),
      username=field(row,"username").trim(),password=field(row,"password"),
      note=field(row,"note").trim();
    if(!password||(!name&&!url)){counts.invalid++;continue}
    const keys=googleKeysOf(name,url,username);
    const found=new Set();
    for(const k of keys)for(const w of byKey.get(k)||[])found.add(w);
    if(!found.size){
      const pkg=googlePackageOf(url);
      const title=name||(pkg?(googleDerivedDomain(pkg)||pkg):(googleHostOf(url)||url));
      const item={id:newId(),title,url,username,password,notes:note,
        category:"عام",favorite:false,createdAt:stamp,updatedAt:stamp};
      items.push(item);counts.added++;
      register(keys,{item,current:password,isNew:true});
      continue;
    }
    let anyDiff=false;
    for(const w of found)if(w.current!==password)anyDiff=true;
    if(!anyDiff){counts.unchanged++;continue}
    counts.updated++;
    for(const w of found){
      if(w.current===password)continue;
      w.current=password;
      w.item.password=password;
      w.item.updatedAt=stamp;
      if(!String(w.item.url||"").trim()&&url)w.item.url=url;
      if(!String(w.item.notes||"").trim()&&note)w.item.notes=note;
      if(!String(w.item.title||"").trim()&&name)w.item.title=name;
    }
  }
  return {items,counts};
}

/* ---- biometric (WebAuthn PRF) wrapping: pure, testable ---- */
const BIO_UNSUPPORTED_MSG="الفتح بالبصمة غير مدعوم على هذا الجهاز أو المتصفح — تبقى كلمة السر الرئيسية هي طريقة الفتح.";
function b64urlEncode(bytes){
  return b64encode(bytes).replace(/\+/g,"-").replace(/\//g,"_").replace(/=+$/,"");
}
function b64urlDecode(str){
  let t=String(str).replace(/-/g,"+").replace(/_/g,"/");
  while(t.length%4)t+="=";
  return b64decode(t);
}
async function bioWrapKey(prfOutput,wrapSaltBytes){
  const base=await crypto.subtle.importKey("raw",prfOutput,"HKDF",false,["deriveKey"]);
  return crypto.subtle.deriveKey(
    {name:"HKDF",hash:"SHA-256",salt:wrapSaltBytes,
     info:new TextEncoder().encode("KHAZNA biometric wrap v1")},
    base,{name:"AES-GCM",length:256},false,["encrypt","decrypt"]);
}
function bioAad(envelopeSalt){
  return new TextEncoder().encode("KHAZNA-BIO-V1|"+String(envelopeSalt||""));
}
async function wrapMasterPassword(password,prfOutput,envelopeSalt){
  if(!prfOutput||prfOutput.length<16)throw new Error(BIO_UNSUPPORTED_MSG);
  const wrapSalt=new Uint8Array(32);crypto.getRandomValues(wrapSalt);
  const iv=new Uint8Array(12);crypto.getRandomValues(iv);
  const key=await bioWrapKey(prfOutput,wrapSalt);
  const ct=await crypto.subtle.encrypt(
    {name:"AES-GCM",iv,additionalData:bioAad(envelopeSalt)},key,
    new TextEncoder().encode(password));
  return {wrapSalt:b64encode(wrapSalt),iv:b64encode(iv),
          ciphertext:b64encode(new Uint8Array(ct))};
}
async function unwrapMasterPassword(record,prfOutput){
  validateBioRecord(record);
  if(!prfOutput||prfOutput.length<16)throw new Error(BIO_UNSUPPORTED_MSG);
  const key=await bioWrapKey(prfOutput,b64decode(record.wrapSalt));
  const pt=await crypto.subtle.decrypt(
    {name:"AES-GCM",iv:b64decode(record.iv),additionalData:bioAad(record.envelopeSalt)},
    key,b64decode(record.ciphertext));
  return new TextDecoder().decode(pt);
}
function validateBioRecord(r){
  if(!r||r.v!==1||typeof r.credentialId!=="string"||!r.credentialId||
     typeof r.prfSalt!=="string"||typeof r.wrapSalt!=="string"||
     typeof r.iv!=="string"||typeof r.ciphertext!=="string"||
     typeof r.envelopeSalt!=="string"||!r.envelopeSalt)
    throw new Error("بيانات بصمة غير صالحة على هذا الجهاز");
  return r;
}
function bioRecordMatchesEnvelope(record,envelope){
  try{validateBioRecord(record)}catch(e){return false}
  return !!(envelope&&envelope.kdf&&record.envelopeSalt===envelope.kdf.salt);
}
function extractPrfOutput(extResults){
  const first=extResults&&extResults.prf&&extResults.prf.results&&extResults.prf.results.first;
  if(!first)throw new Error(BIO_UNSUPPORTED_MSG);
  const bytes=first instanceof ArrayBuffer?new Uint8Array(first):new Uint8Array(first.buffer||first);
  if(bytes.length<16)throw new Error(BIO_UNSUPPORTED_MSG);
  return bytes;
}

/* --- v4 anti-hang helpers (pure, testable) --- */
const NET_TIMEOUT_MS=10000;
function withTimeout(promise,ms,label){
  let timer;
  const timeout=new Promise((_,reject)=>{
    timer=setTimeout(()=>{const e=new Error(label||"انتهت مهلة الاتصال — الشبكة بطيئة أو متقطعة. حاول مرة أخرى.");
      e.timeout=true;reject(e)},ms);
  });
  return Promise.race([promise,timeout]).finally(()=>clearTimeout(timer));
}
function validSessionShape(x){
  return !!(x&&typeof x==="object"&&typeof x.access_token==="string"&&x.access_token.length>10&&
    x.user&&typeof x.user==="object"&&typeof x.user.id==="string"&&x.user.id.length>0);
}
function sessionExpiredError(){
  const e=new Error("انتهت جلسة الدخول — سجّل دخولك مرة أخرى. خزنتك سليمة.");
  e.sessionExpired=true;return e;
}

/* ---- master password policy (creation/change only; existing shorter
   passwords still unlock — never applied on unlock) ---- */
const MASTER_MIN_LENGTH=12;
const COMMON_MASTER_PASSWORDS=new Set(["password1234","password12345","123456789012","123456789123","qwertyuiop12","qwerty123456","iloveyou1234","admin1234567","letmein12345","welcome12345","football1234","baseball1234","sunshine1234","princess1234","superman1234","trustno11234","starwars1234","whatever1234","freedom12345","computer1234","internet1234","samsung12345","google123456","facebook1234","khaled123456","ahmed1234567","mohamed12345","mohammed1234","egypt1234567","cairo1234567","saudi1234567","riyadh123456","jeddah123456","khazna123456","123123123123","111111111111","000000000000","121212121212","112233445566","1q2w3e4r5t6y","q1w2e3r4t5y6","abcd12345678","passw0rd1234","p@ssw0rd1234","changeme1234","secret123456"]);
function masterPasswordError(pw){
  pw=String(pw||"");
  if(pw.length<MASTER_MIN_LENGTH)return "كلمة السر الرئيسية 12 حرفًا على الأقل.";
  const norm=pw.toLowerCase();
  if(COMMON_MASTER_PASSWORDS.has(norm))return "هذه كلمة سر شائعة جدًا وسهلة التخمين — اختر كلمة مختلفة تمامًا.";
  if(/^(.)\1+$/.test(pw))return "كلمة السر مكررة الحرف نفسه — اختر كلمة أقوى.";
  if("01234567890123456789".includes(norm)||"98765432109876543210".includes(norm)||
     "abcdefghijklmnopqrstuvwxyz".includes(norm))
    return "تسلسل متوقع سهل التخمين — اختر كلمة مختلفة.";
  return null;
}
/* Length first, then variety. 0..6 for the bar. */
function strengthScore(pw){
  pw=String(pw||""); let s=0;
  if(pw.length>=12)s+=3; else if(pw.length>=8)s+=1;
  if(pw.length>=16)s++; if(pw.length>=20)s++;
  let kinds=0;
  if(/[a-z]/.test(pw))kinds++; if(/[A-Z]/.test(pw))kinds++;
  if(/\d/.test(pw))kinds++; if(/[^A-Za-z0-9]/.test(pw))kinds++;
  if(kinds>=3)s++; if(kinds>=4)s++;
  if(masterPasswordError(pw)&&pw.length>=MASTER_MIN_LENGTH)s=Math.min(s,2);
  return Math.min(s,6);
}
/* Atomic master-password change, in memory only: re-encrypt fully and
   verify decryption with the new password BEFORE anything is written.
   Throws (Arabic) on any failure; caller keeps the old envelope intact.
   verifyFn is a test seam for simulated failure. */
async function atomicChangeMaster(vault,newPassword,verifyFn){
  const policy=masterPasswordError(newPassword);
  if(policy)throw new Error(policy);
  const made=await makeEnvelope(vault,newPassword);
  let opened;
  try{
    opened=verifyFn?await verifyFn(made.envelope,newPassword)
                   :(await openEnvelope(made.envelope,newPassword)).vault;
  }catch(e){
    throw new Error("فشل التحقق من التشفير بالكلمة الجديدة — لم يتغير شيء وخزنتك القديمة سليمة كما هي.");
  }
  const before=(vault.items||[]).length, after=(opened.items||[]).length;
  if(before!==after)
    throw new Error("فشل التحقق من اكتمال الخزنة بعد إعادة التشفير — لم يتغير شيء وخزنتك القديمة سليمة كما هي.");
  return made;
}

/*PURE_END*/

const CLOUD_URL="https://jboqlmrbgcxdexrwkbii.supabase.co";
const CLOUD_KEY="sb_publishable_wdtwgiiuzTRy1ZT10ny5fw_Kfse1eaU";
const CATEGORIES=["عام","بنوك","عمل","تسوق","تواصل","أخرى"];
const LS={env:"khazna-envelope",session:"khazna-session",meta:"khazna-meta",email:"khazna-email",theme:"khazna-theme",bio:"khazna-biometric",diag:"khazna-diag",favicons:"khazna-favicons",faviconExternal:"khazna-favicon-external",snapshots:"khazna-snapshots"};
const INSTALL_URL="https://hussien-apps.github.io/Khazna/";
const JOIN_URL=INSTALL_URL+"?join=1";
const APK_URL=INSTALL_URL+"khazna.apk";
const SHARE_TEXT="جرّب خزنة لحفظ كلمات المرور مشفرة ومتزامنة على أجهزتك.\nإنشاء حساب من المتصفح: "+JOIN_URL+"\nتطبيق أندرويد: "+APK_URL;
const JOIN_MODE=new URLSearchParams(location.search).has("join");
let authMode=JOIN_MODE?"signup":"login";
let session=null, meta={}, envelopeStr=null;
let vault=null, vaultKey=null, vaultSalt=null, vaultIter=KDF_ITERATIONS;
let screen="boot", searchQ="", filterCat="الكل", shownIds=new Set();
let syncMsg="", syncTimer=null, uploading=false, conflictRow=null, unlockFails=0;
let syncing=false;
let lightTimer=null,lightFailures=0,lightInFlight=false,lightLastAt=0;
let lightMissingKnown=false; /* row known missing (in-memory only) */
const WEB_VERSION=18;
let cloudEnvelopeVersion=0,newerNoticeShown=false;
let versionGate="unknown",versionGateCheckedAt=0,versionGatePromise=null;
let idleTimer=null, clipboardTimer=null, sortMode="fav", syncState="idle", installPrompt=null;

try{session=JSON.parse(localStorage.getItem(LS.session)||"null")}catch(e){session=null}
if(session&&!validSessionShape(session)){session=null;
  try{localStorage.removeItem(LS.session)}catch(e){}} /* corrupt session: clear login only, vault/bio untouched */
try{meta=JSON.parse(localStorage.getItem(LS.meta)||"{}")}catch(e){meta={}}
envelopeStr=localStorage.getItem(LS.env)||null;
if(typeof meta.cloudEnvelopeVersion==="number")
  cloudEnvelopeVersion=meta.cloudEnvelopeVersion;

const $=id=>document.getElementById(id);
const app=$("app");
function esc(s){return String(s==null?"":s).replace(/[&<>"']/g,c=>({"&":"&amp;","<":"&lt;",">":"&gt;",'"':"&quot;","'":"&#39;"}[c]))}
let toastTimer=null;
function toast(msg,bad){
  const t=$("toast"); t.textContent=msg; t.className="show"+(bad?" bad":"");
  clearTimeout(toastTimer); toastTimer=setTimeout(()=>{t.className=""},3400);
}
function saveSession(){try{
  if(session)localStorage.setItem(LS.session,JSON.stringify(session));
  else localStorage.removeItem(LS.session);}catch(e){}}
function saveMeta(){try{localStorage.setItem(LS.meta,JSON.stringify(meta))}catch(e){}}
function saveEnvelopeLocal(str){
  /* Lowest layer: never write a newer/invalid envelope over the local
     vault, whatever path asked. Throws before any write. */
  assertCanSaveLocalEnvelope(str);
  envelopeStr=str;try{
  if(str)localStorage.setItem(LS.env,str);else localStorage.removeItem(LS.env);}catch(e){}}
function cloudNewer(){return cloudNewerBlocked(cloudEnvelopeVersion)}
function noteCloudEnvelopeVersion(v){
  cloudEnvelopeVersion=typeof v==="number"?v:0;
  meta.cloudEnvelopeVersion=cloudEnvelopeVersion;saveMeta();
  if(!cloudNewer())newerNoticeShown=false; /* cleared at first supported row */
}
function showNewerNoticeOnce(){
  setSync("⚠ "+NEWER_ENVELOPE_MSG,"warn");
  if(!newerNoticeShown){newerNoticeShown=true;toast(NEWER_ENVELOPE_MSG,true)}
}
/* Minimum-version gate: UX only (the envelope check above is the real
   protection). Unreachable app-version.json skips the minimum check
   and sync continues. */
async function ensureVersionGate(){
  if(versionGate==="ok")return versionGate;
  if(versionGatePromise)return versionGatePromise;
  if(versionGate!=="unknown"&&Date.now()-versionGateCheckedAt<60000)
    return versionGate;
  versionGatePromise=(async()=>{
    try{
      const res=await withTimeout(fetch("app-version.json",{cache:"no-cache"}),
        NET_TIMEOUT_MS,"version fetch timeout");
      if(!res.ok)throw new Error("version fetch failed");
      const j=await res.json();
      versionGate=versionGateDecision({fetched:true,current:WEB_VERSION,
        min:typeof j.minWebVersion==="number"?j.minWebVersion:null});
    }catch(e){versionGate="unreachable"}
    versionGateCheckedAt=Date.now();
    return versionGate;
  })();
  try{return await versionGatePromise}finally{versionGatePromise=null}
}
function gateSyncMessage(){
  return "⚠ هذا الإصدار أقدم من الحد الأدنى المدعوم — حدّث خزنة. تعمل محليًا دون مزامنة.";
}
function loadSnapshots(){
  try{const l=JSON.parse(localStorage.getItem(LS.snapshots)||"[]");
    return Array.isArray(l)?l.filter(x=>x&&typeof x.envelope==="string"):[]}catch(e){return[]}
}
function takeSnapshot(){
  if(!envelopeStr)return false;
  const count=vault&&Array.isArray(vault.items)?vault.items.length
    :(typeof meta.lastSyncedCount==="number"?meta.lastSyncedCount:null);
  const list=addSnapshot(loadSnapshots(),
    {at:new Date().toISOString(),count,envelope:envelopeStr});
  try{localStorage.setItem(LS.snapshots,JSON.stringify(list));return true}catch(e){return false}
}
async function guardBeforeUpload(){
  const count=vault&&Array.isArray(vault.items)?vault.items.length:null;
  if(!uploadGuardTripped(count,meta.lastSyncedCount))return true;
  if(meta.guardDeclinedHash===envelopeHash(envelopeStr))return false;
  const ok=await confirmSheet("⚠ توقف قبل الرفع",
    "عدد العناصر المراد رفعها الآن "+count+"، بينما آخر نسخة معروفة في السحابة فيها "+
    meta.lastSyncedCount+" عنصرًا. هذا انخفاض كبير وقد يمسح عناصر من السحابة. "+
    "هل أنت متأكد أنك تريد رفع هذه النسخة الأصغر؟","نعم، ارفع رغم الانخفاض");
  if(!ok){
    meta.guardDeclinedHash=envelopeHash(envelopeStr);meta.pending=true;saveMeta();
    setSync("⚠ أُوقف الرفع لحماية خزنتك — النسخة السحابية لم تُمسّ.","warn");
    return false;
  }
  return true;
}
function diagLog(where,err){
  try{
    const list=JSON.parse(localStorage.getItem(LS.diag)||"[]");
    list.push({t:new Date().toISOString(),where:String(where||"").slice(0,40),
      msg:String((err&&err.message)||err||"").slice(0,160)});
    localStorage.setItem(LS.diag,JSON.stringify(list.slice(-20)));
  }catch(e){}
}
function lastDiag(){
  try{const l=JSON.parse(localStorage.getItem(LS.diag)||"[]");return l.length?l[l.length-1]:null}
  catch(e){return null}
}
async function fixLogin(){
  const ok=await confirmSheet("إصلاح الدخول؟",
    "سيمسح هذا جلسة الدخول الحالية فقط ثم يطلب تسجيل الدخول من جديد. "+
    "خزنتك المشفرة على الجهاز وفي السحابة، ومادة البصمة، لا تُمسّ أبدًا.","إصلاح الدخول");
  if(!ok)return;
  session=null;saveSession();conflictRow=null;
  diagLog("fix-login","session cleared by user");
  setSync("تم إصلاح الدخول — سجّل دخولك من جديد، خزنتك سليمة.");
  screen="auth";render();toast("تم مسح جلسة الدخول فقط — سجّل دخولك من جديد");
}
function fmtDate(iso){
  if(!iso)return "لا توجد بعد";
  const d=new Date(iso); if(isNaN(d))return String(iso).slice(0,16).replace("T"," ");
  return d.toLocaleString("ar-EG-u-nu-latn",{day:"numeric",month:"numeric",year:"numeric",hour:"numeric",minute:"2-digit"});
}
function setSync(msg,state){
  syncMsg=msg;if(state)syncState=state;
  document.querySelectorAll("#syncStatus").forEach(el=>el.textContent=msg);
  document.querySelectorAll(".syncpill").forEach(el=>{
    el.className="syncpill "+syncState;
    const t=el.querySelector(".synctext");if(t)t.textContent=msg;});
}
function syncPillHtml(){
  const msg=syncMsg||(session?"متزامنة عبر حسابك":"محلية فقط — سجّل دخولك للمزامنة");
  return "<span class='syncpill "+syncState+"'><i></i><span class='synctext'>"+esc(msg)+"</span></span>";
}


/* ---------- biometric unlock (WebAuthn PRF, this device only) ---------- */
function loadBio(){
  try{const r=JSON.parse(localStorage.getItem(LS.bio)||"null");
    return r?validateBioRecord(r):null}catch(e){return null}
}
function saveBio(record){
  try{localStorage.setItem(LS.bio,JSON.stringify(record))}catch(e){}
}
function clearBio(){try{localStorage.removeItem(LS.bio)}catch(e){}}
function currentEnvelope(){
  try{return envelopeStr?JSON.parse(envelopeStr):null}catch(e){return null}
}
function usableBio(){
  const rec=loadBio();if(!rec)return null;
  if(!bioRecordMatchesEnvelope(rec,currentEnvelope())){clearBio();return null}
  return rec;
}
async function platformBioAvailable(){
  try{
    if(!window.isSecureContext||!window.PublicKeyCredential||
       !navigator.credentials||!navigator.credentials.create||!navigator.credentials.get)
      return false;
    if(PublicKeyCredential.isUserVerifyingPlatformAuthenticatorAvailable)
      return !!(await PublicKeyCredential.isUserVerifyingPlatformAuthenticatorAvailable());
    return true;
  }catch(e){return false}
}
async function getPrfOutput(credentialId,prfSaltBytes){
  const assertion=await navigator.credentials.get({publicKey:{
    challenge:crypto.getRandomValues(new Uint8Array(32)),
    rpId:location.hostname,
    allowCredentials:[{type:"public-key",id:b64urlDecode(credentialId)}],
    userVerification:"required",timeout:60000,
    extensions:{prf:{eval:{first:prfSaltBytes}}}
  }});
  if(!assertion)throw new Error(BIO_UNSUPPORTED_MSG);
  return extractPrfOutput(assertion.getClientExtensionResults());
}
async function enableBiometric(password){
  /* verify the master password against the current envelope first */
  const env=currentEnvelope();
  if(!env)throw new Error("لا توجد خزنة على هذا الجهاز بعد");
  try{await openEnvelope(env,password)}
  catch(e){if(e.newerEnvelope)throw e;
    throw new Error("كلمة السر الرئيسية غير صحيحة — حاول مرة أخرى.")}
  if(!(await platformBioAvailable()))throw new Error(BIO_UNSUPPORTED_MSG);
  const prfSalt=new Uint8Array(32);crypto.getRandomValues(prfSalt);
  const userId=new Uint8Array(16);crypto.getRandomValues(userId);
  const email=(session&&session.user&&session.user.email)||
              localStorage.getItem(LS.email)||"khazna-user";
  let cred;
  try{
    cred=await navigator.credentials.create({publicKey:{
      challenge:crypto.getRandomValues(new Uint8Array(32)),
      rp:{name:"خزنة | KHAZNA",id:location.hostname},
      user:{id:userId,name:email,displayName:"خزنة"},
      pubKeyCredParams:[{type:"public-key",alg:-7},{type:"public-key",alg:-257}],
      authenticatorSelection:{authenticatorAttachment:"platform",
        userVerification:"required",residentKey:"preferred"},
      attestation:"none",timeout:60000,
      extensions:{prf:{eval:{first:prfSalt}}}
    }});
  }catch(e){
    if(e&&e.name==="NotAllowedError")
      throw new Error("أُلغي إنشاء مفتاح البصمة أو لم يتم التحقق — لم يُفعَّل شيء.");
    throw new Error(BIO_UNSUPPORTED_MSG);
  }
  if(!cred||!cred.rawId)throw new Error(BIO_UNSUPPORTED_MSG);
  const credentialId=b64urlEncode(new Uint8Array(cred.rawId));
  /* PRF output is obtained on assertion; absent output = unsupported, no weaker fallback */
  let prfOutput;
  try{prfOutput=await getPrfOutput(credentialId,prfSalt)}
  catch(e){
    if(e&&e.message===BIO_UNSUPPORTED_MSG)throw e;
    if(e&&e.name==="NotAllowedError")
      throw new Error("أُلغي التحقق بالبصمة — لم يُفعَّل شيء.");
    throw new Error(BIO_UNSUPPORTED_MSG);
  }
  const wrapped=await wrapMasterPassword(password,prfOutput,env.kdf.salt);
  const record=Object.assign({v:1,credentialId,prfSalt:b64encode(prfSalt),
    envelopeSalt:env.kdf.salt,createdAt:new Date().toISOString()},wrapped);
  saveBio(record);
  return record;
}
async function unlockWithBiometric(){
  const rec=usableBio();
  if(!rec)throw new Error("الفتح بالبصمة غير مفعّل على هذا الجهاز");
  let prfOutput;
  try{prfOutput=await getPrfOutput(rec.credentialId,b64decode(rec.prfSalt))}
  catch(e){
    if(e&&e.message===BIO_UNSUPPORTED_MSG)throw e;
    if(e&&e.name==="NotAllowedError")
      throw new Error("أُلغي التحقق بالبصمة — أدخل كلمة السر الرئيسية.");
    throw new Error("تعذّر التحقق بالبصمة على هذا الجهاز — أدخل كلمة السر الرئيسية.");
  }
  const password=await unwrapMasterPassword(rec,prfOutput);
  return openEnvelope(JSON.parse(envelopeStr),password);
}
async function rewrapBiometric(newPassword,newEnvelopeSalt){
  const rec=loadBio();if(!rec)return "none";
  try{
    const prfOutput=await getPrfOutput(rec.credentialId,b64decode(rec.prfSalt));
    const wrapped=await wrapMasterPassword(newPassword,prfOutput,newEnvelopeSalt);
    saveBio(Object.assign({},rec,wrapped,{envelopeSalt:newEnvelopeSalt}));
    return "ok";
  }catch(e){clearBio();return "disabled"}
}
function openEnableBiometric(){
  openSheet("<h2>👆 تفعيل الفتح بالبصمة</h2>"+
    "<p class='muted'>على هذا الجهاز فقط. أدخل كلمة السر الرئيسية مرة واحدة للتحقق، "+
    "ثم أكّد ببصمتك. تُحفظ كلمة السر ملفوفة بتشفير مفتاحه من بصمتك على الجهاز نفسه — "+
    "لا تُرفع أي مادة بصمة للسحابة، وكلمة السر الرئيسية تظل مطلوبة على أي جهاز آخر "+
    "وعند نسيانها لا يمكن الاسترجاع.</p>"+
    "<div class='err' id='bioErr'></div>"+
    pwField("bioPw","كلمة السر الرئيسية","current-password")+
    "<div class='rowbtns'><button class='btn ghost' id='bioCancel'>إلغاء</button>"+
    "<button class='btn gold' id='bioEnableBtn'>تفعيل بالبصمة</button></div>");
  const err=m=>{const e=$("bioErr");e.textContent=m;e.style.display="block"};
  $("bioCancel").onclick=()=>openSettings();
  $("bioEnableBtn").onclick=async()=>{
    const pw=$("bioPw").value;
    if(!pw)return err("أدخل كلمة السر الرئيسية");
    const b=$("bioEnableBtn");b.disabled=true;b.textContent="جارٍ التحقق… أكّد ببصمتك";
    try{
      await enableBiometric(pw);
      closeSheet();toast("تم تفعيل الفتح بالبصمة على هذا الجهاز 👆");
      openSettings();
    }catch(e){
      err(e.message);
      b.disabled=false;b.textContent="تفعيل بالبصمة";
    }
  };
  setTimeout(()=>{const i=$("bioPw");if(i)i.focus()},60);
}

/* ---------- Supabase REST (same account as MIZAN) ---------- */
function cloudErrMsg(status,body){
  const m=(body&&(body.msg||body.message||body.error_description||body.error))||"";
  if(/invalid login credentials/i.test(m))return "الإيميل أو الباسورد غير صحيح — أو لم تؤكّد إيميلك بعد.";
  if(/email not confirmed/i.test(m))return "لم تؤكّد إيميلك بعد — اضغط رابط التأكيد في رسالة الإيميل ثم سجّل دخولك.";
  if(/already registered|already exists/i.test(m))return "يوجد حساب بهذا الإيميل بالفعل — سجّل دخولك بدل إنشاء حساب.";
  if(/password/i.test(m)&&/least|short|weak/i.test(m))return "باسورد الحساب قصير — 6 أحرف على الأقل.";
  if(/rate limit|too many/i.test(m))return "محاولات كثيرة — انتظر دقائق ثم حاول مرة أخرى.";
  if(status===401||status===403)return "انتهت جلسة الدخول — سجّل دخولك مرة أخرى.";
  if(status===404)return "جدول الخزنة غير مهيأ بعد في السحابة — أخبر ياسمين لإكمال الإعداد.";
  const un=cloudUnavailableMessage(status);if(un)return un;
  if(/paused|unavailable|maintenance/i.test(m))return "خدمة السحابة غير متاحة مؤقتًا — خزنتك المحلية سليمة ولم يُمسح أي شيء. حاول مرة أخرى لاحقًا.";
  return m||("تعذّر الاتصال بالسحابة (رمز "+status+") — خزنتك المحلية سليمة.");
}
async function cloudFetch(path,opts,useAuth){
  opts=opts||{};
  const headers=Object.assign({"apikey":CLOUD_KEY,"Content-Type":"application/json"},opts.headers||{});
  if(useAuth&&session)headers["Authorization"]="Bearer "+session.access_token;
  let res;
  const ctrl=(typeof AbortController!=="undefined")?new AbortController():null;
  const timer=ctrl?setTimeout(()=>ctrl.abort(),NET_TIMEOUT_MS):null;
  try{
    res=await withTimeout(fetch(CLOUD_URL+path,
      Object.assign({},opts,{headers},ctrl?{signal:ctrl.signal}:{})),NET_TIMEOUT_MS+2000);
  }catch(e){
    if(e&&e.timeout){diagLog("cloud-timeout",path);throw e}
    if(e&&e.name==="AbortError"){
      const err=new Error("انتهت مهلة الاتصال — الشبكة بطيئة أو متقطعة. حاول مرة أخرى.");
      err.timeout=true;diagLog("cloud-timeout",path);throw err}
    const err=new Error("offline");err.offline=true;throw err;
  }finally{if(timer)clearTimeout(timer)}
  let body=null;const text=await withTimeout(res.text(),NET_TIMEOUT_MS);
  if(text){try{body=JSON.parse(text)}catch(e){body=null}}
  if(!res.ok){const err=new Error(cloudErrMsg(res.status,body));err.status=res.status;throw err}
  return body;
}
async function ensureFresh(){
  if(!session)return false;
  const exp=(session.expires_at||0)*1000;
  if(exp&&exp-Date.now()>60000)return true;
  if(!session.refresh_token)return false;
  try{
    const body=await cloudFetch("/auth/v1/token?grant_type=refresh_token",
      {method:"POST",body:JSON.stringify({refresh_token:session.refresh_token})});
    if(body&&body.access_token){
      session={access_token:body.access_token,refresh_token:body.refresh_token||session.refresh_token,
        expires_at:body.expires_at,user:body.user||session.user};
      saveSession();return true;
    }
  }catch(e){
    if(e.offline||e.timeout)throw e;
    if(e.status===400||e.status===401){ /* refresh token dead: clear login only */
      session=null;saveSession();diagLog("refresh-dead",e);throw sessionExpiredError();}
    diagLog("refresh",e);
  }
  return false;
}
async function fetchCloudRow(){
  if(!validSessionShape(session)){session=null;saveSession();throw sessionExpiredError()}
  if(!(await ensureFresh()))throw sessionExpiredError();
  const rows=await cloudFetch("/rest/v1/khazna_vault?select=data,updated_at&user_id=eq."+
    encodeURIComponent(session.user.id),{method:"GET"},true);
  const row=Array.isArray(rows)&&rows.length?rows[0]:null;
  let v=0;
  if(row&&typeof row.data==="string"){
    try{v=envelopeVersionOf(JSON.parse(row.data))||0}catch(e){v=0}
  }
  noteCloudEnvelopeVersion(v); /* computed from last fetch; supported row clears */
  if(cloudNewer())throw newerEnvelopeError();
  return row;
}
async function mergeCloudRowIntoLocal(row){
  /* Merge a diverged cloud row into the local vault (snapshot first).
     Throws syncConflict when the cloud copy cannot be decrypted with
     the current key (master changed elsewhere): local edit stays. */
  if(!vault||!vaultKey)throw syncConflictError();
  let cloudVault;
  try{cloudVault=await decryptWithKey(JSON.parse(row.data),vaultKey)}
  catch(e){
    const err=new Error("تغيّرت كلمة السر الرئيسية على جهاز آخر — اقفل الخزنة وافتحها بالكلمة الحالية لإتمام المزامنة. تعديلك محفوظ محليًا.");
    err.syncConflict=true;throw err;
  }
  takeSnapshot();
  vault=mergeVaults(vault,cloudVault);
  const env=await encryptWithKey(vault,vaultKey,vaultSalt,vaultIter);
  const str=JSON.stringify(env);
  saveEnvelopeLocal(str);
  return str;
}
async function pushEnvelope(str,opts){
  /* Lowest layer: gate + conditional write. PATCH only succeeds when
     the server row still carries the literal updated_at we fetched;
     zero rows / insert race -> fetch, merge, retry (max 3 attempts),
     then Arabic conflict message with the local edit kept. The client
     never sends updated_at; the server trigger owns it.
     opts.baseline overrides last-known updated_at (explicit conflict
     choices already decided against a known row). */
  opts=opts||{};
  await ensureVersionGate();
  assertCanPushEnvelope(str,cloudEnvelopeVersion,versionGate);
  if(!validSessionShape(session)){session=null;saveSession();throw sessionExpiredError()}
  if(!(await ensureFresh()))throw sessionExpiredError();
  const uid=session.user.id;
  const baseline=opts.baseline!==undefined?opts.baseline
    :(meta.lastSyncedUpdatedAt||null);
  const result=await conditionalPushLoop({
    str,baseline,
    fetchRow:async()=>{
      const row=await fetchCloudRow(); /* throws newer; refreshes version */
      assertCanPushEnvelope(str,cloudEnvelopeVersion,versionGate);
      return row;
    },
    write:async(row,cur)=>{
      try{
        let rows;
        if(row){
          rows=await cloudFetch(conditionalPatchPath(uid,row.updated_at),{
            method:"PATCH",headers:{"Prefer":"return=representation"},
            body:JSON.stringify({data:cur})},true);
        }else{
          rows=await cloudFetch("/rest/v1/khazna_vault",{
            method:"POST",headers:{"Prefer":"return=representation"},
            body:JSON.stringify({user_id:uid,data:cur})},true);
        }
        if(Array.isArray(rows)&&rows.length&&rows[0].updated_at)
          return {updatedAt:rows[0].updated_at}; /* server literal, verbatim */
        return {conflict:true}; /* zero rows: another device wrote first */
      }catch(e){
        if(e&&e.status===409)return {conflict:true}; /* insert key race */
        throw e;
      }
    },
    merge:async(row)=>mergeCloudRowIntoLocal(row)
  });
  const stored=result.updatedAt;
  cloudEnvelopeVersion=SUPPORTED_ENVELOPE_VERSION;newerNoticeShown=false;
  meta={userId:uid,lastSyncedUpdatedAt:stored,
    lastSyncedHash:envelopeHash(result.str),pending:false,cloudEnvelopeVersion,
    lastSyncedCount:vault&&Array.isArray(vault.items)?vault.items.length:meta.lastSyncedCount};
  saveMeta();conflictRow=null;
  setSync("✅ تمت المزامنة — آخر حفظ سحابي "+fmtDate(stored),"ok");
  return stored;
}
function localChanged(){
  if(!envelopeStr)return false;
  if(meta.pending)return true;
  if(!meta.lastSyncedHash)return true;
  return envelopeHash(envelopeStr)!==meta.lastSyncedHash;
}
async function uploadVault(force){
  if(!session||!envelopeStr||uploading)return false;
  uploading=true;setSync("⏳ جارٍ الحفظ والمزامنة…","busy");
  try{
    if(!(await guardBeforeUpload()))return false;
    await pushEnvelope(envelopeStr);
    return true;
  }catch(err){
    meta.pending=true;saveMeta();
    if(err.newerEnvelope)showNewerNoticeOnce();
    else if(err.versionGate)setSync(gateSyncMessage(),"warn");
    else if(err.syncConflict)setSync("⚠ "+err.message,"warn");
    else setSync(err.offline?"📴 لا يوجد اتصال — توجد تغييرات تنتظر المزامنة."
      :"⚠ تعذّرت المزامنة: "+err.message,err.offline?"off":"warn");
    if(force)throw err;
    return false;
  }finally{uploading=false}
}
function scheduleSync(){
  meta.pending=true;saveMeta();
  if(cloudNewer()){showNewerNoticeOnce();return} /* local edit kept, no sync */
  if(versionGate==="min-blocked"){
    setSync(gateSyncMessage(),"warn");return;
  }
  if(!session){setSync("💾 محفوظة على هذا الجهاز — سجّل دخولك للمزامنة.","warn");return}
  if(conflictRow){setSync("⚠ تعارض مزامنة — اختر الحل، لم يُمسح شيء.","warn");return}
  setSync("⏳ جارٍ الحفظ — تغييرات جديدة تُزامَن الآن…","busy");
  clearTimeout(syncTimer);
  syncTimer=setTimeout(()=>uploadVault(false),1500);
}
async function persistVault(){
  vault.updatedAt=new Date().toISOString();
  const env=await encryptWithKey(vault,vaultKey,vaultSalt,vaultIter);
  saveEnvelopeLocal(JSON.stringify(env));
  scheduleSync();
}
async function adoptCloudEnvelope(row,note){
  checkEnvelope(JSON.parse(row.data));
  if(row.data!==envelopeStr)takeSnapshot();
  saveEnvelopeLocal(row.data);
  usableBio(); /* clears biometric material if the cloud envelope has a different master salt */
  meta={userId:session?session.user.id:meta.userId,
    lastSyncedUpdatedAt:row.updated_at,lastSyncedHash:envelopeHash(row.data),pending:false,
    cloudEnvelopeVersion:SUPPORTED_ENVELOPE_VERSION};
  saveMeta();conflictRow=null;
  if(vault&&vaultKey){
    try{
      vault=await decryptWithKey(JSON.parse(row.data),vaultKey);
      meta.lastSyncedCount=vault.items.length;saveMeta();
      const env=JSON.parse(row.data);vaultSalt=env.kdf.salt;vaultIter=env.kdf.iterations;
      setSync("✅ تمت المزامنة من السحابة — "+fmtDate(row.updated_at),"ok");
      render();toast(note||"تم تحديث الخزنة من السحابة");return;
    }catch(e){/* master password differs on other device: lock and ask */}
  }
  lockVault(false);
  screen="unlock";render();
  toast("وصلت نسخة أحدث من السحابة — أدخل كلمة السر الرئيسية لفتحها");
}
async function syncNow(reason){
  if(!session||syncing)return;
  syncing=true;
  try{await syncNowInner(reason)}finally{syncing=false}
}
async function syncNowInner(reason){
  if(!session)return;
  if((reason==="visible"||reason==="online")&&$("overlay").classList.contains("open"))return;
  if(meta.userId&&meta.userId!==session.user.id){
    meta={userId:session.user.id,cloudEnvelopeVersion};saveMeta()}
  await ensureVersionGate();
  if(versionGate==="min-blocked"){
    setSync(gateSyncMessage(),"warn"); /* local open/edit, no sync */
    if(screen==="boot"){screen=envelopeStr?"unlock":"auth";render()}
    return;
  }
  setSync("⏳ جارٍ المزامنة — فحص النسخة السحابية…","busy");
  let row;
  try{row=await fetchCloudRow()}
  catch(err){
    diagLog("sync",err);
    if(err.newerEnvelope){
      showNewerNoticeOnce(); /* once, not every 30s */
      if(screen==="boot"){screen=envelopeStr?"unlock":"auth";render()}
      return;
    }
    if(err.sessionExpired){
      setSync("⚠ انتهت جلسة الدخول — سجّل دخولك مرة أخرى، خزنتك سليمة.","warn");
      if(screen==="boot"||screen==="auth"){screen="auth";render()}
      else if(screen==="unlock")render();
      return;
    }
    setSync(err.offline?"📴 لا يوجد اتصال — خزنتك المحلية سليمة وستُزامَن عند العودة."
      :err.timeout?"⏱ انتهت مهلة الاتصال — خزنتك المحلية سليمة، جرّب «مزامنة الآن»."
      :"⚠ "+err.message,err.offline?"off":"warn");
    if(screen==="boot"){screen=envelopeStr?"unlock":"auth";render()}
    return;
  }
  const decision=syncDecision({
    localExists:!!envelopeStr,cloudExists:!!row,
    sameEnvelope:!!row&&row.data===envelopeStr,
    localChanged:localChanged(),
    cloudChanged:!!row&&row.updated_at!==meta.lastSyncedUpdatedAt});
  if(decision==="create"){screen="create";render();return}
  if(decision==="none"){
    meta={userId:session.user.id,lastSyncedUpdatedAt:row.updated_at,
      lastSyncedHash:envelopeHash(envelopeStr),pending:false,
      cloudEnvelopeVersion:SUPPORTED_ENVELOPE_VERSION,
      lastSyncedCount:vault&&Array.isArray(vault.items)?vault.items.length:meta.lastSyncedCount};
    saveMeta();conflictRow=null;
    setSync("✅ تمت المزامنة — آخر حفظ سحابي "+fmtDate(row.updated_at),"ok");
    if(screen==="boot"){screen="unlock";render()}
  }else if(decision==="upload"){
    if(screen==="boot"){screen="unlock";render()}
    await uploadVault(false);
  }else if(decision==="download"){
    await adoptCloudEnvelope(row);
  }else if(vault){
    /* Both changed: conditional push fetches, merges, retries — no
       manual choice needed and nothing is overwritten. */
    if(screen==="boot"){screen="unlock";render()}
    await uploadVault(false);
  }else{
    conflictRow=row;
    setSync("⚠ تعارض مزامنة — افتح الخزنة أولًا لدمج النسختين، لم يُمسح شيء.","warn");
    if(screen==="boot"){screen="unlock";render()}
    toast("يوجد تعارض مزامنة — افتح الخزنة أولًا ثم اختر الحل",true);
  }
  if(screen==="main")render();
}

/* Light change check (step 1.6): read-only select=updated_at. Never
   writes, never touches cloud-newer state. A detected change (or no
   known value, or a pending local edit/conflict) runs the existing
   full syncNow path with its envelope-version guard. Network failure
   is silent with backoff; success resets the backoff. */
async function fetchCloudUpdatedAt(){
  if(!validSessionShape(session)){session=null;saveSession();throw sessionExpiredError()}
  if(!(await ensureFresh()))throw sessionExpiredError();
  const rows=await cloudFetch(lightCheckPath(session.user.id),
    {method:"GET",cache:"no-store"},true);
  return Array.isArray(rows)&&rows.length?rows[0].updated_at:null;
}
async function lightCheck(reason){
  const now=Date.now();
  if(!shouldLightCheck({hasSession:!!session,hasEnvelope:!!envelopeStr,
      visible:document.visibilityState==="visible",online:navigator.onLine,
      uploading,syncing,inFlight:lightInFlight,
      blocked:cloudNewer()||versionGate==="min-blocked",
      msSinceLast:lightLastAt?now-lightLastAt:undefined}))
    return;
  lightLastAt=now;
  if(conflictRow||localChanged()||
     (meta.userId&&session&&meta.userId!==session.user.id)){
    await syncNow(reason);return; /* pending upload/conflict: full path */
  }
  lightInFlight=true;
  try{
    const known=meta.lastSyncedUpdatedAt||
      (lightMissingKnown?"":null);
    const remote=await fetchCloudUpdatedAt();
    lightFailures=0;
    if(remote===null&&known==="")return; /* still missing: normal */
    if(lightCheckDecision(known,remote)==="none")return;
    if(remote===null)lightMissingKnown=true;
    await syncNow(reason); /* one full fetch, envelope guard inside */
    if(meta.lastSyncedUpdatedAt)lightMissingKnown=false;
  }catch(e){
    lightFailures++; /* silent: no message, backoff in the scheduler */
  }finally{lightInFlight=false}
}
function scheduleLightCheck(){
  clearTimeout(lightTimer);
  lightTimer=setTimeout(async()=>{
    if(document.visibilityState==="visible"&&navigator.onLine)
      await lightCheck("periodic");
    scheduleLightCheck();
  },lightCheckDelay(lightFailures,Math.random()));
}

/* ---------- modal helpers ---------- */
function openSheet(html){$("sheet").innerHTML=html;$("overlay").classList.add("open")}
function closeSheet(){$("overlay").classList.remove("open");$("sheet").innerHTML=""}
$("overlay").addEventListener("click",e=>{if(e.target===$("overlay"))closeSheet()});
function confirmSheet(title,text,okLabel){
  return new Promise(resolve=>{
    openSheet("<h2>"+esc(title)+"</h2><p class='muted'>"+esc(text)+"</p>"+
      "<div class='rowbtns'><button class='btn ghost' id='cfNo'>إلغاء</button>"+
      "<button class='btn' id='cfYes'>"+esc(okLabel||"تأكيد")+"</button></div>");
    $("cfNo").onclick=()=>{closeSheet();resolve(false)};
    $("cfYes").onclick=()=>{closeSheet();resolve(true)};
  });
}
async function copyText(text,label){
  try{
    await navigator.clipboard.writeText(text);
    toast("تم نسخ "+label+" — ستُمسح الحافظة بعد 30 ثانية");
    clearTimeout(clipboardTimer);
    clipboardTimer=setTimeout(async()=>{
      try{await navigator.clipboard.writeText("")}catch(e){}
    },30000);
  }catch(e){toast("تعذّر النسخ تلقائيًا — انسخه يدويًا",true)}
}
function pwField(id,label,autocomplete,placeholder){
  return "<label for='"+id+"'>"+esc(label)+"</label><div class='pwrow'>"+
    "<input id='"+id+"' type='password' autocomplete='"+autocomplete+"' placeholder='"+esc(placeholder||"")+"'>"+
    "<button type='button' class='iconbtn' data-show='"+id+"' title='إظهار/إخفاء' aria-label='إظهار أو إخفاء'>👁</button></div>";
}
document.addEventListener("click",e=>{
  const b=e.target.closest("[data-show]");
  if(b){const inp=$(b.getAttribute("data-show"));
    if(inp)inp.type=inp.type==="password"?"text":"password";}
});
function bindStrength(inputId,barId){
  const inp=$(inputId),bar=$(barId); if(!inp||!bar)return;
  inp.addEventListener("input",()=>{
    const s=strengthScore(inp.value);
    bar.style.width=(s/6*100)+"%";
    bar.style.background=s<=2?"var(--danger)":s<=4?"#e0a100":"var(--ok)";
  });
}
const MASTER_WARN="<div class='warn'><b>⚠ تحذير مهم جدًا</b>"+
  "لو نسيت كلمة السر الرئيسية فلن يستطيع أحد استرجاع خزنتك أبدًا — لا نحن ولا السحابة — لأن التشفير يتم على جهازك فقط. "+
  "اختر كلمة سر قوية تحفظها جيدًا، ويفضل كتابتها في مكان آمن خارج التليفون.</div>";

/* ---------- screens ---------- */
function render(){
  window.__khaznaBooted=true;
  $("lockBtn").style.display=vault?"":"none";
  $("themeBtn").textContent=document.documentElement.dataset.theme==="dark"?"☀️":"🌙";
  if(screen==="reset")return renderReset();
  if(screen==="auth")return renderAuth();
  if(screen==="create")return renderCreate();
  if(screen==="unlock")return renderUnlock();
  if(screen==="main")return renderMain();
  app.innerHTML="<div class='card'><h2>جارٍ فتح الخزنة…</h2>"+
    "<p class='muted' id='syncStatus'>"+esc(syncMsg||"فحص جلسة الدخول والمزامنة — ثوانٍ وتنتهي، أو اختر:")+"</p>"+
    (envelopeStr?"<button class='btn block' id='bootLocalBtn'>فتح الخزنة المحلية الآن</button>":"")+
    "<button class='btn ghost block' id='bootRetryBtn'>إعادة المحاولة</button>"+
    "<button class='btn ghost block' id='bootFixBtn'>إصلاح الدخول (يمسح الجلسة فقط)</button></div>";
  const bl=$("bootLocalBtn");if(bl)bl.onclick=()=>{screen="unlock";render()};
  $("bootRetryBtn").onclick=async()=>{await syncNow("retry");
    if(screen==="boot"){screen=envelopeStr?"unlock":"auth";render()}};
  $("bootFixBtn").onclick=fixLogin;
}
function isStandalone(){return window.matchMedia("(display-mode: standalone)").matches||navigator.standalone===true}
function installBannerHtml(){
  if(isStandalone())return "";
  return "<div class='card'><h2>⬇ ثبّت خزنة على تليفونك</h2>"+
  "<p class='muted'>ثبّتها عشان تفتحها من الشاشة الرئيسية، وحسابك وبياناتك المشفرة محفوظة على إيميلك وتتزامن على أجهزتك.</p>"+
  (installPrompt?"<button class='btn gold block' id='authInstallBtn'>تثبيت التطبيق الآن</button>"
   :"<p class='muted'>من قائمة المتصفح ⋮ اختر «تثبيت التطبيق» أو «إضافة إلى الشاشة الرئيسية».</p>")+"</div>";
}
function bindInstallBanner(){
  const b=$("authInstallBtn");if(!b)return;
  b.onclick=async()=>{if(!installPrompt)return;installPrompt.prompt();
    try{await installPrompt.userChoice}catch(e){} installPrompt=null;
    if(screen==="auth")renderAuth();};
}
function renderAuth(){
  const lastEmail=localStorage.getItem(LS.email)||"";
  const signup=authMode==="signup";
  app.innerHTML=installBannerHtml()+
  "<div class='card'><h2>"+(signup?"إنشاء حساب":"تسجيل الدخول")+"</h2>"+
  (signup
   ?"<p class='muted'>أهلًا بك في خزنة 🔐 أنشئ حسابك بإيميلك: حسابك منفصل تمامًا، وكلمات مرورك مشفرة على جهازك ومتزامنة على أجهزتك بإيميلك. "+
    "بعد إنشاء الحساب (وتأكيد الإيميل إن وصلك رابط) هتنشئ كلمة سر رئيسية تفتح بها خزنتك — احفظها، فبدونها لا يمكن استرجاع الخزنة.</p>"
   :"<p class='muted'>سجّل دخولك بنفس إيميل وباسورد حساب ميزان، لتتزامن خزنتك المشفرة على أي جهاز. "+
    "باسورد الحساب وحده لا يفتح الخزنة — ستحتاج أيضًا كلمة السر الرئيسية.</p>")+
  "<div class='err' id='authErr'></div>"+
  "<label for='email'>الإيميل</label>"+
  "<input id='email' type='email' autocomplete='email' dir='ltr' style='text-align:left' value='"+esc(lastEmail)+"' placeholder='example@mail.com'>"+
  pwField("acctPw","باسورد الحساب",signup?"new-password":"current-password")+
  (signup?"<button class='btn gold block' id='signupBtn'>إنشاء حساب</button>"
         :"<button class='btn block' id='loginBtn'>تسجيل الدخول</button>")+
  "<div style='display:flex;justify-content:space-between;flex-wrap:wrap;margin-top:6px'>"+
  (signup?"<button class='linkbtn' id='loginSwitchBtn'>عندي حساب — تسجيل الدخول</button>"
         :"<button class='linkbtn' id='signupBtn'>إنشاء حساب جديد</button>"+
          "<button class='linkbtn' id='recoverBtn'>نسيت باسورد الحساب</button>")+"</div>"+
  (envelopeStr?"<button class='btn ghost block' id='localOnlyBtn'>فتح الخزنة المحلية على هذا الجهاز بدون دخول</button>":"")+
  "<button class='linkbtn' id='fixLoginBtn'>بيعلّق في الدخول؟ إصلاح الدخول</button>"+
  "</div>"+MASTER_WARN;
  bindInstallBanner();
  const err=m=>{const e=$("authErr");e.textContent=m;e.style.display="block"};
  const creds=()=>{
    const email=$("email").value.trim().toLowerCase(),password=$("acctPw").value;
    if(!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email))throw new Error("أدخل إيميلًا صحيحًا");
    if(password.length<6)throw new Error("باسورد الحساب 6 أحرف على الأقل");
    localStorage.setItem(LS.email,email);
    return {email,password};
  };
  const loginBtnEl=$("loginBtn");if(loginBtnEl)loginBtnEl.onclick=async()=>{
    try{
      const c=creds();$("loginBtn").disabled=true;$("loginBtn").textContent="جارٍ تسجيل الدخول…";
      const body=await cloudFetch("/auth/v1/token?grant_type=password",
        {method:"POST",body:JSON.stringify(c)});
      if(!body||!body.access_token)throw new Error("تعذّر تسجيل الدخول — حاول مرة أخرى.");
      session={access_token:body.access_token,refresh_token:body.refresh_token,
        expires_at:body.expires_at,user:body.user};
      saveSession();toast("تم تسجيل الدخول");
      screen="boot";render();await syncNow("login");
      if(screen==="boot"){screen=envelopeStr?"unlock":"create";render()}
    }catch(e){diagLog("login",e);
      err(e.offline?"لا يوجد اتصال بالنت — جرّب فتح الخزنة المحلية إن وُجدت."
        :e.timeout?"انتهت مهلة الاتصال — الشبكة بطيئة. حاول مرة أخرى أو افتح الخزنة المحلية."
        :e.message)}
    finally{const b=$("loginBtn");if(b){b.disabled=false;b.textContent="تسجيل الدخول"}}
  };
  const loginSwitch=$("loginSwitchBtn");
  if(loginSwitch)loginSwitch.onclick=()=>{authMode="login";renderAuth()};
  $("signupBtn").onclick=async()=>{
    if(authMode!=="signup"){authMode="signup";renderAuth();return}
    $("signupBtn").disabled=true;$("signupBtn").textContent="جارٍ إنشاء الحساب…";
    try{
      const c=creds();
      const body=await cloudFetch("/auth/v1/signup?redirect_to="+encodeURIComponent(INSTALL_URL),{method:"POST",body:JSON.stringify(c)});
      if(body&&body.access_token){
        session={access_token:body.access_token,refresh_token:body.refresh_token,
          expires_at:body.expires_at,user:body.user};
        saveSession();toast("تم إنشاء الحساب وتسجيل الدخول");
        screen="boot";render();await syncNow("signup");
        if(screen==="boot"){screen=envelopeStr?"unlock":"create";render()}
        return;
      }
      if(body&&body.user&&Array.isArray(body.user.identities)&&!body.user.identities.length)
        throw new Error("يوجد حساب بهذا الإيميل بالفعل — سجّل دخولك بدل إنشاء حساب.");
      toast("تم إنشاء الحساب — افتح إيميلك واضغط رابط التأكيد، ثم سجّل دخولك هنا.");
    }catch(e){diagLog("signup",e);err(e.offline?"لا يوجد اتصال بالنت.":e.message)}
    finally{const b=$("signupBtn");if(b){b.disabled=false;b.textContent="إنشاء حساب"}}
  };
  const recoverBtnEl=$("recoverBtn");if(recoverBtnEl)recoverBtnEl.onclick=async()=>{
    $("recoverBtn").disabled=true;
    try{
      const email=$("email").value.trim().toLowerCase();
      if(!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email))throw new Error("اكتب إيميلك أولًا");
      await cloudFetch("/auth/v1/recover?redirect_to="+encodeURIComponent(INSTALL_URL),{method:"POST",body:JSON.stringify({email})});
      toast("أرسلنا رابط إعادة تعيين باسورد الحساب إلى إيميلك إن كان مسجلًا.");
    }catch(e){diagLog("recover",e);err(e.offline?"لا يوجد اتصال بالنت.":e.message)}
    finally{const b=$("recoverBtn");if(b)b.disabled=false}
  };
  const lo=$("localOnlyBtn");
  if(lo)lo.onclick=()=>{screen="unlock";render()};
  $("fixLoginBtn").onclick=fixLogin;
  $("acctPw").addEventListener("keydown",e=>{if(e.key==="Enter")$(signup?"signupBtn":"loginBtn").click()});
}
function renderCreate(){
  app.innerHTML=
  "<div class='card'><h2>إنشاء خزنتك</h2>"+
  "<p class='muted'>اختر <b>كلمة سر رئيسية</b> خاصة بالخزنة، مختلفة عن باسورد الإيميل. "+
  "بها تُشفَّر كلمات مرورك على جهازك قبل أي مزامنة، ولا تغادر جهازك أبدًا.</p>"+
  MASTER_WARN+
  "<div class='err' id='createErr'></div>"+
  pwField("master1","كلمة السر الرئيسية (12 حرفًا على الأقل)","new-password")+
  "<div class='strength'><i id='strengthBar'></i></div>"+
  pwField("master2","تأكيد كلمة السر الرئيسية","new-password")+
  "<button class='btn gold block' id='createBtn'>إنشاء الخزنة</button></div>";
  bindStrength("master1","strengthBar");
  $("createBtn").onclick=async()=>{
    const err=m=>{const e=$("createErr");e.textContent=m;e.style.display="block"};
    const p1=$("master1").value,p2=$("master2").value;
    const policyErr=masterPasswordError(p1); if(policyErr)return err(policyErr);
    if(p1!==p2)return err("تأكيد كلمة السر لا يطابق كلمة السر الرئيسية.");
    $("createBtn").disabled=true;$("createBtn").textContent="جارٍ إنشاء الخزنة وتشفيرها…";
    try{
      if(cloudNewer())throw newerEnvelopeError();
      vault=validateVault({version:1,updatedAt:new Date().toISOString(),items:[],deleted:[]});
      const made=await makeEnvelope(vault,p1);
      vaultKey=made.key;vaultSalt=made.saltB64;vaultIter=made.iterations;
      saveEnvelopeLocal(JSON.stringify(made.envelope));
      meta.pending=true;saveMeta();
      screen="main";render();resetIdle();
      toast("تم إنشاء خزنتك — أضف أول كلمة سر");
      if(session)uploadVault(false);
    }catch(e){err("تعذّر إنشاء الخزنة: "+e.message);$("createBtn").disabled=false}
  };
}
function renderUnlock(){
  const bioRec=usableBio();
  app.innerHTML=
  "<div class='card'><h2>🔒 الخزنة مقفلة</h2>"+
  (bioRec?"<button class='btn gold block' id='bioUnlockBtn'>👆 الفتح بالبصمة</button>"+
          "<p class='muted' style='text-align:center'>أو أدخل كلمة السر الرئيسية:</p>"
         :"<p class='muted'>أدخل كلمة السر الرئيسية لفتح الخزنة على هذا الجهاز.</p>")+
  (syncMsg?"<p class='muted' id='syncStatus'>"+esc(syncMsg)+"</p>":"<p class='muted' id='syncStatus'></p>")+
  "<div class='err' id='unlockErr'></div>"+
  pwField("masterPw","كلمة السر الرئيسية","current-password")+
  "<button class='btn block' id='unlockBtn'>فتح الخزنة</button>"+
  (session?"<button class='btn ghost block' id='logoutBtn2'>تسجيل خروج الحساب</button>"
          :"<button class='btn ghost block' id='toAuthBtn'>تسجيل دخول الحساب للمزامنة</button>")+
  "<button class='linkbtn' id='fixLoginBtn2'>بيعلّق في الدخول؟ إصلاح الدخول</button>"+
  "</div>"+MASTER_WARN;
  const err=m=>{const e=$("unlockErr");e.textContent=m;e.style.display="block"};
  $("unlockBtn").onclick=async()=>{
    const pw=$("masterPw").value;
    if(!pw)return err("أدخل كلمة السر الرئيسية");
    $("unlockBtn").disabled=true;$("unlockBtn").textContent="جارٍ فك التشفير…";
    try{
      const opened=await openEnvelope(JSON.parse(envelopeStr),pw);
      vault=opened.vault;vaultKey=opened.key;vaultSalt=opened.saltB64;vaultIter=opened.iterations;
      unlockFails=0;screen="main";render();resetIdle();
      if(conflictRow)openConflict(conflictRow);
      else if(session)syncNow("unlock");
    }catch(e){
      if(e.newerEnvelope){err(e.message);
        const b=$("unlockBtn");if(b){b.disabled=false;b.textContent="فتح الخزنة"}return}
      unlockFails++;
      err("كلمة السر الرئيسية غير صحيحة — حاول مرة أخرى.");
      await new Promise(r=>setTimeout(r,Math.min(1000*unlockFails,5000)));
      const b=$("unlockBtn");if(b){b.disabled=false;b.textContent="فتح الخزنة"}
    }
  };
  $("masterPw").addEventListener("keydown",e=>{if(e.key==="Enter")$("unlockBtn").click()});
  const bb=$("bioUnlockBtn");
  if(bb)bb.onclick=async()=>{
    bb.disabled=true;bb.textContent="جارٍ التحقق… أكّد ببصمتك";
    try{
      const opened=await unlockWithBiometric();
      vault=opened.vault;vaultKey=opened.key;vaultSalt=opened.saltB64;vaultIter=opened.iterations;
      unlockFails=0;screen="main";render();resetIdle();
      if(conflictRow)openConflict(conflictRow);
      else if(session)syncNow("unlock");
    }catch(e){
      err(e.message);
      const b=$("bioUnlockBtn");if(b){b.disabled=false;b.textContent="👆 الفتح بالبصمة"}
    }
  };
  const lo=$("logoutBtn2");if(lo)lo.onclick=logout;
  const ta=$("toAuthBtn");if(ta)ta.onclick=()=>{screen="auth";render()};
  $("fixLoginBtn2").onclick=fixLogin;
  setTimeout(()=>{const i=$("masterPw");if(i)i.focus()},60);
}
function safeUrl(u){
  if(!u)return "";
  const t=u.trim();
  if(/^https?:\/\//i.test(t))return t;
  if(/^[\w-]+(\.[\w-]+)+(\/\S*)?$/.test(t))return "https://"+t;
  return "";
}
/* Web address to open for changing the password, or "" when there is no
   real site: https as-is, bare domain gets https://, androidapp://
   package falls back to a domain-like title, else the reversed package
   domain (com.careem.acma -> careem.com). A domain-like title counts.
   Never invents a link. */
function packageOf(u){
  const m=/^androidapp:\/\/([^\/?#\s]+)/i.exec(String(u||"").trim());
  if(!m)return "";
  const pkg=m[1].toLowerCase();
  return /^[a-z][a-z0-9_]*(\.[a-z][a-z0-9_]*)+$/.test(pkg)?pkg:"";
}
function openTarget(url,title){
  const t=String(url||"").trim();
  if(/^https?:\/\/\S+$/i.test(t))return t;
  const pkg=packageOf(t);
  if(pkg){
    const th=hostOf(title);
    if(th)return "https://"+th;
    const labels=pkg.split(".");
    if(labels.length>=2&&/^(com|org|net|io|co|app|sa|eg|ae|me|info)$/.test(labels[0])){
      const cand=labels[1]+"."+labels[0];
      if(hostOf(cand))return "https://"+cand;
    }
    return "";
  }
  if(/^[\w-]+(\.[\w-]+)+(\/\S*)?$/.test(t))return "https://"+t;
  const th=hostOf(title);
  return th?"https://"+th:"";
}

/* Site icons: small favicon before each item. Default source chain is
   the site itself only (/favicon.ico, /apple-touch-icon.png,
   /favicon.png), so nothing goes to a third party. DuckDuckGo/Google
   icon services are a separate opt-in in settings (off by default,
   including for existing users); when enabled only the domain is sent,
   never username/password/title. Fetching can be turned off entirely,
   then only the coloured initial letter shows. */
function faviconsOn(){try{return localStorage.getItem(LS.favicons)!=="off"}catch(e){return true}}
function faviconExternalOn(){try{return localStorage.getItem(LS.faviconExternal)==="on"}catch(e){return false}}
function hostOf(s){
  if(!s)return "";
  let t=String(s).trim().toLowerCase();
  t=t.replace(/^[a-z][a-z0-9+.-]*:\/\//,"");
  t=t.split(/[\/?#\s]/)[0];
  if(t.includes("@"))t=t.slice(t.lastIndexOf("@")+1);
  if(t.includes(":"))t=t.slice(0,t.indexOf(":"));
  if(t.startsWith("www."))t=t.slice(4);
  if(!/^[a-z0-9-]+(\.[a-z0-9-]+)+$/.test(t))return "";
  if(!/^[a-z]{2,}$/.test(t.slice(t.lastIndexOf(".")+1)))return "";
  return t;
}
function iconCandidates(it){
  const out=[];const push=d=>{if(d&&!out.includes(d))out.push(d)};
  const pkg=/^androidapp:\/\//i.test(String(it.url||"").trim());
  const d=hostOf(it.url);
  if(d&&!pkg)push(d);
  push(hostOf(it.title));
  if(pkg&&d){
    const labels=d.split(".");
    if(labels.length>=2&&/^(com|org|net|io|co|app|sa|eg|ae|me|info)$/.test(labels[0]))
      push(hostOf(labels[1]+"."+labels[0]));
    push(d);
  }
  return out;
}
function iconSources(domain){
  const out=["https://"+domain+"/favicon.ico",
    "https://"+domain+"/apple-touch-icon.png",
    "https://"+domain+"/favicon.png"];
  if(faviconExternalOn()){
    out.push("https://icons.duckduckgo.com/ip3/"+domain+".ico",
      "https://www.google.com/s2/favicons?domain="+domain+"&sz=64");
  }
  return out;
}
function nextIcon(img){
  const rest=(img.dataset.srcs||"").split("|").filter(Boolean);
  if(!rest.length){img.remove();return}
  img.dataset.srcs=rest.slice(1).join("|");
  img.src=rest[0];
}
function checkIcon(img){
  if(img.naturalWidth&&img.naturalWidth<16)nextIcon(img);
}
document.addEventListener("error",e=>{
  const t=e.target;
  if(t&&t.classList&&t.classList.contains("favicon-img"))nextIcon(t);
},true);
document.addEventListener("load",e=>{
  const t=e.target;
  if(t&&t.classList&&t.classList.contains("favicon-img"))checkIcon(t);
},true);
function domainOf(it){return iconCandidates(it)[0]||""}
/* Short link label: domain only; androidapp:// shows the derived domain,
   and a link identical to the title is hidden as redundant. */
function displayLink(it){
  const url=String(it.url||"").trim();if(!url)return "";
  const titleHost=hostOf(it.title);
  if(/^androidapp:\/\//i.test(url)){
    const d=iconCandidates(it)[0]||"";
    return d===titleHost?"":d;
  }
  const host=hostOf(url);
  if(host)return host===titleHost?"":host;
  return url;
}
const ICON_COLORS=["#0e4a54","#7a4b00","#5b3a8e","#8e3a3a","#2e6b34","#8e5a00","#33527a","#7a3355","#3a6b6b","#6b4a2e"];
function iconColor(seed){let h=0;const s=String(seed||"").toLowerCase();
  for(let i=0;i<s.length;i++)h=(h*31+s.charCodeAt(i))|0;
  return ICON_COLORS[Math.abs(h)%ICON_COLORS.length]}
function siteIconHtml(it){
  const cands=iconCandidates(it);
  const domain=cands[0]||"";
  const src=(it.title&&it.title.trim())?it.title.trim():domain;
  const letter=src?Array.from(src)[0].toUpperCase():"؟";
  let img="";
  if(domain&&faviconsOn()){
    const all=cands.flatMap(iconSources);
    img="<img class='favicon-img' src='"+esc(all[0])+"' data-srcs='"+esc(all.slice(1).join("|"))+
      "' alt='' loading='lazy' referrerpolicy='no-referrer'>";
  }
  return "<span class='siteicon' style='background:"+iconColor(domain||it.title)+"' aria-hidden='true'>"+esc(letter)+img+"</span>";
}
function renderMain(){
  const cats=["الكل"].concat(Array.from(new Set(CATEGORIES.concat(vault.items.map(x=>x.category)))));
  const q=searchQ.trim().toLowerCase();
  const items=vault.items.filter(it=>{
    if(filterCat!=="الكل"&&it.category!==filterCat)return false;
    if(!q)return true;
    return [it.title,it.username,it.url,it.category,it.notes]
      .join(" ").toLowerCase().includes(q);
  }).sort((a,b)=>{
    if(sortMode==="recent")return String(b.updatedAt).localeCompare(String(a.updatedAt));
    if(sortMode==="title")return a.title.localeCompare(b.title,"ar");
    if(!!b.favorite!==!!a.favorite)return b.favorite?1:-1;
    return a.title.localeCompare(b.title,"ar");});
  const health=vaultHealth(vault.items);
  const catCount=new Set(vault.items.map(x=>x.category)).size;
  let html="<div class='dash'>"+
    "<div class='stat'><b>"+health.total+"</b><span>عنصر في الخزنة</span></div>"+
    "<div class='stat'><b>"+catCount+"</b><span>تصنيف مستخدم</span></div>"+
    "<div class='stat'><b>"+(health.weak+health.reused)+"</b><span>تنبيه أمان (ضعيفة/مكررة)</span></div>"+
    "<div class='stat'><b style='font-size:15px;padding-top:5px'>"+esc(meta.lastSyncedUpdatedAt?fmtDate(meta.lastSyncedUpdatedAt):"—")+"</b><span>آخر مزامنة سحابية</span></div></div>"+
    "<div class='statusbar'>"+syncPillHtml()+
    "<button class='linkbtn' id='syncBtn'>مزامنة الآن</button>"+
    "<button class='linkbtn' id='settingsBtn'>⚙ الإعدادات والنسخ الاحتياطي</button></div>"+
    "<div class='searchwrap'><input id='search' type='search' placeholder='ابحث عن موقع أو حساب…' value='"+esc(searchQ)+"' autocomplete='off'></div>"+
    "<div class='chips'>"+cats.map(c=>"<button class='chip"+(c===filterCat?" on":"")+
      "' data-cat='"+esc(c)+"'>"+esc(c)+"</button>").join("")+"</div>"+
    "<div class='sortrow'><span class='muted'>الترتيب:</span><select id='sortSel'>"+
    "<option value='fav'"+(sortMode==="fav"?" selected":"")+">المفضلة أولًا</option>"+
    "<option value='title'"+(sortMode==="title"?" selected":"")+">الاسم</option>"+
    "<option value='recent'"+(sortMode==="recent"?" selected":"")+">الأحدث تعديلًا</option></select>"+
    (health.weak||health.reused?"<span class='muted'>⚠ "+health.weak+" ضعيفة، "+health.reused+" مكررة — غيّرها من مواقعها</span>":"<span class='muted'>🛡 حالة الأمان جيدة</span>")+"</div>";
  if(!vault.items.length){
    html+="<div class='empty'><div class='big'>🔐</div><p>خزنتك فارغة بعد.<br>دوس «+ إضافة» لحفظ أول كلمة سر.</p></div>";
  }else if(!items.length){
    html+="<div class='empty'><p>لا نتائج مطابقة لبحثك.</p></div>";
  }
  for(const it of items){
    const url=openTarget(it.url,it.title);
    const shown=shownIds.has(it.id);
    const linkLabel=displayLink(it);
    html+="<div class='item'><div class='top'>"+siteIconHtml(it)+
      "<div class='headtext'><div class='title' title='"+esc(it.title)+"'>"+
      (url?"<a href='"+esc(url)+"' target='_blank' rel='noopener noreferrer'>"+esc(it.title)+"</a>":esc(it.title))+"</div>";
    if(it.username)html+="<div class='meta' title='"+esc(it.username)+"'>👤 "+esc(it.username)+"</div>";
    if(linkLabel)html+="<div class='meta'>🔗 "+(url?"<a href='"+esc(url)+"' target='_blank' rel='noopener noreferrer'>"+esc(linkLabel)+"</a>":esc(linkLabel))+"</div>";
    html+="</div><span class='cat'>"+esc(it.category)+"</span>"+
      "<button class='favbtn' data-act='fav' data-id='"+esc(it.id)+"' title='مفضلة' aria-label='تثبيت في المفضلة'>"+(it.favorite?"★":"☆")+"</button></div>";
    const epw=effectivePassword(it);
    if(!epw){
      html+="<div class='pwline'><code class='nopw'>لا توجد كلمة مرور محفوظة</code>"+
        "<button class='iconbtn' disabled title='لا توجد كلمة مرور' aria-label='لا توجد كلمة مرور محفوظة'>👁</button>"+
        "<button class='iconbtn' disabled title='لا توجد كلمة مرور' aria-label='لا توجد كلمة مرور للنسخ'>📋</button></div>";
    }else{
      const pwText=!shown?"••••••••••":(epw.trim()?epw:"مسافات فقط ("+epw.length+")");
      html+="<div class='pwline'><code>"+esc(pwText)+"</code>"+
        "<button class='iconbtn' data-act='show' data-id='"+esc(it.id)+"' title='إظهار/إخفاء' aria-label='إظهار أو إخفاء كلمة السر'>"+(shown?"🙈":"👁")+"</button>"+
        "<button class='iconbtn' data-act='copypw' data-id='"+esc(it.id)+"' title='نسخ كلمة السر' aria-label='نسخ كلمة السر'>📋</button></div>";
    }
    if(it.notes)html+="<div class='note'>📝 "+esc(it.notes)+"</div>";
    html+="<div class='actions'>"+
      (it.username?"<button class='btn ghost small' data-act='copyuser' data-id='"+esc(it.id)+"'>نسخ اسم المستخدم</button>":"")+
      "<button class='btn ghost small' data-act='edit' data-id='"+esc(it.id)+"'>✏ تعديل</button>"+
      "<button class='btn danger small' data-act='del' data-id='"+esc(it.id)+"'>حذف</button></div></div>";
  }
  html+="<button class='fab' id='addBtn'>+ إضافة</button>";
  app.innerHTML=html;
  $("sortSel").onchange=e=>{sortMode=e.target.value;renderMain()};
  $("search").addEventListener("input",e=>{
    searchQ=e.target.value;const pos=e.target.selectionStart;
    renderMain();const s=$("search");s.focus();s.setSelectionRange(pos,pos);
  });
  app.querySelectorAll("[data-cat]").forEach(b=>b.onclick=()=>{filterCat=b.dataset.cat;renderMain()});
  $("addBtn").onclick=()=>openItemForm(null);
  $("settingsBtn").onclick=openSettings;
  $("syncBtn").onclick=async()=>{
    if(!session){toast("سجّل دخولك أولًا من الإعدادات للمزامنة",true);openSettings();return}
    await syncNow("manual");if(screen==="main")renderMain();
  };
  app.querySelectorAll("[data-act]").forEach(b=>b.onclick=async()=>{
    const it=vault.items.find(x=>x.id===b.dataset.id);if(!it)return;
    const act=b.dataset.act;
    if(act==="fav"){it.favorite=!it.favorite;it.updatedAt=new Date().toISOString();await persistVault();renderMain()}
    else if(act==="show"){shownIds.has(it.id)?shownIds.delete(it.id):shownIds.add(it.id);renderMain()}
    else if(act==="copypw"){const epw=effectivePassword(it);if(epw)copyText(epw,"كلمة السر");else toast("لا توجد كلمة مرور محفوظة لهذا العنصر",true)}
    else if(act==="copyuser")copyText(it.username,"اسم المستخدم");
    else if(act==="edit")openItemForm(it);
    else if(act==="del"){
      if(await confirmSheet("حذف «"+it.title+"»؟",
        "سيُحذف هذا العنصر من الخزنة ومن كل أجهزتك عند المزامنة.","حذف")){
        vault.items=vault.items.filter(x=>x.id!==it.id);
        vault.deleted.push({id:it.id,at:new Date().toISOString()});
        shownIds.delete(it.id);
        await persistVault();renderMain();toast("تم الحذف");
      }
    }
  });
}
function openItemForm(it){
  const isNew=!it;
  it=it||{title:"",url:"",username:"",password:"",notes:"",category:"عام"};
  openSheet("<h2>"+(isNew?"إضافة كلمة سر":"تعديل «"+esc(it.title)+"»")+"</h2>"+
    "<label for='fTitle'>اسم الموقع / الخدمة *</label>"+
    "<input id='fTitle' value='"+esc(it.title)+"' placeholder='مثال: البنك، البريد، انستجرام' autocomplete='off'>"+
    "<label for='fCat'>التصنيف</label><select id='fCat'>"+
      CATEGORIES.map(c=>"<option"+(c===it.category?" selected":"")+">"+c+"</option>").join("")+"</select>"+
    "<label for='fUrl'>الرابط</label>"+
    "<input id='fUrl' dir='ltr' style='text-align:left' value='"+esc(it.url)+"' placeholder='example.com' autocomplete='off'>"+
    "<div id='openSiteWrap'></div>"+
    "<label for='fUser'>اسم المستخدم / الإيميل</label>"+
    "<input id='fUser' value='"+esc(it.username)+"' autocomplete='off'>"+
    pwField("fPw","كلمة السر","new-password")+
    "<div class='genrow'><span class='muted'>طول المولّد: <b id='genLenVal'>16</b></span>"+
    "<input type='range' id='genLen' min='12' max='32' value='16'>"+
    "<button type='button' class='btn ghost small' id='genBtn'>🎲 توليد قوية</button></div>"+
    "<div class='checkrow'><label><input type='checkbox' id='genDigits' checked> أرقام</label>"+
    "<label><input type='checkbox' id='genSymbols' checked> رموز</label></div>"+
    "<label for='fNotes'>ملاحظات</label><textarea id='fNotes'>"+esc(it.notes)+"</textarea>"+
    "<div class='err' id='formErr'></div>"+
    "<div class='rowbtns'><button class='btn ghost' id='formCancel'>إلغاء</button>"+
    "<button class='btn gold' id='formSave'>حفظ مشفرًا</button></div>");
  $("fPw").value=effectivePassword(it);
  const refreshOpenSite=()=>{
    const t=openTarget($("fUrl").value,$("fTitle").value);
    $("openSiteWrap").innerHTML=t?
      "<a class='opensitelink' href='"+esc(t)+"' target='_blank' rel='noopener noreferrer'>فتح الموقع لتغيير كلمة السر ↗</a>":"";
  };
  $("fUrl").addEventListener("input",refreshOpenSite);
  $("fTitle").addEventListener("input",refreshOpenSite);
  refreshOpenSite();
  $("genLen").addEventListener("input",e=>$("genLenVal").textContent=e.target.value);
  $("genBtn").onclick=()=>{
    $("fPw").value=generatePassword(Number($("genLen").value),
      {digits:$("genDigits").checked,symbols:$("genSymbols").checked});
    $("fPw").type="text";
    toast("تم توليد كلمة سر قوية — احفظها في الخزنة وغيّرها في الموقع نفسه");
  };
  $("formCancel").onclick=closeSheet;
  $("formSave").onclick=async()=>{
    const title=$("fTitle").value.trim();
    if(!title){const e=$("formErr");e.textContent="اكتب اسم الموقع أو الخدمة";e.style.display="block";return}
    const now=new Date().toISOString();
    const data={title,category:$("fCat").value,url:$("fUrl").value.trim(),
      username:$("fUser").value.trim(),password:$("fPw").value,
      notes:$("fNotes").value.trim(),updatedAt:now};
    if(isNew)vault.items.push(Object.assign({id:newId(),createdAt:now},data));
    else Object.assign(it,data);
    closeSheet();
    await persistVault();renderMain();
    toast(isNew?"تمت الإضافة والتشفير":"تم الحفظ والتشفير");
  };
  setTimeout(()=>$("fTitle").focus(),60);
}
function openSettings(){
  openSheet("<h2>⚙ الإعدادات والنسخ الاحتياطي</h2>"+
    "<p class='muted' id='syncStatus'>"+esc(syncMsg||"")+"</p>"+
    "<p class='muted'>الحساب: "+(session?esc(session.user&&session.user.email||"مسجل الدخول"):"غير مسجل — الخزنة محلية فقط")+
    "<br>آخر حفظ سحابي: "+esc(fmtDate(meta.lastSyncedUpdatedAt))+
    "<br>القفل التلقائي بعد 5 دقائق خمول. النسخة الاحتياطية المنزّلة مشفرة بنفس كلمة السر الرئيسية.</p>"+
    "<h3 style='margin:16px 0 6px'>👆 الفتح بالبصمة</h3>"+
    "<p class='muted'>"+(usableBio()
      ?"مفعّل على هذا الجهاز. البصمة تفتح الخزنة هنا فقط، وكلمة السر الرئيسية تظل مطلوبة على أي جهاز آخر."
      :"غير مفعّل على هذا الجهاز. عند التفعيل تُلفّ كلمة السر الرئيسية بتشفير مفتاحه من بصمتك محليًا فقط، دون رفع أي شيء للسحابة.")+"</p>"+
    "<h3 style='margin:16px 0 6px'>🔗 مشاركة خزنة</h3>"+
    "<p class='muted'>ابعت الرابط ده لأي حد: هيظهر له إنشاء حساب مباشرة، وحسابه وبياناته المشفرة تتحفظ على إيميله وتليفونه منفصلة عن حسابك. واحفظه بره التليفون لنفسك كمان، فلو غيّرت الجهاز ترجع خزنتك بتسجيل دخولك.</p>"+
    "<div class='installlink'>"+JOIN_URL+"</div>"+
    "<div class='settingsbtns'>"+
    "<button class='btn ghost' id='setCopyLink'>📋 نسخ رسالة المشاركة</button>"+
    "<button class='btn ghost' id='setShareLink'>مشاركة خزنة</button>"+
    (installPrompt?"<button class='btn gold' id='setInstall'>⬇ تثبيت التطبيق على هذا الجهاز</button>":"")+
    "<button class='btn ghost' id='setTheme'>"+(document.documentElement.dataset.theme==="dark"?"☀️ الوضع النهاري":"🌙 الوضع الليلي")+"</button>"+
    "<p class='muted'>🖼 أيقونات المواقع: "+(faviconsOn()?"مفعّلة — تُجلب من الموقع نفسه فقط، ولا يُرسل أي شيء لطرف ثالث.":"موقوفة — يظهر الحرف الأول فقط ولا يُطلب أي شيء.")+"</p>"+
    "<button class='btn ghost' id='setFavicons'>"+(faviconsOn()?"🖼 إيقاف جلب أيقونات المواقع":"🖼 تفعيل جلب أيقونات المواقع")+"</button>"+
    "<p class='muted'>"+(faviconExternalOn()?"خدمات الأيقونات الخارجية مفعّلة باختيارك: إن لم يقدّم الموقع أيقونة يُرسل نطاقه فقط إلى DuckDuckGo/جوجل — لا اسم مستخدم ولا كلمة مرور أبدًا، لكنهما يعرفان أن هذا النطاق في خزنتك.":"خدمات الأيقونات الخارجية (DuckDuckGo/جوجل) موقوفة افتراضيًا لحماية خصوصيتك: تفعيلها يعني إرسال نطاق الموقع لطرف ثالث عند غياب أيقونته، فيعرف أن النطاق في خزنتك.")+"</p>"+
    "<button class='btn ghost' id='setFaviconExternal'>"+(faviconExternalOn()?"إيقاف خدمات الأيقونات الخارجية":"تفعيل خدمات الأيقونات الخارجية (اختياري)")+"</button>"+
    "<button class='btn ghost' id='setGen'>🎲 مولّد كلمات سر قوية</button>"+
    (session?"<button class='btn ghost' id='setSync'>☁ مزامنة الآن</button>"
            :"<button class='btn' id='setLogin'>تسجيل دخول الحساب للمزامنة</button>")+
    "<h3 style='margin:16px 0 6px'>🕘 لقطات محلية قبل الاستبدال</h3>"+
    "<p class='muted'>قبل استبدال خزنتك بنسخة السحابة أو استعادة لقطة، تُحفظ لقطة مشفرة محلية تلقائيًا (آخر 5). الاستعادة لا تحذف الحالية: تُؤخذ لقطة منها أولًا.</p>"+
    (loadSnapshots().length?loadSnapshots().slice().reverse().map((sn,i)=>
      "<button class='btn ghost' data-snap='"+esc(sn.at)+"'>استعادة لقطة "+esc(fmtDate(sn.at))+
      (typeof sn.count==="number"?" — "+sn.count+" عنصرًا":"")+"</button>").join("")
      :"<p class='muted'>لا لقطات بعد — ستظهر هنا تلقائيًا عند أول استبدال من السحابة.</p>")+
    "<button class='btn ghost' id='setExport'>⬇ تنزيل نسخة احتياطية مشفرة</button>"+
    "<button class='btn ghost' id='setImport'>⬆ استيراد نسخة احتياطية مشفرة</button>"+
    "<button class='btn ghost' id='setBwImport'>⬆ استيراد من Bitwarden (JSON)</button>"+
    "<button class='btn ghost' id='setGoogleImport'>⬆ استيراد/تحديث من Google Passwords (CSV)</button>"+
    (usableBio()
      ?"<button class='btn danger' id='setBioDisable'>👆 إلغاء تفعيل الفتح بالبصمة</button>"
      :"<button class='btn ghost' id='setBioEnable'>👆 تفعيل الفتح بالبصمة</button>")+
    "<button class='btn ghost' id='setChangeMaster'>🔑 تغيير كلمة السر الرئيسية</button>"+
    "<button class='btn ghost' id='setLock'>🔒 قفل الخزنة الآن</button>"+
    (session?"<button class='btn danger' id='setLogout'>تسجيل خروج الحساب</button>":"")+
    "<button class='btn' id='setClose'>إغلاق</button></div>"+MASTER_WARN);
  $("setClose").onclick=closeSheet;
  $("setCopyLink").onclick=()=>copyText(SHARE_TEXT,"رسالة المشاركة");
  $("setShareLink").onclick=async()=>{
    try{if(navigator.share)await navigator.share({title:"خزنة | KHAZNA",text:SHARE_TEXT,url:JOIN_URL});
        else await copyText(SHARE_TEXT,"رسالة المشاركة");}
    catch(e){}};
  const si=$("setInstall");
  if(si)si.onclick=async()=>{closeSheet();installPrompt.prompt();
    try{await installPrompt.userChoice}catch(e){} installPrompt=null;};
  $("setTheme").onclick=()=>{toggleTheme();openSettings()};
  $("setFavicons").onclick=()=>{
    try{localStorage.setItem(LS.favicons,faviconsOn()?"off":"on")}catch(e){}
    toast(faviconsOn()?"فُعّلت أيقونات المواقع":"أُوقف جلب الأيقونات — ستظهر الحروف");
    openSettings();if(screen==="main")renderMain();
  };
  $("setFaviconExternal").onclick=()=>{
    try{localStorage.setItem(LS.faviconExternal,faviconExternalOn()?"off":"on")}catch(e){}
    toast(faviconExternalOn()?"فُعّلت خدمات الأيقونات الخارجية":"أُوقفت — الأيقونات من الموقع نفسه فقط");
    openSettings();if(screen==="main")renderMain();
  };
  $("setGen").onclick=openGenerator;
  $("setLock").onclick=()=>{closeSheet();lockVault(true)};
  document.querySelectorAll("[data-snap]").forEach(b=>{b.onclick=async()=>{
    const sn=loadSnapshots().find(x=>x.at===b.getAttribute("data-snap"));
    if(!sn)return;
    try{checkEnvelope(JSON.parse(sn.envelope))}
    catch(e){toast(e.message,true);return} /* newer snapshot: zero writes */
    if(!(await confirmSheet("استعادة هذه اللقطة؟",
      "لقطة بتاريخ "+fmtDate(sn.at)+(typeof sn.count==="number"?" وفيها "+sn.count+" عنصرًا":"")+
      ". ستُؤخذ لقطة من خزنتك الحالية أولًا، ثم تحل اللقطة محلها وتُزامَن بعد فحص التعارض.",
      "استعادة اللقطة"))){openSettings();return}
    takeSnapshot();
    closeSheet();
    saveEnvelopeLocal(sn.envelope);
    usableBio();
    meta.pending=true;delete meta.guardDeclinedHash;saveMeta();
    if(vaultKey){
      try{
        vault=await decryptWithKey(JSON.parse(sn.envelope),vaultKey);
        const env=JSON.parse(sn.envelope);vaultSalt=env.kdf.salt;vaultIter=env.kdf.iterations;
        renderMain();toast("تمت استعادة اللقطة — ستُزامَن الآن");
        if(session)uploadVault(false);
        return;
      }catch(e){/* different master password: lock and ask */}
    }
    lockVault(false);screen="unlock";render();
    toast("تمت استعادة اللقطة — أدخل كلمة سرها الرئيسية");
  }});
  $("setExport").onclick=exportBackup;
  $("setImport").onclick=()=>$("importFile").click();
  $("setBwImport").onclick=()=>$("bwFile").click();
  $("setGoogleImport").onclick=()=>$("googleFile").click();
  $("setChangeMaster").onclick=openChangeMaster;
  const sbe=$("setBioEnable");if(sbe)sbe.onclick=openEnableBiometric;
  const sbd=$("setBioDisable");
  if(sbd)sbd.onclick=async()=>{
    if(await confirmSheet("إلغاء تفعيل البصمة؟",
      "ستُمسح مادة الفتح بالبصمة من هذا الجهاز، وستفتح الخزنة بكلمة السر الرئيسية فقط. "+
      "بياناتك وخزنتك لا تتأثر.","إلغاء التفعيل")){
      clearBio();toast("تم إلغاء الفتح بالبصمة على هذا الجهاز");openSettings();
    }else openSettings();
  };
  const ss=$("setSync");if(ss)ss.onclick=async()=>{closeSheet();await syncNow("manual");if(screen==="main")renderMain()};
  const sl=$("setLogin");if(sl)sl.onclick=()=>{closeSheet();lockVault(false);screen="auth";render()};
  const so=$("setLogout");if(so)so.onclick=async()=>{closeSheet();await logout()};
}
function exportBackup(){
  if(!envelopeStr){toast("لا توجد خزنة بعد",true);return}
  const blob=new Blob([JSON.stringify(JSON.parse(envelopeStr),null,2)],{type:"application/json"});
  const a=document.createElement("a");
  a.href=URL.createObjectURL(blob);
  a.download="khazna-backup-"+new Date().toISOString().slice(0,10)+".json";
  document.body.appendChild(a);a.click();a.remove();
  setTimeout(()=>URL.revokeObjectURL(a.href),4000);
  toast("تم تنزيل النسخة المشفرة — احفظها في مكان آمن");
}
$("importFile").addEventListener("change",async e=>{
  const file=e.target.files[0];e.target.value="";
  if(!file)return;
  try{
    const text=await file.text();
    const env=checkEnvelope(JSON.parse(text));
    if(!(await confirmSheet("استيراد نسخة احتياطية؟",
      "ستحل النسخة المستوردة محل خزنة هذا الجهاز، وستحتاج كلمة سرها الرئيسية لفتحها، "+
      "وبعد فتحها ستُزامَن إلى السحابة (مع فحص أي تعارض أولًا).","استيراد")))
      return;
    closeSheet();
    takeSnapshot();
    saveEnvelopeLocal(JSON.stringify(env));
    usableBio(); /* clears biometric material if it belonged to another envelope */
    meta.pending=true;saveMeta();
    lockVault(false);screen="unlock";render();
    toast("تم الاستيراد — أدخل كلمة السر الرئيسية الخاصة بهذه النسخة");
  }catch(err){toast(err.newerEnvelope?err.message:"ملف غير صالح: "+err.message,true)}
});
$("bwFile").addEventListener("change",async e=>{
  const file=e.target.files[0];e.target.value="";
  if(!file)return;
  if(!vault){toast("افتح الخزنة أولًا ثم استورد",true);return}
  try{
    const text=await file.text();
    const result=convertBitwarden(JSON.parse(text),vault.items);
    const c=result.counts;
    const summary="سيُستورد "+result.items.length+" عنصرًا جديدًا من أصل "+result.total+
      " (تسجيلات دخول: "+c.login+"، بطاقات: "+c.card+"، ملاحظات آمنة: "+c.note+
      "، هويات: "+c.identity+")، وسيُتخطى "+result.duplicates+" مكررًا و"+result.skipped+" محذوفًا/غير صالح.\n\n"+
      "الملف قُرئ على جهازك فقط ولم يُرفع لأي مكان، وبعد التأكيد تُحفظ العناصر مشفرة وتُزامَن كالمعتاد.\n\n"+
      "⚠ مهم: ملف تصدير Bitwarden غير مشفر — احذفه نهائيًا من جهازك بعد الاستيراد.";
    if(!result.items.length){toast("لا عناصر جديدة للاستيراد — كلها مكررة أو غير صالحة",true);return}
    if(!(await confirmSheet("استيراد من Bitwarden؟",summary,"استيراد وحفظ مشفرًا")))return;
    vault.items=vault.items.concat(result.items);
    closeSheet();
    await persistVault();renderMain();
    toast("تم استيراد "+result.items.length+" عنصرًا وحفظها مشفرة — احذف ملف التصدير الآن");
  }catch(err){toast("تعذّر الاستيراد: "+err.message,true)}
});

$("googleFile").addEventListener("change",async e=>{
  const file=e.target.files[0];e.target.value="";
  if(!file)return;
  if(!vault){toast("افتح الخزنة أولًا ثم استورد",true);return}
  try{
    const text=await file.text();
    const result=planGoogleImport(text,vault.items);
    const c=result.counts;
    const summary="من أصل "+c.total+" حسابًا في الملف: جديد "+c.added+
      "، محدّث كلمة مروره "+c.updated+"، بدون تغيير "+c.unchanged+
      "، تالف/ناقص "+c.invalid+". لن يُحذف أي عنصر من خزنتك.\n\n"+
      "الملف قُرئ على جهازك فقط ولم يُرفع لأي مكان، وبعد التأكيد تُحفظ النتيجة مشفرة وتُزامَن كالمعتاد.\n\n"+
      "⚠ مهم: ملف Google Passwords غير مشفر — احذفه نهائيًا من تليفونك بعد الاستيراد ولا ترسله لأحد.";
    if(!c.added&&!c.updated){
      toast("لا جديد ولا تحديث — كل الحسابات مطابقة أو تالفة. احذف الملف غير المشفر الآن",true);
      return;
    }
    if(!(await confirmSheet("استيراد/تحديث من Google Passwords؟",summary,"تأكيد وحفظ مشفرًا")))return;
    vault.items=result.items;
    closeSheet();
    await persistVault();renderMain();
    toast("تم: جديد "+c.added+" ومحدّث "+c.updated+" — احذف ملف CSV غير المشفر الآن");
  }catch(err){toast("تعذّر الاستيراد: "+err.message,true)}
});
function openChangeMaster(){
  openSheet("<h2>تغيير كلمة السر الرئيسية</h2>"+
    "<p class='muted'>ستُعاد تشفير الخزنة كلها بالكلمة الجديدة وتُزامَن. "+
    "بعد التغيير ستحتاج الكلمة الجديدة على كل أجهزتك."+
    (loadBio()?" الفتح بالبصمة مفعّل على هذا الجهاز: بعد التغيير سنطلب بصمتك لإعادة ربطه بالكلمة الجديدة، وإن ألغيت سيُعطَّل وتفعّله من الإعدادات.":"")+"</p>"+MASTER_WARN+
    "<div class='err' id='cmErr'></div>"+
    pwField("cm1","كلمة السر الرئيسية الجديدة (12 حرفًا على الأقل)","new-password")+
    "<div class='strength'><i id='cmBar'></i></div>"+
    pwField("cm2","تأكيد الكلمة الجديدة","new-password")+
    "<div class='rowbtns'><button class='btn ghost' id='cmCancel'>إلغاء</button>"+
    "<button class='btn gold' id='cmSave'>تغيير وتشفير</button></div>");
  bindStrength("cm1","cmBar");
  $("cmCancel").onclick=closeSheet;
  $("cmSave").onclick=async()=>{
    const err=m=>{const e=$("cmErr");e.textContent=m;e.style.display="block"};
    const p1=$("cm1").value,p2=$("cm2").value;
    const policyErr=masterPasswordError(p1); if(policyErr)return err(policyErr);
    if(p1!==p2)return err("التأكيد لا يطابق الكلمة الجديدة.");
    $("cmSave").disabled=true;
    try{
      if(cloudNewer())throw newerEnvelopeError(); /* zero local/cloud writes */
      if(session){
        const row=await fetchCloudRow();
        if(row&&row.data!==envelopeStr&&row.updated_at!==meta.lastSyncedUpdatedAt){
          conflictRow=row;closeSheet();openConflict(row);
          toast("حل تعارض المزامنة أولًا ثم غيّر كلمة السر",true);return;
        }
      }
      const hadBio=!!loadBio();
      takeSnapshot(); /* encrypted snapshot of the old envelope first */
      const made=await atomicChangeMaster(vault,p1); /* verified in memory */
      vaultKey=made.key;vaultSalt=made.saltB64;vaultIter=made.iterations;
      saveEnvelopeLocal(JSON.stringify(made.envelope));
      meta.pending=true;saveMeta();closeSheet();
      if(hadBio){
        toast("تم تغيير كلمة السر — أكّد ببصمتك لإعادة ربط الفتح بالبصمة");
        const r=await rewrapBiometric(p1,made.saltB64);
        toast(r==="ok"?"تم تغيير كلمة السر الرئيسية وإعادة ربط البصمة 👆"
                      :"تم تغيير كلمة السر الرئيسية — عُطّل الفتح بالبصمة، فعّله من الإعدادات",r!=="ok");
      }else toast("تم تغيير كلمة السر الرئيسية وإعادة التشفير");
      if(session)uploadVault(false);renderMain();
    }catch(e){err(e.newerEnvelope?e.message
        :e.offline?"لا يوجد اتصال — لم يتغير شيء.":e.message);
      const b=$("cmSave");if(b)b.disabled=false}
  };
}
function askMasterPassword(text){
  return new Promise(resolve=>{
    openSheet("<h2>كلمة السر الرئيسية</h2><p class='muted'>"+esc(text)+"</p>"+
      pwField("askPw","كلمة السر الرئيسية","current-password")+
      "<div class='rowbtns'><button class='btn ghost' id='askNo'>إلغاء</button>"+
      "<button class='btn gold' id='askYes'>دمج</button></div>");
    $("askNo").onclick=()=>resolve(null);
    $("askYes").onclick=()=>resolve($("askPw").value||null);
    $("askPw").addEventListener("keydown",e=>{if(e.key==="Enter")$("askYes").click()});
    setTimeout(()=>$("askPw").focus(),60);
  });
}
function openConflict(row){
  openSheet("<h2>⚠ تعارض مزامنة</h2>"+
    "<p class='muted'>تغيّرت الخزنة على هذا الجهاز وفي السحابة (نسخة سحابية بتاريخ "+
    esc(fmtDate(row.updated_at))+") منذ آخر مزامنة. لن نمسح شيئًا تلقائيًا — اختر:</p>"+
    "<div class='settingsbtns'>"+
    "<button class='btn gold' id='cfMerge'>دمج النسختين (الأحدث لكل عنصر يكسب)</button>"+
    "<button class='btn ghost' id='cfLocal'>استخدام نسخة هذا الجهاز ورفعها</button>"+
    "<button class='btn ghost' id='cfCloud'>استخدام النسخة السحابية</button>"+
    "<button class='btn' id='cfLater'>لاحقًا — إبقاء التعارض دون مسح</button></div>");
  $("cfLater").onclick=closeSheet;
  $("cfLocal").onclick=async()=>{
    closeSheet();
    try{
      if(!(await guardBeforeUpload())){if(screen==="main")renderMain();return}
      await pushEnvelope(envelopeStr,{baseline:row.updated_at});toast("تم رفع نسخة هذا الجهاز")}catch(e){toast(e.message,true)}
    if(screen==="main")renderMain();
  };
  $("cfCloud").onclick=async()=>{closeSheet();
    try{await adoptCloudEnvelope(row,"تم استخدام النسخة السحابية")}
    catch(e){toast(e.message,true);if(screen==="main")renderMain()}};
  $("cfMerge").onclick=async()=>{
    try{
      let cloudVault=null;
      try{cloudVault=await decryptWithKey(JSON.parse(row.data),vaultKey)}
      catch(e){
        const pw=await askMasterPassword("أدخل كلمة السر الرئيسية لفك النسخة السحابية ودمجها:");
        if(!pw){openConflict(row);return}
        cloudVault=(await openEnvelope(JSON.parse(row.data),pw)).vault;
      }
      takeSnapshot();
      vault=mergeVaults(vault,cloudVault);
      closeSheet();
      await persistVault();
      /* merged result must overwrite cloud even though it changed */
      try{
        if(!(await guardBeforeUpload())){renderMain();return}
        await pushEnvelope(envelopeStr,{baseline:row.updated_at});toast("تم دمج النسختين ومزامنتهما")}
      catch(e){meta.pending=true;saveMeta();toast("تم الدمج محليًا — ستُزامَن عند عودة الاتصال",true)}
      renderMain();
    }catch(e){toast(e.newerEnvelope?e.message
      :"تعذّر الدمج: كلمة سر غير صحيحة أو نسخة تالفة — لم يُمسح شيء",true)}
  };
}
function toggleTheme(){
  const dark=document.documentElement.dataset.theme!=="dark";
  if(dark)document.documentElement.dataset.theme="dark";
  else delete document.documentElement.dataset.theme;
  try{localStorage.setItem(LS.theme,dark?"dark":"light")}catch(e){}
  $("themeBtn").textContent=dark?"☀️":"🌙";
}
$("themeBtn").onclick=toggleTheme;
function openGenerator(){
  openSheet("<h2>🎲 مولّد كلمات سر قوية</h2>"+
    "<label for='gOut'>كلمة سر مولّدة</label>"+
    "<div class='pwrow'><input id='gOut' dir='ltr' style='text-align:left' readonly>"+
    "<button type='button' class='iconbtn' id='gCopy' title='نسخ' aria-label='نسخ'>📋</button></div>"+
    "<div class='genrow'><span class='muted'>الطول: <b id='gLenVal'>20</b></span>"+
    "<input type='range' id='gLen' min='12' max='40' value='20'></div>"+
    "<div class='checkrow'><label><input type='checkbox' id='gDigits' checked> أرقام</label>"+
    "<label><input type='checkbox' id='gSymbols' checked> رموز</label></div>"+
    "<div class='rowbtns'><button class='btn ghost' id='gClose'>إغلاق</button>"+
    "<button class='btn gold' id='gAgain'>توليد أخرى</button></div>");
  const gen=()=>{$("gOut").value=generatePassword(Number($("gLen").value),
    {digits:$("gDigits").checked,symbols:$("gSymbols").checked})};
  gen();
  $("gLen").addEventListener("input",e=>{$("gLenVal").textContent=e.target.value;gen()});
  $("gDigits").onchange=gen;$("gSymbols").onchange=gen;
  $("gAgain").onclick=gen;
  $("gCopy").onclick=()=>copyText($("gOut").value,"كلمة السر المولّدة");
  $("gClose").onclick=closeSheet;
}
function renderReset(){
  app.innerHTML="<div class='card'><h2>تعيين باسورد حساب جديد</h2>"+
  "<p class='muted'>وصلت من رابط إعادة التعيين في إيميلك. اختر باسورد حساب جديدًا — "+
  "ده باسورد الدخول والمزامنة فقط، وكلمة السر الرئيسية للخزنة لا تتغير.</p>"+
  "<div class='err' id='resetErr'></div>"+
  pwField("resetPw1","باسورد الحساب الجديد","new-password")+
  pwField("resetPw2","تأكيد الباسورد الجديد","new-password")+
  "<button class='btn block' id='resetBtn'>حفظ الباسورد الجديد</button></div>"+MASTER_WARN;
  const err=m=>{const e=$("resetErr");e.textContent=m;e.style.display="block"};
  $("resetBtn").onclick=async()=>{
    const p1=$("resetPw1").value,p2=$("resetPw2").value;
    if(p1.length<6)return err("باسورد الحساب 6 أحرف على الأقل.");
    if(p1!==p2)return err("التأكيد لا يطابق الباسورد الجديد.");
    $("resetBtn").disabled=true;
    try{
      await cloudFetch("/auth/v1/user",{method:"PUT",body:JSON.stringify({password:p1})},true);
      toast("تم تعيين باسورد الحساب الجديد — سجّل دخولك به من أي جهاز");
      screen="boot";render();await syncNow("reset");
      if(screen==="boot"){screen=envelopeStr?"unlock":"create";render()}
    }catch(e){err(e.offline?"لا يوجد اتصال بالنت.":e.message);
      const b=$("resetBtn");if(b)b.disabled=false}
  };
}
function lockVault(showToast){
  vault=null;vaultKey=null;vaultSalt=null;shownIds.clear();searchQ="";
  clearTimeout(idleTimer);closeSheet();
  if(JOIN_MODE&&!session){screen="auth";render()}
  else if(envelopeStr){screen="unlock";render()}
  else{screen=session?"create":"auth";render()}
  if(showToast)toast("تم قفل الخزنة");
}
$("lockBtn").onclick=()=>lockVault(true);
async function logout(){
  if(meta.pending&&!(await confirmSheet("تسجيل الخروج؟",
    "توجد تغييرات لم تُزامَن بعد. ستبقى الخزنة المشفرة على هذا الجهاز.","تسجيل الخروج")))
    return;
  try{await cloudFetch("/auth/v1/logout",{method:"POST",body:"{}"},true)}catch(e){}
  session=null;saveSession();conflictRow=null;
  setSync("تم تسجيل الخروج — الخزنة على هذا الجهاز كما هي.");
  lockVault(false);screen="auth";render();toast("تم تسجيل الخروج");
}
function resetIdle(){
  clearTimeout(idleTimer);
  if(!vault)return;
  idleTimer=setTimeout(()=>{if(vault){lockVault(true);toast("قُفلت الخزنة تلقائيًا بعد 5 دقائق خمول")}},5*60*1000);
}
["pointerdown","keydown","touchstart"].forEach(ev=>
  document.addEventListener(ev,()=>{if(vault)resetIdle()},{passive:true}));
window.addEventListener("online",()=>{
  setSync("⏳ عاد الاتصال — جارٍ المزامنة…","busy");
  if(session&&envelopeStr)syncNow("online");
});
window.addEventListener("offline",()=>{
  setSync("📴 لا يوجد اتصال — تعمل محليًا، والتغييرات تنتظر المزامنة.","off");
});
window.addEventListener("focus",()=>{
  lightCheck("focus"); /* one light check; deduped vs visibilitychange */
});
scheduleLightCheck(); /* ~30s, visible only, jitter + silent backoff */
window.addEventListener("beforeinstallprompt",e=>{
  e.preventDefault();installPrompt=e;
  if(screen==="main")renderMain();
  if(screen==="auth")renderAuth();
});
document.addEventListener("visibilitychange",()=>{
  if(document.visibilityState==="visible")lightCheck("visible");
});

/* ---------- boot ---------- */
(async function boot(){
  const hash=parseAuthHash(location.hash);
  if(hash.access_token&&(hash.type==="recovery"||hash.type==="signup"||hash.type==="magiclink")){
    session={access_token:hash.access_token,refresh_token:hash.refresh_token||"",
      expires_at:Number(hash.expires_at)||Math.floor(Date.now()/1000)+3600,
      user:session&&session.user||{email:localStorage.getItem(LS.email)||""}};
    saveSession();
    try{history.replaceState(null,"",location.pathname+location.search)}catch(e){}
    if(hash.type==="recovery"){screen="reset";render();return}
    toast("تم تأكيد إيميلك — أهلًا بك في خزنة");
  }else if(hash.error_description){
    toast("رابط الإيميل منتهٍ أو غير صالح — اطلب رابطًا جديدًا",true);
    try{history.replaceState(null,"",location.pathname+location.search)}catch(e){}
  }
  if(!navigator.onLine)setSync("📴 لا يوجد اتصال — تعمل محليًا، والتغييرات تنتظر المزامنة.","off");
  /* Show a usable screen immediately; sync runs in background and can
     only move us from boot/auth — it never blocks opening the vault. */
  if(envelopeStr){screen="unlock";render()}
  else if(session){screen="boot";render()}
  else{screen="auth";render()}
  if(session){
    const watchdog=setTimeout(()=>{
      if(screen==="boot"){diagLog("boot-watchdog","sync exceeded 12s");
        screen=envelopeStr?"unlock":"auth";render();
        toast("الاتصال بطيء — فتحنا لك شاشة الدخول، والمزامنة تكمل في الخلفية",true);}
    },12000);
    try{await syncNow("boot")}catch(e){diagLog("boot",e)}
    clearTimeout(watchdog);
    if(screen==="boot"){screen=envelopeStr?"unlock":"auth";render()}
  }
})();
window.addEventListener("error",e=>{
  diagLog("window-error",e.message||"error");
  if(screen==="boot"){screen=envelopeStr?"unlock":"auth";render()}
});
window.addEventListener("unhandledrejection",e=>{
  diagLog("unhandled",e.reason);
  if(screen==="boot"){screen=envelopeStr?"unlock":"auth";render()}
  else toast("حدث خطأ غير متوقع — خزنتك سليمة، حاول مرة أخرى.",true);
});
if("serviceWorker" in navigator){
  navigator.serviceWorker.register("./sw.js",{updateViaCache:"none"})
    .then(reg=>{reg.update().catch(()=>{})}).catch(()=>{});
}
