import {createHash,randomBytes,verify,createPublicKey,timingSafeEqual} from 'node:crypto';
import {InputError} from './schedule.mjs';
const hash=x=>createHash('sha256').update(x).digest('hex');
const now=()=>Math.floor(Date.now()/1000);
const insist=(ok,msg)=>{if(!ok)throw new InputError(msg,403)};
const hex=/^[a-f0-9]{64}$/;
const limits=new Map();
export function machineAccess(policy,actor,action,auth){
  const machine=actor.startsWith('svc:');
  if(!machine){
    insist(auth?.role!=='viewer','Administrator required');
    return false;
  }
  const account=policy.services?.find(s=>s.id===actor);
  insist(auth?.enterprise && auth.role==='signing' && account && Number.isSafeInteger(account.expires)&&account.expires>now(),'Service access denied');
  const grants={deployment:['request','status','preview','ensure'],signer:['pair','export','import','validate','verify','status']};
  insist(Object.hasOwn(grants,account.role)&&grants[account.role].includes(action),'Service action denied');
  if(account.tokenHash!==undefined){
    const token=/^Bearer ([a-f0-9]{64})$/.exec(auth.authorization||'')?.[1];
    insist(token&&hex.test(account.tokenHash)&&timingSafeEqual(Buffer.from(hash(token)),Buffer.from(account.tokenHash)),'Invalid service credential');
  }
  const key=policy.profile+'/'+actor;
  const minute=Math.floor(now()/60);
  const old=limits.get(key);
  const count=old?.minute===minute?old.count+1:1;
  limits.set(key,{minute,count});
  if(count>30)throw new InputError('Signing request limit reached',429);
  return true;
}
export function controls(db,policy,version){
  const profile=policy.profile;
  const strict=policy.fourEyes===true;
  insist(policy.fourEyes===undefined||typeof policy.fourEyes==='boolean','Invalid fourEyes setting');
  if(policy.services!==undefined){
    insist(Array.isArray(policy.services)&&new Set(policy.services.map(s=>s.id)).size===policy.services.length&&policy.services.every(s=>
      /^svc:[a-z0-9_-]{1,60}$/.test(s.id)&&['deployment','signer'].includes(s.role)&&Number.isSafeInteger(s.expires)&&
      (s.tokenHash===undefined||typeof s.tokenHash==='string'&&hex.test(s.tokenHash))),'Invalid signing service configuration');
  }
  if(strict){
    insist(policy.mode==='enforced' && Array.isArray(policy.approvers)&&new Set(policy.approvers.map(a=>a.toLowerCase())).size>=2&&policy.approvers.every(a=>a===a.trim()&&!/^svc:/i.test(a)),'Strict requires two human approvers');
    insist(/^[A-Za-z0-9+/]{43}=$/.test(policy.builderKey)&&policy.keys.every(k=>!Buffer.from(k,'base64').equals(Buffer.from(policy.builderKey,'base64')))&&hex.test(policy.imageDigest)&&/^[a-f0-9]{40,64}$/.test(policy.commit),'Independent build policy required');
  }
  db.exec(`CREATE TABLE IF NOT EXISTS release_requests(id TEXT PRIMARY KEY,profile TEXT,body TEXT,expires INTEGER,used TEXT);
    CREATE TABLE IF NOT EXISTS release_votes(id TEXT,actor TEXT,PRIMARY KEY(id,actor));
    CREATE TABLE IF NOT EXISTS release_pause(profile TEXT PRIMARY KEY);
    CREATE TABLE IF NOT EXISTS release_proofs(id TEXT PRIMARY KEY,body TEXT,signature TEXT);
    CREATE TABLE IF NOT EXISTS release_events(seq INTEGER PRIMARY KEY,body TEXT,digest TEXT);`);
  const q=s=>db.prepare(s);
  function audit(actor,action,id){
    const prev=q('SELECT digest FROM release_events ORDER BY seq DESC LIMIT 1').get()?.digest||'';
    const body=JSON.stringify({prev,profile,version,actor,action,id,time:Date.now()});
    q('INSERT INTO release_events(body,digest) VALUES(?,?)').run(body,hash(body));
  }
  function request(target,files,dry){
    const base={profile,version,target,files,imageDigest:policy.imageDigest,commit:policy.commit};
    const key=hash(JSON.stringify(base));
    if(dry)return {...base,key};
    const existing=q('SELECT body FROM release_requests WHERE profile=? AND expires>? AND used IS NULL').all(profile,now()).find(r=>JSON.parse(r.body).key===key);
    if(existing)return JSON.parse(existing.body);
    q('DELETE FROM release_requests WHERE expires<=?').run(now());
    const item={...base,key,id:randomBytes(32).toString('hex'),issued:now(),expires:now()+3600};
    q('INSERT INTO release_requests VALUES(?,?,?,?,NULL)').run(item.id,profile,JSON.stringify(item),item.expires);
    return item;
  }
  function lookup(id){
    const row=q('SELECT body FROM release_requests WHERE id=? AND profile=? AND expires>? AND used IS NULL').get(id,profile,now());
    insist(row,'Unknown, expired or consumed request');
    const req=JSON.parse(row.body);
    insist(req.version===version&&req.imageDigest===policy.imageDigest&&req.commit===policy.commit,'Request scope changed');
    return req;
  }
  function verifyProof(body,signature){
    const key=createPublicKey({key:{kty:'OKP',crv:'Ed25519',x:Buffer.from(policy.builderKey,'base64').toString('base64url')},format:'jwk'});
    insist(typeof signature==='string'&&signature.length===88&&verify(null,Buffer.from(body),key,Buffer.from(signature,'base64')),'Invalid build attestation');
  }
  function bind(p,meta,files){
    const request=lookup(p.requestId);
    insist(meta.target===request.target&&JSON.stringify(files)===JSON.stringify(request.files),'Build changed');
    if(strict){
      insist(meta.issued>=request.issued-300&&meta.expires-meta.issued<=30*86400,'Invalid release lifetime');
      const body=JSON.stringify({request,manifestId:meta.id});
      verifyProof(body,p.attestation);
      q('INSERT INTO release_proofs VALUES(?,?,?)').run(meta.id,body,p.attestation);
    }
    insist(q('UPDATE release_requests SET used=? WHERE id=? AND used IS NULL').run(meta.id,request.id).changes===1,'Already consumed');
  }
  const votes=id=>q('SELECT actor FROM release_votes WHERE id=?').all(id).map(v=>v.actor).filter(a=>policy.approvers?.includes(a));
  function approved(id,files){
    if(!strict)return;
    const proof=q('SELECT * FROM release_proofs WHERE id=?').get(id);
    insist(proof&&JSON.parse(proof.body).manifestId===id,'Missing independent build attestation');
    if(files)insist(JSON.stringify(JSON.parse(proof.body).request.files)===JSON.stringify(files),'Build inputs changed');
    verifyProof(proof.body,proof.signature);
    insist(new Set(votes(id).map(a=>a.toLowerCase())).size>=2,'Two human approvals required');
  }
  const paused=()=>!!q('SELECT 1 FROM release_pause WHERE profile=?').get(profile);
  return {strict,paused,request,lookup,bind,approved,votes,audit,
    events:()=>q('SELECT * FROM release_events ORDER BY seq').all(),
    pending:()=>q('SELECT body FROM release_requests WHERE profile=? AND expires>? AND used IS NULL').all(profile,now()).map(r=>JSON.parse(r.body)).filter(r=>r.version===version),
    pause(value){q(value?'INSERT OR IGNORE INTO release_pause VALUES(?)':'DELETE FROM release_pause WHERE profile=?').run(profile)},
    vote(id,actor){
      insist(strict&&policy.approvers.includes(actor),'Human approval required');
      insist(!votes(id).some(a=>a.toLowerCase()===actor.toLowerCase()),'Already approved');
      q('INSERT INTO release_votes VALUES(?,?)').run(id,actor);
    }};
}
