import {waves} from './release-waves.mjs';
import {controls,machineAccess} from './release-control.mjs';
import {createHash,createPublicKey,verify} from 'node:crypto';
import {readFileSync,openSync,closeSync,fstatSync,readSync,constants} from 'node:fs';
import {join,isAbsolute} from 'node:path';
import {gzipSync} from 'node:zlib';
import {agentRuntime,agentBundle,goAgentManifest,goAgentBinary,agentBootstrap,windowsAgentArtifact} from './agent-download.mjs';
import {InputError} from './schedule.mjs';

export const targets=['linux-amd64','linux-arm64','windows-amd64'];
export const digest=data=>createHash('sha256').update(data).digest('hex');
const now=()=>Math.floor(Date.now()/1000);
function requireThat(ok,message){if(!ok)throw new InputError(message,400)}
export function bundle(target,version){
  requireThat(targets.includes(target),'Unknown target');
  if(target==='windows-amd64'){
    const exe=readFileSync(new URL('./agents/go/build/patchplan-windows-inventory.exe',import.meta.url));
    return {...agentBundle('windows-update',version).files,'patchplan-windows-inventory.exe':exe.toString('base64'),...agentRuntime('windows-update',version).files};
  }
  const arch=target.split('-')[1];
  const files={['patchplan-agent-'+target]:goAgentBinary(arch).body.toString('base64')};
  for(const name of ['service','timer','openrc']){
    const unit='patchplan-agent-go.'+name;
    files[unit]=readFileSync(new URL('./agents/go/'+unit,import.meta.url)).toString('base64');
  }
  for(const name of ['install.sh','enroll.py'])files[name]=readFileSync(new URL('./agents/linux/'+name,import.meta.url)).toString('base64');
  return files;
}
export function hashes(files){
  return Object.fromEntries(Object.keys(files).sort().map(k=>[k,digest(Buffer.from(files[k],'base64'))]));
}
export function check(packet,policy,version,expected=bundle){
  const {manifest,signature,files}=packet;
  requireThat(typeof manifest==='string'&&manifest.length<8192&&typeof signature==='string'&&signature.length===88,'Invalid proof');
  const key=policy.keys.find(k=>verify(null,Buffer.from(manifest),createPublicKey({key:Buffer.concat([Buffer.from('302a300506032b6570032100','hex'),Buffer.from(k,'base64')]),type:'spki',format:'der'}),Buffer.from(signature,'base64')));
  requireThat(key,'Untrusted release signature');
  const m=JSON.parse(manifest);
  requireThat(JSON.stringify(m)===manifest&&Object.keys(m).sort().join(',')==='expires,files,issued,profile,schema,target,version','Invalid manifest fields');
  requireThat(m.schema==='patchplan-release-v1'&&m.profile===policy.profile&&m.version===version&&targets.includes(m.target),'Release identity mismatch');
  requireThat(Number.isSafeInteger(m.issued)&&Number.isSafeInteger(m.expires)&&m.issued<=now()+300&&m.expires>now()&&m.issued<m.expires,'Expired or invalid validity period');
  const base=expected(m.target,version);
  requireThat(typeof m.files==='object'&&m.files!==null,'Missing manifest hashes');
  requireThat(files&&JSON.stringify(Object.keys(files).sort())===JSON.stringify(Object.keys(base).sort()),'Unexpected file set');
  for(const [k,v] of Object.entries(files)){
    requireThat(typeof v==='string'&&v.length&&Buffer.from(v,'base64').toString('base64')===v,'Invalid artifact');
    if((policy.provider==='official'||m.target.startsWith('linux'))&&base[k]!==null)requireThat(v===base[k],'Artifact differs from server build');
    requireThat(!policy.deny?.includes(digest(Buffer.from(v,'base64'))),'Revoked artifact');
  }
  const h=hashes(files);
  requireThat(JSON.stringify(h)===JSON.stringify(m.files),'Artifact digest mismatch');
  if(m.target==='windows-amd64'&&policy.provider!=='official'){
    const text=Buffer.from(files['Runner.ps1'],'base64').toString('utf8');
    requireThat(['Install-Runner.ps1','Transport.ps1','Inventory.ps1'].every(k=>Buffer.from(files[k],'base64').toString('utf8').includes('# SIG # Begin signature block')),'Expected signed installation scripts');
    requireThat(text.includes("# SIG # Begin signature block")&&text.includes("$script:inventoryHash = '"+h['patchplan-windows-inventory.exe']+"'")&&text.includes("$agentVersion = '"+version+"'"),'Missing signed runner or helper binding');
  }
  return {...m,keyId:digest(Buffer.from(key,'base64')),id:digest(manifest)};
}

// Official is the default trust provider. No private keys are ever installed here.
export function signing(db,version,setting=process.env.PATCHPLAN_SIGNING_POLICY_FILE,officialSetting=process.env.PATCHPLAN_OFFICIAL_TRUST_POLICY_FILE){
  if(setting&&officialSetting)throw new Error('Choose Official Trust or Organization Trust, not both policy files.');
  const policy=setting?JSON.parse(readFileSync(setting,'utf8')):officialSetting
    ? {...JSON.parse(readFileSync(officialSetting,'utf8')),provider:'official',mode:'enforced',tufRequired:true}
    : {provider:'official',mode:'enforced',tufRequired:true,profile:'official',keys:[]};
  if(!setting){
    requireThat(policy.profile==='official'&&!policy.profiles&&!policy.services&&!policy.fourEyes&&!policy.autoRenew&&!policy.publishOnApproval,'Invalid Official Trust policy');
    requireThat(!officialSetting||policy.keys?.length>0,'Official public release key required');
    requireThat(policy.releaseDir===undefined||typeof policy.releaseDir==='string'&&isAbsolute(policy.releaseDir),'Official release directory must be absolute');
    requireThat(!policy.pilots||Object.keys(policy.pilots).every(t=>policy.waves?.[t]),'Official pilots require an observation wave');
    requireThat(policy.requireApproval===undefined||typeof policy.requireApproval==='boolean','Invalid Official Trust approval policy');
  }
  const configurations=[policy,...(policy.profiles||[])];
  if(setting)requireThat(configurations.every(p=>p.provider!=='official'),'Use the separate Official Trust configuration');
  const byName=new Map(),assignments=new Map();
  for(const entry of configurations){
    requireThat(!byName.has(entry.profile),'Duplicate profile');
    byName.set(entry.profile,makeProfile(db,version,entry));
    if(entry===policy)continue;
    requireThat(Array.isArray(entry.hosts)&&entry.hosts.length,'Profiles require explicit host IDs');
    for(const id of entry.hosts){
      requireThat(typeof id==='string'&&id&&!assignments.has(id),'Duplicate or invalid host assignment');
      assignments.set(id,entry.profile);
    }
  }
  const nameFor=id=>assignments.get(id)||policy.profile;
  const forHost=id=>byName.get(nameFor(id));
  return {
    api(action,p,actor,auth){
      const service=byName.get(p.profile||policy.profile);
      requireThat(service,'Unknown profile');
      const result=service.api(action,p,actor,auth);
      if(auth?.role==='signing'&&action==='status')return result;
      if(action==='status'){
        result.profiles=[...byName.keys()];
        result.agents=result.agents.filter(a=>nameFor(a.id)===result.profile);
      }
      return result;
    },
    needsScan:(id,ch)=>forHost(id).needsScan(id,ch),
    tick:()=>{for(const s of byName.values())s.tick()},
    strict:id=>forHost(id).strict(),
    provider:id=>forHost(id).provider,
    tufRequired:id=>forHost(id).tufRequired,
    recordTuf:(id,...rest)=>forHost(id).recordTuf(id,...rest),
    record:(id,...rest)=>forHost(id).record(id,...rest),
    linux:(arch,v,id)=>forHost(id).linux(arch,v,id),
    runtime:(channel,v,id)=>forHost(id).runtime(channel,v,id),
    artifact:(hash,id)=>forHost(id).artifact(hash,id)
  };
}
function makeProfile(db,version,policy){
  const official=policy.provider==='official';
  const enabled=policy.mode!=='disabled';
  requireThat(policy.tufRequired===undefined||typeof policy.tufRequired==="boolean","Invalid TUF policy");
  const tufRequired=policy.tufRequired===true;
  requireThat(!tufRequired||policy.mode==="enforced","TUF-required profiles must enforce signed releases");
  requireThat(typeof policy.profile==='string'&&(policy.dual===undefined||typeof policy.dual==='boolean'),'Invalid signing profile');
  for(const list of [policy.importers,policy.approvers]){
    requireThat(list===undefined||Array.isArray(list)&&list.every(user=>typeof user==='string'&&user.length>0),'Invalid signing role');
  }
  requireThat(['disabled','audit','transition','enforced'].includes(policy.mode)&&/^[A-Za-z0-9_-]{1,48}$/.test(policy.profile)&&Array.isArray(policy.keys)&&(!enabled||official||policy.keys.length>0)&&policy.keys.every(k=>typeof k==='string'&&/^[A-Za-z0-9+/]{43}=$/.test(k)),'Invalid public signing policy');
  requireThat(!policy.deny||Array.isArray(policy.deny)&&policy.deny.every(h=>/^[a-f0-9]{64}$/.test(h)),'Invalid digest list');
  if(policy.mode==='transition')requireThat(Number.isSafeInteger(policy.deadline),'Transition deadline required');
  const control=controls(db,policy,version);
  // No server-side unsigned distribution, including legacy audit/transition profiles.
  const strict=()=>true;
  db.exec(`CREATE TABLE IF NOT EXISTS signing_release(id TEXT PRIMARY KEY,profile TEXT,target TEXT,version TEXT,state TEXT,actor TEXT,expires INTEGER,keyid TEXT,packet TEXT);
    CREATE TABLE IF NOT EXISTS signing_agent(host TEXT,channel TEXT,mode TEXT,seen INTEGER,PRIMARY KEY(host,channel));
    CREATE TABLE IF NOT EXISTS signing_tuf_agent(host TEXT,channel TEXT,configured INTEGER,seen INTEGER,PRIMARY KEY(host,channel))`);
  const query=s=>db.prepare(s);
  const scope=[policy.profile,version];
  function agents(){
    const names=new Map((JSON.parse(query('SELECT payload FROM rollout_workspace WHERE id=1').get()?.payload||'{}').hosts||[]).map(h=>[h.id,h.name]));
    return query("SELECT r.host,r.channel,coalesce(s.mode,'unknown') mode,s.seen,t.configured AS tufReady,t.seen AS tufSeen FROM schedule_runner r LEFT JOIN signing_agent s ON r.host=s.host AND r.channel=s.channel LEFT JOIN signing_tuf_agent t ON r.host=t.host AND r.channel=t.channel ORDER BY r.host,r.channel").all().map(row=>({...row,id:row.host,host:names.get(row.host)||row.host}));
  }
  const wave=waves(db,policy,version,control,targets);
  const pilots=policy.pilots||{};
  for(const [target,ids] of Object.entries(pilots)){
    requireThat(policy.mode==='enforced'&&targets.includes(target)&&Array.isArray(ids)&&ids.length&&ids.every(id=>typeof id==='string'&&id),'Invalid pilot group');
  }
  db.exec('CREATE TABLE IF NOT EXISTS release_rollout(id TEXT PRIMARY KEY,started INTEGER,promoted INTEGER)');
  const gate=id=>query('SELECT * FROM release_rollout WHERE id=?').get(id);
  const cache=new Map();
  // Only metadata is mounted; the bytes are taken from the tested image. An
  // external publisher signs the exact manifest independently of this server.
  // Read at most 16 KiB, disallow symlinks/FIFOs, never accept via the GUI/API.
  const officialCache=new Map();
  db.exec('CREATE TABLE IF NOT EXISTS official_revocation(profile TEXT,version TEXT,target TEXT,PRIMARY KEY(profile,version,target))');
  function officialRelease(target){
    if(!official||!policy.keys.length||!policy.releaseDir)return null;
    let fd;
    try{
      fd=openSync(join(policy.releaseDir,version,target+'.json'),constants.O_RDONLY|constants.O_NOFOLLOW|constants.O_NONBLOCK);
      const info=fstatSync(fd);
      if(!info.isFile()||info.size<1||info.size>16384)return null;
      const bytes=Buffer.alloc(info.size);
      if(readSync(fd,bytes,0,bytes.length,0)!==bytes.length)return null;
      const marker=digest(bytes);const saved=officialCache.get(target);
      if(saved?.marker===marker)return saved.value.meta.expires>now()?saved.value:null;
      const raw=JSON.parse(bytes.toString('utf8'));
      if(Object.keys(raw).sort().join(',')!=='manifest,signature')return null;
      const packet={...raw,files:bundle(target,version)};
      const meta=check(packet,policy,version);
      if(meta.target!==target||meta.expires-meta.issued>30*86400)return null;
      const value={packet,meta};officialCache.set(target,{marker,value});return value;
    }catch{return null;}finally{if(fd!==undefined)closeSync(fd);}
  }
  function officialState(target){
    const value=officialRelease(target);
    if(!value)return null;
    const {meta}=value;
    // A validated release can be distributed automatically, or held for a
    // normal named administrator. Existing revoked IDs are never reactivated.
    let row=query('SELECT * FROM signing_release WHERE id=? AND profile=?').get(meta.id,policy.profile);
    if(!row){
      db.exec('BEGIN IMMEDIATE');
      try{
        query("INSERT INTO signing_release VALUES(?,?,?,?,'pending',?,?,?,NULL)").run(meta.id,policy.profile,target,version,'official-publisher',meta.expires,meta.keyId);
        wave.bind(meta.id);
        control.audit('official-publisher','verified-manifest',meta.id);
        db.exec('COMMIT');
      }catch(e){db.exec('ROLLBACK');throw e}
      row=query('SELECT * FROM signing_release WHERE id=?').get(meta.id);
    }
    if(query('SELECT 1 FROM official_revocation WHERE profile=? AND version=? AND target=?').get(policy.profile,version,target)){
      query("UPDATE signing_release SET state='revoked' WHERE id=?").run(meta.id);
    }else if(!policy.requireApproval&&row.state==='pending'&&!control.paused())officialPublish(value);
    return {...value,row:query('SELECT * FROM signing_release WHERE id=?').get(meta.id)};
  }
  function officialPublish(value){
    const {meta}=value;
    requireThat(!control.paused()&&wave.permitted(meta.target)&&wave.validBinding(meta.id),'Official distribution paused or rollout policy changed');
    db.exec('BEGIN IMMEDIATE');
    try{
      query("UPDATE signing_release SET state='retired' WHERE profile=? AND target=? AND state='published' AND id<>?").run(policy.profile,meta.target,meta.id);
      requireThat(query("UPDATE signing_release SET state='published' WHERE id=? AND state='pending'").run(meta.id).changes===1,'Release unavailable');
      wave.start(meta.id,meta.target);
      control.audit('official-publisher','publish',meta.id);
      db.exec('COMMIT');
    }catch(e){db.exec('ROLLBACK');throw e}
  }
  function officialAPI(action,p,actor,auth){
    requireThat(!actor.startsWith('svc:')&&auth?.role!=='viewer','Administrator required');
    if(action==='events')return control.events();
    if(action==='pause'||action==='resume'){
      if(!wave.pause(action==='pause',actor))return {paused:true,secondRequired:true};
      control.audit(actor,action,'');return {paused:control.paused()};
    }
    if(action==='status'){
      const current=targets.map(target=>{
        const r=officialRelease(target);
        const row=r?query('SELECT state FROM signing_release WHERE id=? AND profile=?').get(r.meta.id,policy.profile):null;
        const revoked=query('SELECT 1 FROM official_revocation WHERE profile=? AND version=? AND target=?').get(policy.profile,version,target);
        return {target,state:revoked?'revoked':row?.state??(r?'verified · awaiting activation':'unavailable'),version,manifest:r?.meta.id,expires:r?.meta.expires,wave:r?wave.get(r.meta.id):null};
      });
      return {provider:'official',profile:policy.profile,tier:'Official Trust',mode:'enforced',version,strict:true,tufRequired:true,tufMirror:!!process.env.PATCHPLAN_TUF_REPOSITORY_DIR,
        configured:!!policy.keys.length&&!!policy.releaseDir,requireApproval:!!policy.requireApproval,paused:control.paused(),officialReleases:current,
        keys:policy.keys.map(k=>digest(Buffer.from(k,'base64'))),agents:agents(),invites:[],services:[],requests:[],releases:[],plans:wave.plans};
    }
    requireThat(['publish','revoke'].includes(action),'Official releases are supplied by the independent publisher, not imported through Patchplan.');
    const approver=!policy.approvers||policy.approvers.includes(actor);
    requireThat(approver,'Release approver required');
    const r=targets.map(officialState).find(v=>v?.meta.id===p.id);
    requireThat(r,'Current official manifest unavailable');
    if(action==='publish'){requireThat(policy.requireApproval&&r.row.state==='pending','No release awaiting approval');officialPublish(r);control.audit(actor,'approved',r.meta.id);}
    else {db.exec('BEGIN IMMEDIATE');try{query('INSERT OR IGNORE INTO official_revocation VALUES(?,?,?)').run(policy.profile,version,r.meta.target);query("UPDATE signing_release SET state='revoked' WHERE id=?").run(r.meta.id);control.audit(actor,'revoke',r.meta.id);db.exec('COMMIT')}catch(e){db.exec('ROLLBACK');throw e}}
    return {ok:true};
  }
  function active(target,host){
    if(official){
      if(control.paused())return null;
      try{
        const r=officialState(target);
        return r?.row.state==='published'&&wave.allowed(r.meta.id,target,host)?r:null;
      }catch(e){if(e instanceof InputError)return null;throw e;}
    }
    if(!enabled||control.paused())return null;
    if(!cache.has(target)){
      const row=query("SELECT packet FROM signing_release WHERE profile=? AND version=? AND target=? AND state='published'").get(...scope,target);
      if(!row)return null;
      const packet=JSON.parse(row.packet);
      try{
        const meta=check(packet,policy,version);
        control.approved(meta.id,control.strict?hashes(bundle(target,version)):null);
        cache.set(target,{packet,meta});
      }
      catch(e){if(e instanceof InputError)return null;throw e}
    }
    const value=cache.get(target);
    if(!wave.allowed(value.meta.id,target,host))return null;
    if(!wave.enabled(target)&&pilots[target]&&!pilots[target].includes(host)&&!gate(value.meta.id)?.promoted)return null;
    return value.meta.expires>now()?value:null;
  }
  function renew(meta,actor){
    if(!control.strict||policy.autoRenew!==true||control.paused())return false;
    const prev=query("SELECT * FROM signing_release WHERE profile=? AND version=? AND target=? AND state='published'").get(...scope,meta.target);
    if(!prev||wave.binding(prev.id)?.validUntil<=Date.now()+7*86400000||prev.expires<=now()||prev.expires>now()+7*86400||prev.expires>=meta.expires||!wave.validBinding(prev.id)||!wave.binding(prev.id))return false;
    const prior=check(JSON.parse(prev.packet),policy,version);
    if(prior.id!==prev.id||prior.keyId!==meta.keyId||JSON.stringify(prior.files)!==JSON.stringify(meta.files))return false;
    control.approved(prev.id,hashes(bundle(meta.target,version)));
    if(control.votes(prev.id).includes(actor))return false;
    query('INSERT INTO release_votes SELECT ?,actor FROM release_votes WHERE id=?').run(meta.id,prev.id);
    query('UPDATE release_binding SET validUntil=?,renewedFrom=? WHERE id=?').run(wave.binding(prev.id).validUntil,prev.id,meta.id);
    query("UPDATE signing_release SET state='retired' WHERE id=?").run(prev.id);
    query("UPDATE signing_release SET state='published' WHERE id=?").run(meta.id);
    query('INSERT INTO release_wave SELECT ?,policy,n,since,healthy,state,reason FROM release_wave WHERE id=?').run(meta.id,prev.id);
    query('INSERT INTO release_rollout SELECT ?,started,promoted FROM release_rollout WHERE id=?').run(meta.id,prev.id);
    cache.clear();return true;
  }
  function api(action,p,actor,auth){
    if(official)return officialAPI(action,p,actor,auth);
    const machine=machineAccess(policy,actor,action,auth);
    if(machine||action==='invite'){
      if(action==='invite')requireThat(!machine&&auth?.enterprise&&(!policy.approvers||policy.approvers.includes(actor)),'Enterprise approver required');
      const paired=wave.pairing(actor,action,p,machine);
      if(['invite','pair'].includes(action)){requireThat(paired,'No pairing configured');return paired}
      wave.service(actor);
    }
    if(control.strict&&auth&&!auth.enterprise&&action!=='status')throw new InputError('Strict requires Enterprise',403);
    const approver=!machine&&(!policy.approvers||policy.approvers.includes(actor));
    if(['pause','resume','approve','reject','revoke','publish','promote','restore'].includes(action)&&!approver)throw new InputError('Release approver required',403);
    if(action==='events')return control.events();
    if(action==='status'&&machine)return {version,profile:policy.profile,paused:control.paused(),requests:control.pending(),releases:query("SELECT id,target,state,expires FROM signing_release WHERE profile=? AND version=? ORDER BY rowid DESC LIMIT 100").all(...scope)};
    if(action==='pause'||action==='resume'){
      if(!wave.pause(action==='pause',actor))return {paused:true,secondRequired:true};
      cache.clear();control.audit(actor,action,'');return {paused:control.paused()};
    }
    if(['request','preview','ensure'].includes(action)){
      requireThat(enabled,'Signing disabled');
      if(!machine&&policy.importers&&!policy.importers.includes(actor))throw new InputError('Release manager required',403);
      requireThat(wave.permitted(p.target),'Configure a rollout plan for this target first');
      const files=hashes(bundle(p.target,version));
      if(action==='ensure'){
        const rows=query("SELECT id,state,packet FROM signing_release WHERE profile=? AND version=? AND target=? AND state IN ('published','pending') AND expires>?").all(...scope,p.target,now()+7*86400);
        for(const row of rows){
          try{
            if(!wave.validBinding(row.id)||wave.binding(row.id)?.validUntil<=Date.now()+7*86400000)continue;
            const meta=check(JSON.parse(row.packet),policy,version);
            if(control.strict){
              const evidence=query('SELECT body FROM release_proofs WHERE id=?').get(meta.id);
              if(!evidence||JSON.stringify(JSON.parse(evidence.body).request.files)!==JSON.stringify(files))continue;
            }else if(p.target.startsWith('windows'))continue;
            return {release:meta.id,state:row.state};
          }catch(e){if(!(e instanceof InputError))throw e}
        }
      }
      const item=control.request(p.target,files,action==='preview');
      if(action!=='preview')control.audit(actor,action,item.id);
      return item;
    }
    if(action==='status')return {provider:'organization',invites:wave.invites(),tier:wave.tier,plans:wave.plans,services:wave.services(),scope:wave.scope,fourEyes:control.strict,paused:control.paused(),requests:control.pending(),version,profile:policy.profile,mode:policy.mode,strict:strict(),deadline:policy.deadline,
      keys:policy.keys.map(k=>digest(Buffer.from(k,'base64'))),dual:!!policy.dual,
      releases:query("SELECT id,target,version,state,actor,expires,keyid FROM signing_release WHERE profile=? ORDER BY (version=? AND state='published') DESC,rowid DESC LIMIT 100").all(...scope).map(r=>({...r,wave:wave.get(r.id),binding:wave.binding(r.id),currentPolicy:wave.validBinding(r.id),approvals:control.votes(r.id),pilot:!!pilots[r.target]&&!gate(r.id)?.promoted})),
      tufRequired,tufMirror:!!process.env.PATCHPLAN_TUF_REPOSITORY_DIR,agents:agents()};
    if(['import','export'].includes(action)&&policy.importers&&!policy.importers.includes(actor))throw new InputError('Release manager required',403);
    if(['publish','revoke'].includes(action)&&policy.approvers&&!policy.approvers.includes(actor))throw new InputError('Release approver required',403);
    if(action==='export'){
      const request=machine||control.strict||p.requestId?control.lookup(p.requestId):undefined;
      const target=request?.target||p.target;
      const files=bundle(target,version);
      if(request)requireThat(JSON.stringify(hashes(files))===JSON.stringify(request.files),'Request files changed');
      return {target,version,profile:policy.profile,files,request};
    }
    requireThat(enabled,'Configure a public signing policy first');
    if(action==='import'||action==='validate'){
      requireThat(query("SELECT count(*) n FROM signing_release WHERE profile=? AND version=? AND state='pending'").get(...scope).n<12,'Revoke pending packages before importing more');
      const {manifest,signature,files}=p.packet||{};
      const packet={manifest,signature,files};
      requireThat(typeof manifest==='string'&&!manifest.includes('PRIVATE KEY'),'Invalid manifest');
      const meta=check(packet,policy,version);
      requireThat(wave.permitted(meta.target),'Missing approved rollout scope');
      if(action==='validate'){
        db.exec('SAVEPOINT validation');
        try{
          if(control.strict||p.requestId)control.bind(p,meta,hashes(bundle(meta.target,version)));
          return {id:meta.id,target:meta.target};
        }finally{db.exec('ROLLBACK TO validation; RELEASE validation')}
      }
      requireThat(!query('SELECT 1 FROM signing_release WHERE id=?').get(meta.id),'Release already exists');
      db.exec('BEGIN IMMEDIATE');
      try{
      if(control.strict||machine||p.requestId)control.bind(p,meta,hashes(bundle(meta.target,version)));
      query("INSERT INTO signing_release VALUES(?,?,?,?,'pending',?,?,?,?)").run(meta.id,policy.profile,meta.target,version,actor,meta.expires,meta.keyId,JSON.stringify(packet));
      wave.bind(meta.id);
      const renewed=renew(meta,actor);
      control.audit(actor,renewed?'renew':action,meta.id);
      db.exec('COMMIT');
      }catch(e){db.exec('ROLLBACK');throw e}
      return {id:meta.id};
    }
    const row=query('SELECT * FROM signing_release WHERE profile=? AND version=? AND id=?').get(...scope,String(p.id));
    requireThat(row&&row.state!=='revoked','Release unavailable');
    if(action==='reject')requireThat(row.state==='pending','Pending releases only');
    if(action==='revoke'||action==='reject'){
      query("UPDATE signing_release SET state='revoked',packet=NULL WHERE id=?").run(row.id);
      control.audit(actor,action,row.id);
      cache.clear();return {ok:true};
    }
    const packet=JSON.parse(row.packet);
    const meta=check(packet,policy,version);
    requireThat(row.id===meta.id,'Manifest ID mismatch');
    if(action==='review'){
      const prior=query("SELECT id,packet FROM signing_release WHERE profile=? AND target=? AND state='published' AND id<>? ORDER BY rowid DESC LIMIT 1").get(policy.profile,row.target,row.id);
      const previous=prior?JSON.parse(JSON.parse(prior.packet).manifest).files:{};
      const att=query('SELECT body FROM release_proofs WHERE id=?').get(row.id);
      const request=att?JSON.parse(att.body).request:null;
      const actions=[];
      if(row.state==='pending'&&approver&&wave.validBinding(row.id)){
        if(control.strict&&control.votes(row.id).length<2){
          if(actor!==row.actor&&!control.votes(row.id).includes(actor))actions.push('approve');
        }else if(!control.paused()&&(!(control.strict||policy.dual)||actor!==row.actor))actions.push('publish');
      }
      return {...meta,actions,publishOnApproval:policy.publishOnApproval===true&&!control.paused(),previous:prior?.id,commit:request?.commit,image:request?.imageDigest,
        files:Object.entries(meta.files).map(([name,value])=>({name,value,changed:value!==previous[name]})),
        removed:Object.keys(previous).filter(k=>!(k in meta.files)),plan:wave.plans[row.target],approvals:control.votes(row.id)};
    }
    if(['approve','publish','promote'].includes(action))requireThat(wave.validBinding(row.id),'Policy changed or approval expired. Request a new package.');
    if(action==='approve'){
      requireThat(row.state==='pending'&&row.actor.toLowerCase()!==actor.toLowerCase(),'Independent approval required');
      control.vote(row.id,actor);control.audit(actor,action,row.id);
      if(policy.publishOnApproval===true&&!control.paused()&&control.votes(row.id).length===2){
        return api('publish',{id:row.id},actor,auth);
      }
      return {approvals:control.votes(row.id)};
    }
    if(action==='promote'){
      requireThat(!wave.enabled(row.target),'Automated waves cannot be bypassed');
      control.approved(row.id,control.strict?hashes(bundle(row.target,version)):null);
      const group=pilots[row.target],start=gate(row.id)?.started;
      requireThat(!control.paused()&&row.state==='published'&&group&&start,'Pilot is unavailable');
      for(const host of group){
        const channels=row.target.startsWith('windows')?['windows-update','winget']:['linux'];
        for(const channel of channels){
          const evidence=query('SELECT r.agent_version,s.mode,s.seen FROM schedule_runner r JOIN signing_agent s ON s.host=r.host AND s.channel=r.channel WHERE r.host=? AND r.channel=?').get(host,channel);
          requireThat(evidence?.agent_version===version&&evidence.mode==='enforced'&&evidence.seen>start&&evidence.seen>Date.now()-300000,'Waiting for current enforced pilot reports');
        }
      }
      query('UPDATE release_rollout SET promoted=1 WHERE id=?').run(row.id);
      control.audit(actor,action,row.id);return {ok:true};
    }
    if(action==='restore'){
      requireThat(row.state==='retired','Only retired packages can be resubmitted');
      db.exec('BEGIN IMMEDIATE');
      try{
        requireThat(wave.validBinding(row.id),'Release scope expired');
        query('DELETE FROM release_votes WHERE id=?').run(row.id);
        query("UPDATE signing_release SET state='pending',actor=? WHERE id=?").run(actor,row.id);
        control.audit(actor,action,row.id);db.exec('COMMIT');
      }catch(e){db.exec('ROLLBACK');throw e}
      return {ok:true};
    }
    if(action==='verify')return meta;
    if(action==='download')return packet;
    requireThat(action==='publish'&&row.state==='pending','Invalid publication request');
    requireThat(!control.paused(),'Distribution paused');
    control.approved(row.id,control.strict?hashes(bundle(row.target,version)):null);
    requireThat(!(policy.dual||control.strict)||row.actor!==actor,'Another administrator must approve this release');
    db.exec('BEGIN IMMEDIATE');
    try{
      query("UPDATE signing_release SET state='retired' WHERE profile=? AND version=? AND target=? AND state='published'").run(...scope,row.target);
      wave.start(row.id,row.target);
      query('INSERT OR REPLACE INTO release_rollout VALUES(?,?,0)').run(row.id,Date.now());
      query("UPDATE signing_release SET state='published' WHERE id=?").run(row.id);
      control.audit(actor,action,row.id);
      db.exec('COMMIT');
    }catch(e){db.exec('ROLLBACK');throw e}
    cache.clear();return {ok:true};
  }
  return {api,strict,provider:official?'official':'organization',tufRequired,recordTuf(host,channel,ready){query("INSERT OR REPLACE INTO signing_tuf_agent VALUES(?,?,?,?)").run(host,channel,Number(ready),Date.now())},tick(){if(official&&!control.paused()){for(const t of targets){try{officialState(t)}catch(e){if(!(e instanceof InputError))throw e}}}wave.tick()},needsScan(host,ch){
    for(const t of Object.keys(wave.plans)){
      if((ch==='linux')!==t.startsWith('linux')||!wave.plans[t].members.includes(host))continue;
      const row=query("SELECT id FROM signing_release WHERE profile=? AND version=? AND target=? AND state='published'").get(...scope,t);
      if(!row||!wave.allowed(row.id,t,host)||control.paused())continue;
      const w=wave.get(row.id);
      if(w?.state==='observing')return w.since;
    }
  },record(host,channel,mode){
    if(['disabled','audit','transition','enforced','tuf','invalid'].includes(mode))
      query('INSERT OR REPLACE INTO signing_agent VALUES(?,?,?,?)').run(host,channel,mode,Date.now());
  },linux(arch,v,host){
    const signed=active('linux-'+arch,host);
    if(!signed&&strict())return null;
    const out=goAgentManifest(arch,v);
    if(signed){const {manifest,signature}=signed.packet;out.proof={manifest,signature}}
    return out;
  },runtime(channel,v,host){
    if(channel==='linux')return strict()?null:agentRuntime(channel,v);
    const signed=active('windows-amd64',host);
    if(!signed)return strict()?null:agentRuntime(channel,v);
    return {channel,version:v,files:{'Runner.ps1':signed.packet.files['Runner.ps1']}};
  },artifact(hash,host){
    const signed=active('windows-amd64',host);
    if(signed?.meta.files['patchplan-windows-inventory.exe']===hash){
      return {sha256:hash,gzip:gzipSync(Buffer.from(signed.packet.files['patchplan-windows-inventory.exe'],'base64')).toString('base64')};
    }
    if(strict())throw new InputError('No approved Windows helper',409);
    return windowsAgentArtifact(hash);
  }};
}
