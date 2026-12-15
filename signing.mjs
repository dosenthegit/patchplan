import {createHash,createPublicKey,verify} from 'node:crypto';
import {readFileSync} from 'node:fs';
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
  return {['patchplan-agent-'+target]:goAgentBinary(arch).body.toString('base64'),
    ...goAgentManifest(arch,version).serviceFiles,...agentBundle('linux',version).files,
    'Get-PatchplanAgent.sh':Buffer.from(agentBootstrap('linux',null).body).toString('base64')};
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
    if(m.target.startsWith('linux')&&base[k]!==null)requireThat(v===base[k],'Linux build differs from server build');
    requireThat(!policy.deny?.includes(digest(Buffer.from(v,'base64'))),'Revoked artifact');
  }
  const h=hashes(files);
  requireThat(JSON.stringify(h)===JSON.stringify(m.files),'Artifact digest mismatch');
  if(m.target==='windows-amd64'){
    const text=Buffer.from(files['Runner.ps1'],'base64').toString('utf8');
    requireThat(['Install-Runner.ps1','Transport.ps1','Inventory.ps1'].every(k=>Buffer.from(files[k],'base64').toString('utf8').includes('# SIG # Begin signature block')),'Expected signed installation scripts');
    requireThat(text.includes("# SIG # Begin signature block")&&text.includes("$script:inventoryHash = '"+h['patchplan-windows-inventory.exe']+"'")&&text.includes("$agentVersion = '"+version+"'"),'Missing signed runner or helper binding');
  }
  return {...m,keyId:digest(Buffer.from(key,'base64')),id:digest(manifest)};
}

export function signing(db,version,setting=process.env.PATCHPLAN_SIGNING_POLICY_FILE){
  const policy=setting?JSON.parse(readFileSync(setting,'utf8')):{mode:'disabled',profile:'default',keys:[]};
  const configurations=[policy,...(policy.profiles||[])];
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
    api(action,p,actor){
      const service=byName.get(p.profile||policy.profile);
      requireThat(service,'Unknown profile');
      const result=service.api(action,p,actor);
      if(action==='status'){
        result.profiles=[...byName.keys()];
        result.agents=result.agents.filter(a=>nameFor(a.id)===result.profile);
      }
      return result;
    },
    strict:id=>forHost(id).strict(),
    record:(id,...rest)=>forHost(id).record(id,...rest),
    linux:(arch,v,id)=>forHost(id).linux(arch,v),
    runtime:(channel,v,id)=>forHost(id).runtime(channel,v),
    artifact:(hash,id)=>forHost(id).artifact(hash)
  };
}
function makeProfile(db,version,policy){
  const enabled=policy.mode!=='disabled';
  requireThat(typeof policy.profile==='string'&&(policy.dual===undefined||typeof policy.dual==='boolean'),'Invalid signing profile');
  for(const list of [policy.importers,policy.approvers]){
    requireThat(list===undefined||Array.isArray(list)&&list.every(user=>typeof user==='string'&&user.length>0),'Invalid signing role');
  }
  requireThat(['disabled','audit','transition','enforced'].includes(policy.mode)&&/^[A-Za-z0-9_-]{1,48}$/.test(policy.profile)&&Array.isArray(policy.keys)&&(!enabled||policy.keys.length>0)&&policy.keys.every(k=>typeof k==='string'&&/^[A-Za-z0-9+/]{43}=$/.test(k)),'Invalid public signing policy');
  requireThat(!policy.deny||Array.isArray(policy.deny)&&policy.deny.every(h=>/^[a-f0-9]{64}$/.test(h)),'Invalid digest list');
  if(policy.mode==='transition')requireThat(Number.isSafeInteger(policy.deadline),'Transition deadline required');
  const strict=()=>policy.mode==='enforced'||policy.mode==='transition'&&now()>=policy.deadline;
  db.exec(`CREATE TABLE IF NOT EXISTS signing_release(id TEXT PRIMARY KEY,profile TEXT,target TEXT,version TEXT,state TEXT,actor TEXT,expires INTEGER,keyid TEXT,packet TEXT);
    CREATE TABLE IF NOT EXISTS signing_agent(host TEXT,channel TEXT,mode TEXT,seen INTEGER,PRIMARY KEY(host,channel))`);
  const query=s=>db.prepare(s);
  const scope=[policy.profile,version];
  function agents(){
    const names=new Map((JSON.parse(query('SELECT payload FROM rollout_workspace WHERE id=1').get()?.payload||'{}').hosts||[]).map(h=>[h.id,h.name]));
    return query("SELECT r.host,r.channel,coalesce(s.mode,'unknown') mode,s.seen FROM schedule_runner r LEFT JOIN signing_agent s ON r.host=s.host AND r.channel=s.channel ORDER BY r.host,r.channel").all().map(row=>({...row,id:row.host,host:names.get(row.host)||row.host}));
  }
  const cache=new Map();
  function active(target){
    if(!enabled)return null;
    if(!cache.has(target)){
      const row=query("SELECT packet FROM signing_release WHERE profile=? AND version=? AND target=? AND state='published'").get(...scope,target);
      if(!row)return null;
      const packet=JSON.parse(row.packet);
      try{cache.set(target,{packet,meta:check(packet,policy,version)})}
      catch(e){if(e instanceof InputError)return null;throw e}
    }
    const value=cache.get(target);
    return value.meta.expires>now()?value:null;
  }
  function api(action,p,actor){
    if(action==='status')return {version,profile:policy.profile,mode:policy.mode,strict:strict(),deadline:policy.deadline,
      keys:policy.keys.map(k=>digest(Buffer.from(k,'base64'))),dual:!!policy.dual,
      releases:query("SELECT id,target,version,state,actor,expires,keyid FROM signing_release WHERE profile=? ORDER BY (version=? AND state='published') DESC,rowid DESC LIMIT 100").all(...scope),
      agents:agents()};
    if(['import','export'].includes(action)&&policy.importers&&!policy.importers.includes(actor))throw new InputError('Release manager required',403);
    if(['publish','revoke'].includes(action)&&policy.approvers&&!policy.approvers.includes(actor))throw new InputError('Release approver required',403);
    if(action==='export')return {target:p.target,version,profile:policy.profile,files:bundle(p.target,version)};
    requireThat(enabled,'Configure a public signing policy first');
    if(action==='import'){
      requireThat(query("SELECT count(*) n FROM signing_release WHERE profile=? AND version=? AND state='pending'").get(...scope).n<12,'Revoke pending packages before importing more');
      const {manifest,signature,files}=p.packet||{};
      const packet={manifest,signature,files};
      requireThat(typeof manifest==='string'&&!manifest.includes('PRIVATE KEY'),'Invalid manifest');
      const meta=check(packet,policy,version);
      requireThat(!query('SELECT 1 FROM signing_release WHERE id=?').get(meta.id),'Release already exists');
      query("INSERT INTO signing_release VALUES(?,?,?,?,'pending',?,?,?,?)").run(meta.id,policy.profile,meta.target,version,actor,meta.expires,meta.keyId,JSON.stringify(packet));
      return {id:meta.id};
    }
    const row=query('SELECT * FROM signing_release WHERE profile=? AND version=? AND id=?').get(...scope,String(p.id));
    requireThat(row&&row.state!=='revoked','Release unavailable');
    if(action==='revoke'){
      query("UPDATE signing_release SET state='revoked',packet=NULL WHERE id=?").run(row.id);
      cache.clear();return {ok:true};
    }
    const packet=JSON.parse(row.packet);
    const meta=check(packet,policy,version);
    if(action==='verify')return meta;
    if(action==='download')return packet;
    requireThat(action==='publish'&&row.state==='pending','Invalid publication request');
    requireThat(!policy.dual||row.actor!==actor,'Another administrator must approve this release');
    db.exec('BEGIN IMMEDIATE');
    try{
      query("UPDATE signing_release SET state='retired' WHERE profile=? AND version=? AND target=? AND state='published'").run(...scope,row.target);
      query("UPDATE signing_release SET state='published' WHERE id=?").run(row.id);
      db.exec('COMMIT');
    }catch(e){db.exec('ROLLBACK');throw e}
    cache.clear();return {ok:true};
  }
  return {api,strict,record(host,channel,mode){
    if(['disabled','audit','transition','enforced','invalid'].includes(mode))
      query('INSERT OR REPLACE INTO signing_agent VALUES(?,?,?,?)').run(host,channel,mode,Date.now());
  },linux(arch,v){
    const signed=active('linux-'+arch);
    if(!signed&&strict())return null;
    const out=goAgentManifest(arch,v);
    if(signed){const {manifest,signature}=signed.packet;out.proof={manifest,signature}}
    return out;
  },runtime(channel,v){
    if(channel==='linux')return strict()?null:agentRuntime(channel,v);
    const signed=active('windows-amd64');
    if(!signed)return strict()?null:agentRuntime(channel,v);
    return {channel,version:v,files:{'Runner.ps1':signed.packet.files['Runner.ps1']}};
  },artifact(hash){
    const signed=active('windows-amd64');
    if(signed?.meta.files['patchplan-windows-inventory.exe']===hash){
      return {sha256:hash,gzip:gzipSync(Buffer.from(signed.packet.files['patchplan-windows-inventory.exe'],'base64')).toString('base64')};
    }
    if(strict())throw new InputError('No approved Windows helper',409);
    return windowsAgentArtifact(hash);
  }};
}
