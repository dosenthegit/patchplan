import test from 'node:test';
import assert from 'node:assert/strict';
import {generateKeyPairSync,sign} from 'node:crypto';
import {DatabaseSync} from 'node:sqlite';
import {existsSync,mkdtempSync,writeFileSync,rmSync} from 'node:fs';
import {join} from 'node:path';
import {tmpdir} from 'node:os';
import {security} from '../security.mjs';
import {signing,digest} from '../signing.mjs';
import {machineAccess,controls} from '../release-control.mjs';
const signer=generateKeyPairSync('ed25519'),builder=generateKeyPairSync('ed25519');
const raw=k=>Buffer.from(k.publicKey.export({format:'jwk'}).x,'base64url').toString('base64');
const auth={role:'signing',enterprise:true,authorization:'Bearer '+'a'.repeat(64)};
const target='linux-amd64',version='2.0.158';
const policy={profile:'prod',mode:'enforced',fourEyes:true,keys:[raw(signer)],builderKey:raw(builder),
  imageDigest:'a'.repeat(64),commit:'b'.repeat(40),approvers:['alice','bob'],pilots:{[target]:['pilot']},
  services:['deployment','signer'].map(role=>({id:'svc:'+role,role,expires:4000000000,tokenHash:digest('a'.repeat(64))}))};
test('Gateway binds service role to reserved IDs and only signing',()=>{
 const api=security(new DatabaseSync(':memory:'),{PATCHPLAN_GATEWAY_SECRET:'a'.repeat(64)});
 const headers={'x-patchplan-user':'svc:signer','x-patchplan-role':'signing','x-patchplan-gateway':'a'.repeat(64)};
 const svc=api.user(headers,'https://test');
 assert.throws(()=>api.user({...headers,'x-patchplan-role':'admin'},'https://test'));
 assert.throws(()=>api.authorize(svc,'GET','/api/workspace'));
 api.authorize(svc,'POST','/api/schedule/signing');
 for(const op of ['pause','publish','approve','revoke','resume','restore','promote','events','request','download'])assert.throws(()=>machineAccess(policy,svc.id,op,auth));
 for(const bad of [{...auth,enterprise:false},{...auth,authorization:'Bearer wrong'},{...auth,role:'admin'}])assert.throws(()=>machineAccess(policy,svc.id,'export',bad));
 assert.throws(()=>machineAccess({...policy,services:[{...policy.services[1],expires:1}]},svc.id,'import',auth));
});
test('Strict rejects shared trust key and duplicate approvers',()=>{
 const db=new DatabaseSync(':memory:');
 for(const invalid of [{builderKey:policy.keys[0]},{approvers:['Alice','alice']},{mode:'audit'}])assert.throws(()=>controls(db,{...policy,...invalid},version));
});
test('Strict release, replay protection, pilot, restart, pause, revoke and audit',t=>{
 if(!existsSync(new URL('../agents/go/build/patchplan-agent-linux-amd64',import.meta.url)))return t.skip('Requires compiled Linux AMD64');
 const db=new DatabaseSync(':memory:');
 db.exec('CREATE TABLE schedule_runner(host TEXT,channel TEXT,agent_version TEXT)');
 const dir=mkdtempSync(join(tmpdir(),'release-'));
 t.after(()=>rmSync(dir,{recursive:true}));
 const file=join(dir,'policy.json');writeFileSync(file,JSON.stringify(policy));
 let s=signing(db,version,file);
 const call=(op,p={},role='signer')=>s.api(op,p,'svc:'+role,auth);
 const request=call('request',{target},'deployment');
 assert.equal(call('request',{target},'deployment').id,request.id);
 const {files}=call('export',{requestId:request.id});
 const manifest=JSON.stringify({schema:'patchplan-release-v1',profile:'prod',version,target,files:request.files,issued:request.issued,expires:request.issued+30*86400});
 const signature=sign(null,Buffer.from(manifest),signer.privateKey).toString('base64');
 const packet={files,manifest,signature};
 const attestation=sign(null,Buffer.from(JSON.stringify({request,manifestId:digest(manifest)})),builder.privateKey).toString('base64');
 const data={packet,requestId:request.id,attestation};
 assert.throws(()=>call('import',{...data,attestation:signature}));
 const {id}=call('import',data);
 assert.equal(call('ensure',{target},'deployment').release,id);
 assert.throws(()=>call('import',data));
 assert.throws(()=>call('export',{requestId:request.id}));
 s.api('approve',{id},'alice');
 assert.throws(()=>s.api('approve',{id},'alice'));
 assert.throws(()=>s.api('publish',{id},'alice'));
 s.api('approve',{id},'bob');s.api('publish',{id},'bob');
 assert.ok(s.linux('amd64',version,'pilot'));
 assert.equal(s.linux('amd64',version,'other'),null);
 assert.throws(()=>s.api('promote',{id},'alice'));
 db.prepare('INSERT INTO schedule_runner VALUES(?,?,?)').run('pilot','linux',version);
 s.record('pilot','linux','enforced');
 s.api('promote',{id},'alice');
 assert.ok(s.linux('amd64',version,'other'));
 s.api('pause',{},'alice');s=signing(db,version,file);
 assert.equal(s.linux('amd64',version,'pilot'),null);
 assert.equal(s.api('resume',{},'alice').secondRequired,true);
 assert.throws(()=>s.api('resume',{},'alice'));s.api('resume',{},'bob');assert.ok(s.linux('amd64',version,'other'));
 s.api('revoke',{id},'bob');assert.equal(s.linux('amd64',version,'other'),null);
 let prev='';
 for(const row of s.api('events',{},'alice')){
   assert.equal(JSON.parse(row.body).prev,prev);assert.equal(digest(row.body),row.digest);prev=row.digest;
 }
 assert.ok(prev);
});
test('Identical independently verified renewal inherits only remaining approval lifetime',t=>{
 if(!existsSync(new URL('../agents/go/build/patchplan-agent-linux-amd64',import.meta.url)))return t.skip('Requires compiled Linux AMD64');
 const db=new DatabaseSync(':memory:'),dir=mkdtempSync(join(tmpdir(),'renew-'));
 t.after(()=>rmSync(dir,{recursive:true}));
 const file=join(dir,'policy.json');
 writeFileSync(file,JSON.stringify({...policy,autoRenew:true}));
 const s=signing(db,version,file);
 const call=(op,p={},role='signer')=>s.api(op,p,'svc:'+role,auth);
 function submit(days){
  const request=call('request',{target},'deployment');
  const {files}=call('export',{requestId:request.id});
  const manifest=JSON.stringify({schema:'patchplan-release-v1',profile:'prod',version,target,files:request.files,issued:request.issued,expires:request.issued+days*86400});
  const packet={manifest,files,signature:sign(null,Buffer.from(manifest),signer.privateKey).toString('base64')};
  const attestation=sign(null,Buffer.from(JSON.stringify({request,manifestId:digest(manifest)})),builder.privateKey).toString('base64');
  return call('import',{requestId:request.id,packet,attestation}).id;
 }
 const id=submit(2);
 s.api('approve',{id},'alice');s.api('approve',{id},'bob');s.api('publish',{id},'bob');
 const next=submit(30);
 assert.equal(db.prepare("SELECT id FROM signing_release WHERE state='published'").get().id,next);
 const bind=key=>db.prepare('SELECT * FROM release_binding WHERE id=?').get(key);
 assert.equal(bind(next).validUntil,bind(id).validUntil);
 assert.equal(bind(next).renewedFrom,id);
 assert.ok(s.linux('amd64',version,'pilot'));
 assert.equal(s.linux('amd64',version,'other'),null);
});
