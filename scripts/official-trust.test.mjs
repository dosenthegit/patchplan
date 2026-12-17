import test from 'node:test';
import assert from 'node:assert/strict';
import {DatabaseSync} from 'node:sqlite';
import {generateKeyPairSync,sign} from 'node:crypto';
import {mkdtempSync,mkdirSync,writeFileSync,rmSync,existsSync} from 'node:fs';
import {tmpdir} from 'node:os';
import {join} from 'node:path';
import {signing,bundle,hashes,check} from '../signing.mjs';
const version='2.2.0',target='linux-amd64';
function db(){
 const d=new DatabaseSync(':memory:');
 d.exec('CREATE TABLE schedule_runner(host TEXT,channel TEXT); CREATE TABLE rollout_workspace(id INTEGER,payload TEXT)');
 return d;
}
test('Official Trust is fail-closed until independently provisioned, even for an authenticated administrator',()=>{
 const s=signing(db(),version,'','');
 assert.equal(s.strict('host'),true);
 assert.equal(s.tufRequired('host'),true);
 assert.equal(s.runtime('winget',version,'host'),null);
 assert.equal(s.linux('amd64',version,'host'),null);
 assert.throws(()=>s.artifact('x','host'),/No approved/);
 assert.equal(s.api('status',{},'admin').configured,false);
 assert.throws(()=>s.api('import',{},'admin'),/independent publisher/);
 assert.throws(()=>s.api('pause',{},'svc:signer'),/Administrator/);
});
test('Official release signature binds exact Windows bytes, not a purported Authenticode block',()=>{
 const {privateKey,publicKey}=generateKeyPairSync('ed25519');
 const keys=[Buffer.from(publicKey.export({format:'jwk'}).x,'base64url').toString('base64')];
 const policy={profile:'official',provider:'official',keys};
 const files={'Runner.ps1':'QQ==','patchplan-windows-inventory.exe':'Qg=='};
 const issued=Math.floor(Date.now()/1000);
 const manifest=JSON.stringify({schema:'patchplan-release-v1',profile:'official',target:'windows-amd64',version,issued,expires:issued+60,files:hashes(files)});
 const packet={manifest,signature:sign(null,Buffer.from(manifest),privateKey).toString('base64'),files};
 assert.equal(check(packet,policy,version,()=>files).target,'windows-amd64');
 assert.throws(()=>check(packet,policy,version,()=>({...files,'Runner.ps1':'Qw=='})),/differs/);
 assert.throws(()=>check(packet,{...policy,provider:'organization'},version,()=>files));
});
test('Independent official manifests: auto publication, approval, tampering, expiry, pause and revoke',t=>{
 if(!existsSync(new URL('../agents/go/build/patchplan-agent-linux-amd64',import.meta.url)))return t.skip('Requires compiled image or test fixture');
 const dir=mkdtempSync(join(tmpdir(),'official-'));
 try{
 const {privateKey,publicKey}=generateKeyPairSync('ed25519');
 const keys=[Buffer.from(publicKey.export({format:'jwk'}).x,'base64url').toString('base64')];
 const root=join(dir,'public'),policy=join(dir,'policy.json'),path=join(root,version,target+'.json');
 mkdirSync(join(root,version),{recursive:true});
 const files=bundle(target,version),issued=Math.floor(Date.now()/1000);
 function packet(overrides={}){
  const manifest=JSON.stringify({schema:'patchplan-release-v1',profile:'official',target,version,issued,expires:issued+3600,files:hashes(files),...overrides});
  return {manifest,signature:sign(null,Buffer.from(manifest),privateKey).toString('base64')};
 }
 const save=p=>writeFileSync(path,JSON.stringify(p));
 writeFileSync(policy,JSON.stringify({profile:'official',keys,releaseDir:root}));
 const s=signing(db(),version,'',policy);
 assert.equal(s.linux('amd64',version,'host'),null);
 save(packet({files:{}}));assert.equal(s.linux('amd64',version,'host'),null);
 save(packet({expires:issued-1}));assert.equal(s.linux('amd64',version,'host'),null);
 save(packet());assert.ok(s.linux('amd64',version,'host'));
 const status=s.api('status',{},'admin'),id=status.officialReleases[0].manifest;
 assert.equal(status.officialReleases[0].state,'published');
 s.api('pause',{},'admin');assert.equal(s.linux('amd64',version,'host'),null);
 s.api('resume',{},'admin');assert.ok(s.linux('amd64',version,'host'));
 save({...packet(),signature:'A'.repeat(88)});assert.equal(s.linux('amd64',version,'host'),null);
 save(packet());s.api('revoke',{id},'admin');assert.equal(s.linux('amd64',version,'host'),null);
 save(packet({expires:issued+7200}));assert.equal(s.linux('amd64',version,'host'),null,'renewal cannot bypass revocation');
 writeFileSync(policy,JSON.stringify({profile:'official',keys,releaseDir:root,requireApproval:true}));
 const approved=signing(db(),version,'',policy);
 assert.equal(approved.linux('amd64',version,'host'),null);
 const pending=approved.api('status',{},'admin').officialReleases[0];
 approved.api('publish',{id:pending.manifest},'admin');
 assert.ok(approved.linux('amd64',version,'host'));
 }finally{rmSync(dir,{recursive:true,force:true})}
});
