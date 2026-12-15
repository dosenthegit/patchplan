import test from 'node:test';
import assert from 'node:assert/strict';
import {generateKeyPairSync,sign} from 'node:crypto';
import {check,hashes,signing} from '../signing.mjs';
import {DatabaseSync} from 'node:sqlite';
import {mkdtempSync,writeFileSync,rmSync} from 'node:fs';
import {tmpdir} from 'node:os';
import {join} from 'node:path';
const {privateKey,publicKey}=generateKeyPairSync('ed25519');
const policy={profile:'lab',keys:[Buffer.from(publicKey.export({format:'jwk'}).x,'base64url').toString('base64')]};
const files={'patchplan-agent-linux-amd64':'dGVzdA=='};
const version='2.0.158';
function packet(overrides={}){
 const manifest=JSON.stringify({schema:'patchplan-release-v1',profile:'lab',issued:1,expires:4000000000,files:hashes(files),target:'linux-amd64',version,...overrides});
 return {manifest,signature:sign(null,Buffer.from(manifest),privateKey).toString('base64'),files};
}
test('Ed25519 binds the file set, profile, version and lifetime',()=>{
 const validate=(p,pol=policy)=>check(p,pol,version,()=>files);
 assert.equal(validate(packet()).profile,'lab');
 for(const p of [packet({version:'1.0.0'}),packet({profile:'other'}),packet({expires:2}),packet({issued:4000000001}),{...packet(),files:{}},{...packet(),files:{...files,extra:'QQ=='}},{...packet(),signature:'A'.repeat(88)},{...packet(),manifest:packet().manifest+' '}])assert.throws(()=>validate(p));
 assert.throws(()=>validate(packet(),{...policy,deny:Object.values(hashes(files))}));
 assert.throws(()=>validate(packet(),{...policy,keys:[]}));
});
test('Enforced blocks missing releases and legacy update paths',()=>{
 const dir=mkdtempSync(join(tmpdir(),'signing-'));
 try{
 const f=join(dir,'policy.json');writeFileSync(f,JSON.stringify({...policy,mode:'enforced'}));
 const s=signing(new DatabaseSync(':memory:'),version,f);
 assert.equal(s.runtime('linux',version),null);
 assert.equal(s.runtime('winget',version),null);
 assert.equal(s.linux('amd64',version),null);
 assert.throws(()=>s.artifact('x'));
 }finally{rmSync(dir,{recursive:true})}
});
test('Host-specific policy, explicit role checks and no unsigned fallback in enforced mode',()=>{
 const dir=mkdtempSync(join(tmpdir(),'signing-'));
 try{
 const f=join(dir,'policy.json');
 writeFileSync(f,JSON.stringify({profile:'default',keys:[],mode:'disabled',profiles:[{...policy,hosts:['one'],mode:'enforced',importers:['alice'],approvers:['bob']}]}));
 const s=signing(new DatabaseSync(':memory:'),version,f);
 assert.equal(s.strict('one'),true);
 assert.equal(s.strict('two'),false);
 assert.throws(()=>s.api('import',{profile:'lab'},'bob'),/manager/);
 assert.throws(()=>s.api('publish',{profile:'lab'},'alice'),/approver/);
 assert.throws(()=>s.api('status',{profile:'unknown'},'bob'),/Unknown profile/);
 }finally{rmSync(dir,{recursive:true})}
});
test('Publishing requires a different approver and revalidates the signed files',async t=>{
 const {existsSync}=await import('node:fs');
 if(!existsSync(new URL('../agents/go/build/patchplan-agent-linux-amd64',import.meta.url)))return t.skip('Run after compiling Linux AMD64');
 const dir=mkdtempSync(join(tmpdir(),'signing-'));
 try{
 const f=join(dir,'policy.json');writeFileSync(f,JSON.stringify({...policy,mode:'enforced',dual:true}));
 const s=signing(new DatabaseSync(':memory:'),version,f);
 const {files:payload}=s.api('export',{target:'linux-amd64'},'alice');
 const signed={...packet({files:hashes(payload)}),files:payload};
 const {id}=s.api('import',{packet:signed},'alice');
 assert.equal(s.linux('amd64',version),null);
 assert.throws(()=>s.api('publish',{id},'alice'),/Another administrator/);
 s.api('publish',{id},'bob');
 assert.equal(s.linux('amd64',version).proof.signature,signed.signature);
 s.api('revoke',{id},'bob');
 assert.equal(s.linux('amd64',version),null);
 assert.throws(()=>s.api('publish',{id},'bob'));
 }finally{rmSync(dir,{recursive:true})}
});
