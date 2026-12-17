import test from 'node:test';
import assert from 'node:assert/strict';
import {DatabaseSync} from 'node:sqlite';
import {readFileSync,mkdtempSync,writeFileSync,rmSync} from 'node:fs';
import {tmpdir} from 'node:os';
import {join} from 'node:path';
import {parseMounts,readOnlyPath,verifyKernelBoundary,policyDocument,loadServerPolicy} from '../server-lock.mjs';
import {scheduler} from '../schedule.mjs';
import {security} from '../security.mjs';
import {X509Certificate} from 'node:crypto';
const status=['CapInh','CapPrm','CapEff','CapBnd','CapAmb'].map(k=>k+':\t0000000000000000').join('\n')+'\nNoNewPrivs:\t1\nSeccomp:\t2\n';
const mounts=parseMounts('1 0 0:1 / / ro - overlay overlay rw\n2 1 0:2 / /data rw - tmpfs tmpfs rw\n3 1 0:3 / /etc/hosts rw - tmpfs tmpfs rw\n4 1 0:4 / /run/trust ro - tmpfs tmpfs rw');
test('kernel checks reject writable code, elevated process and unfiltered syscalls',()=>{
  assert.doesNotThrow(()=>verifyKernelBoundary(status,mounts,1000));
  for(const path of ['/app','/app/node_modules','/usr/local/bin','/etc/ld.so.preload'])
    assert.throws(()=>verifyKernelBoundary(status,[...mounts,{path,ro:false}],1000),/read-only|writable/);
  assert.throws(()=>verifyKernelBoundary(status,[...mounts,{path:'/opt/external',ro:false}],1000),/Unexpected writable/);
  assert.throws(()=>verifyKernelBoundary(status,mounts,0));
  assert.throws(()=>verifyKernelBoundary(status.replace('Seccomp:\t2','Seccomp:\t0'),mounts));
  assert.throws(()=>verifyKernelBoundary(status.replace('NoNewPrivs:\t1','NoNewPrivs:\t0'),mounts));
  assert.throws(()=>verifyKernelBoundary(status.replace('CapEff:\t0000000000000000','CapEff:\t0000000000000001'),mounts));
  assert.equal(readOnlyPath('/run/trust/policy.json',mounts),true);
  assert.equal(readOnlyPath('/data/policy.json',mounts),false);
  assert.equal(readOnlyPath('/data-other',mounts),true);
  assert.equal(readOnlyPath('/run/trust',[...mounts,{path:'/run/trust/keys',ro:false}],{tree:true}),false);
});
function fixture(t,policy={}){
  const db=new DatabaseSync(':memory:');t.after(()=>db.close());
  db.exec(readFileSync(new URL('../drizzle/0000_workspace.sql',import.meta.url),'utf8'));
  db.prepare('INSERT INTO rollout_workspace (id,revision,payload) VALUES(1,1,?)').run(JSON.stringify({hosts:[
    {id:'a',name:'a.example.org',os:'Linux',team:'Ops'},
    {id:'b',name:'b.example.org',os:'Windows',team:'QA'}],threshold:48}));
  let now=Date.now();
  const serverPolicy=policyDocument(JSON.stringify(policy));
  const schedules=scheduler(db,()=>now,{enterprise:true,serverPolicy});
  return {db,schedules,advance:ms=>now+=ms,serverPolicy};
}
test('deployment settings ignore modified database and reject policy writes',t=>{
  const f=fixture(t,{restrict:true,teams:[{user:'sam',team:'Ops'}],contactThreshold:72});
  assert.equal(f.schedules.ops.settings().restrict,true);
  assert.equal(f.schedules.ops.settings().locked,true);
  f.db.prepare('INSERT INTO ops_config VALUES(1,5,?)').run(JSON.stringify({restrict:false,interval:1}));
  assert.equal(f.schedules.ops.settings().interval,6);
  assert.equal(f.schedules.ops.settings().restrict,true);
  assert.throws(()=>f.schedules.ops.save({...f.schedules.ops.settings(),restrict:false}),/deployment-managed/);
  assert.throws(()=>loadServerPolicy(f.db,''),/Export existing settings/);
  for(const p of [{dnsEnrollment:'true'},{contactThreshold:0},{restrict:'false'},{command:'x'}])
    assert.throws(()=>policyDocument(JSON.stringify(p)));
});

// Public disposable test certificates. The private keys were discarded.
const certs={
  "exact": "-----BEGIN CERTIFICATE-----\nMIIBoDCCAUWgAwIBAgIUHdG2Ra8YN1MYZkEqmgAi2/dWxNswCgYIKoZIzj0EAwIw\nGDEWMBQGA1UEAwwNYS5leGFtcGxlLm9yZzAeFw0yNjEyMTYxODIzNDlaFw0zNjEy\nMTMxODIzNDlaMBgxFjAUBgNVBAMMDWEuZXhhbXBsZS5vcmcwWTATBgcqhkjOPQIB\nBggqhkjOPQMBBwNCAARNXReCa/Dqyt63ZeeX2CuoxTDKKr6RxeeO49c4leU2asVY\nGmCIk/nod6jAobcPS1UOKMva1X4Fdi0iZoMcdQXQo20wazAdBgNVHQ4EFgQUTru2\nRnn832IlCYMZVcpGmv0D9wwwHwYDVR0jBBgwFoAUTru2Rnn832IlCYMZVcpGmv0D\n9wwwDwYDVR0TAQH/BAUwAwEB/zAYBgNVHREEETAPgg1hLmV4YW1wbGUub3JnMAoG\nCCqGSM49BAMCA0kAMEYCIQCw5YzbMORtz7H/eDJ8e+oNXw2a3Q8zQkwXxDLrLBzE\n6QIhANFH51rqa6cvjnFx0pZZq/jraBANBBYGF8pfF+dvey0V\n-----END CERTIFICATE-----\n",
  "other": "-----BEGIN CERTIFICATE-----\nMIIBnzCCAUWgAwIBAgIUUYef0+/rZigXyQz7tGGvj2wpKgIwCgYIKoZIzj0EAwIw\nGDEWMBQGA1UEAwwNYS5leGFtcGxlLm9yZzAeFw0yNjEyMTYxODIzNDlaFw0zNjEy\nMTMxODIzNDlaMBgxFjAUBgNVBAMMDWEuZXhhbXBsZS5vcmcwWTATBgcqhkjOPQIB\nBggqhkjOPQMBBwNCAARMHwExfikuA+CKX2MLz0e4QBVsbOZn4/N7tCawiiMM7Z7V\nB2ts7ggW76QIoVvtGNaYQbBO1vBWe4FZeUk9sgk+o20wazAdBgNVHQ4EFgQU4e4X\ni3e86nwX37QS9qUKJfMTAJEwHwYDVR0jBBgwFoAU4e4Xi3e86nwX37QS9qUKJfMT\nAJEwDwYDVR0TAQH/BAUwAwEB/zAYBgNVHREEETAPgg1iLmV4YW1wbGUub3JnMAoG\nCCqGSM49BAMCA0gAMEUCIQCqkDr33sWfuRwMac4KDULx73WwGms6pfjzA/x8tJNT\n3AIgZx8yedlyrJko2tK3Ffs/ms7uGJjLXZUNyNtfSQdkbhc=\n-----END CERTIFICATE-----\n",
  "wildcard": "-----BEGIN CERTIFICATE-----\nMIIBnzCCAUWgAwIBAgIUbSo1dW9WyhKjiOApNrvE1L2YO78wCgYIKoZIzj0EAwIw\nGDEWMBQGA1UEAwwNYS5leGFtcGxlLm9yZzAeFw0yNjEyMTYxODIzNDlaFw0zNjEy\nMTMxODIzNDlaMBgxFjAUBgNVBAMMDWEuZXhhbXBsZS5vcmcwWTATBgcqhkjOPQIB\nBggqhkjOPQMBBwNCAATekQx57f7xCqcXfDHkIFcwYUyWJ6YJW/ZrF3Tg8Hd4ZPZp\n/e+hViNA+5JeKxDsIWA1i49lzJrfBvFEui74/Sxio20wazAdBgNVHQ4EFgQU4Pk+\nok45xLoYCv6HpQ15EIuxQZAwHwYDVR0jBBgwFoAU4Pk+ok45xLoYCv6HpQ15EIux\nQZAwDwYDVR0TAQH/BAUwAwEB/zAYBgNVHREEETAPgg0qLmV4YW1wbGUub3JnMAoG\nCCqGSM49BAMCA0gAMEUCIQDoz8TSPpTuO7dAa5fZmT00bjy6777CohER80DHx0fV\nygIgczVi1Zmx5CMyUPIVTLv5klTHIYcWeI7gEzJBGMUS/EM=\n-----END CERTIFICATE-----\n",
  "subject": "-----BEGIN CERTIFICATE-----\nMIIBqDCCAU2gAwIBAgIULPD4F98gVYhYtavPBNi2DadTb90wCgYIKoZIzj0EAwIw\nGDEWMBQGA1UEAwwNYS5leGFtcGxlLm9yZzAeFw0yNjEyMTYxODIzNDlaFw0zNjEy\nMTMxODIzNDlaMBgxFjAUBgNVBAMMDWEuZXhhbXBsZS5vcmcwWTATBgcqhkjOPQIB\nBggqhkjOPQMBBwNCAAT0uMN75Hre+pI/G6Fm6ym3UaDf2rpxz+xXCZnaQ03ibQE+\n4rHARRyAvuXZP4GCSkw4f0arkZ4Z023CmoX5mMs7o3UwczAdBgNVHQ4EFgQUBy6P\nXpFVGxFOxcF9QtuHbwkKdJYwHwYDVR0jBBgwFoAUBy6PXpFVGxFOxcF9QtuHbwkK\ndJYwDwYDVR0TAQH/BAUwAwEB/zAgBgNVHREEGTAXghV1bnJlbGF0ZWQuZXhhbXBs\nZS5vcmcwCgYIKoZIzj0EAwIDSQAwRgIhAPYxjNqEggYd8zZLHWrdOQouQJKl09UL\nhERkrJFIn246AiEAgP5qujoWWxpW1JdHo7rso7zMSNsJba9N9CDzrnXyiJM=\n-----END CERTIFICATE-----\n"
};
test('automatic enrollment binds exact gateway-verified DNS SAN and rejects replay, wildcard and wrong channel',t=>{
  const f=fixture(t,{dnsEnrollment:true});
  const gateway='a'.repeat(64),origin='https://pp.example.org';
  const access=security(f.db,{PATCHPLAN_SECURITY_MODE:'enterprise',PATCHPLAN_GATEWAY_SECRET:gateway});
  const post=(path,body,auth='',cert)=>f.schedules.api('/api/'+path,'POST',body,auth,new URLSearchParams(),cert?.fingerprint256.replaceAll(':','').toLowerCase()||'',true,undefined,cert);
  const issue=(host,channel,identity='dns',fingerprint='')=>post('schedule/runner',{host,channel,identity,fingerprint});
  const redeem=(code,channel,key)=>{
    const cert=access.agentCertificate({'x-patchplan-gateway':gateway,'x-patchplan-client-cert':encodeURIComponent(certs[key])},origin);
    return post('runner/enroll',{channel},'Bearer '+code,cert);
  };
  assert.throws(()=>access.agentCertificate({'x-patchplan-gateway':'bad','x-patchplan-client-cert':encodeURIComponent(certs.exact)},origin));
  const code=issue('a','linux').token;
  for(const key of ['other','wildcard','subject'])assert.throws(()=>redeem(code,'linux',key),/Enrollment code expired/);
  assert.throws(()=>redeem(code,'windows-update','exact'));
  const r=redeem(code,'linux','exact');
  assert.match(r.token,/^[a-f0-9]{64}$/);assert.equal(r.host,'a');
  assert.throws(()=>redeem(code,'linux','exact'));
  const known=issue('a','linux','registered').token;
  assert.throws(()=>redeem(known,'linux','other'));
  assert.equal(redeem(known,'linux','exact').host,'a');
  const fp=new X509Certificate(certs.exact).fingerprint256.replaceAll(':','').toLowerCase();
  assert.throws(()=>issue('b','windows-update','fingerprint',fp),/already assigned/);
  const expiring=issue('b','windows-update').token;f.advance(301000);
  assert.throws(()=>redeem(expiring,'windows-update','other'));
});
test('DNS matching must be explicitly deployed and requires unique stable inventory name',t=>{
  const off=fixture(t),on=fixture(t,{dnsEnrollment:true});
  const issue=f=>f.schedules.api('/api/schedule/runner','POST',{host:'a',channel:'linux',identity:'dns'},null,new URLSearchParams());
  assert.throws(()=>issue(off),/enabled in the deployed server policy/);
  const code=issue(on).token;
  const old=JSON.parse(on.db.prepare('SELECT payload FROM rollout_workspace').get().payload);
  old.hosts[1].name='A.EXAMPLE.ORG';
  on.db.prepare('UPDATE rollout_workspace SET payload=?').run(JSON.stringify(old));
  assert.throws(()=>issue(on),/unique DNS hostname/);
  const c=new X509Certificate(certs.exact);
  assert.throws(()=>on.schedules.api('/api/runner/enroll','POST',{channel:'linux'},'Bearer '+code,new URLSearchParams(),c.fingerprint256.replaceAll(':','').toLowerCase(),true,undefined,c));
});
