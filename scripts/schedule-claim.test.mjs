import {createHash} from 'node:crypto';
import { gzipSync } from 'node:zlib';
import { rootCertificates } from 'node:tls';
import { mkdtempSync, writeFileSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { makeSbom, scanPackageEvidence } from '../trivy-central.mjs';
import assert from 'node:assert/strict';
import { runInNewContext } from 'node:vm';
import { readFileSync } from 'node:fs';
import { DatabaseSync } from 'node:sqlite';
import { test } from 'node:test';
import { scheduler, wallTime } from '../schedule.mjs';
import { agentBootstrap, agentBundle, agentRuntime, downloadProxyContext, matchesHostAddress } from '../agent-download.mjs';

const minute=60_000;
function setup(t,{existing=false,agentRelease,autoUpdate=false,centralTrivy=false,goRuntimeBundle,signing,windowsRuntimeArtifact}={}) {
  const db=new DatabaseSync(':memory:');
  t.after(()=>db.close());
  const migrate=file=>db.exec(readFileSync(new URL('../drizzle/'+file,import.meta.url),'utf8'));
  migrate('0000_workspace.sql');
  if (existing) {
    migrate('0001_scheduler.sql');
    migrate('0003_schedule_management.sql');
  }
  let now=Date.parse('2026-12-01T10:00:00Z');
  const advance=amount=>{now+=amount;};
  const hosts=['one','two'].map(id=>({id,name:id,os:'Windows',site:'QA',group:'QA',env:'Test'}));
  db.prepare('INSERT INTO rollout_workspace (id,revision,payload) VALUES (1,1,?)').run(JSON.stringify({hosts}));
  const schedule=scheduler(db,()=>now,{agentRelease,autoUpdate,centralTrivy,runtimeBundle:agentRuntime,goRuntimeBundle,signing,windowsRuntimeArtifact});
  const devices=new Map();
  const api=(path,body,token,params)=>{
    if(path==='schedule/runner' && !body.revoke && !body.fingerprint)body={...body,fingerprint:createHash('sha256').update(body.host).digest('hex')};
    const fp=devices.get(token)||body?.fingerprint;
    const result=schedule.api('/api/'+path,body?'POST':'GET',body??{},token?'Bearer '+token:undefined,new URLSearchParams(params),fp);
    if(result?.token)devices.set(result.token,fp);
    return result;
  };
  const register=(host,channel)=>{
    const code=api('schedule/runner',{host,channel}).token;
    const token=api('runner/enroll',{channel},code).token;
    db.prepare('UPDATE schedule_runner SET agent_version=? WHERE host=? AND channel=?').run('2.2.0',host,channel);
    return token;
  };
  const poll=(token,options={reserveJob:true})=>api('runner/poll',options,token).job;
  const claim=(token,job)=>api('runner/poll',{claim:{id:job.id,reservation:job.reservation}},token).accepted;
  const inventory=(token,snapshot={system:{},updateState:'ok',repoState:'ok',updates:[],repos:[]})=>api('runner/poll',{inventory:snapshot},token);
  const plan=(action,targets=['one'],window=60)=>api('schedule/plans',{name:action,action,targets,window,parallel:1,
    wall:wallTime(now+minute),repeat:'once',scope:'selected',all:true,confirmReboot:true}).id;
  const results=id=>api('schedule/result',null,null,{id}).rows;
  return {devices,advance,api,claim,db,inventory,plan,poll,register,results,schedule,time:()=>now};
}
test('an unacknowledged offer expires and a late acknowledgement is rejected',t=>{
  const f=setup(t,{existing:true}), token=f.register('one','windows-update');
  f.plan('reboot');
  f.advance(minute);
  const first=f.poll(token);
  assert.match(first.reservation,/^[a-f0-9]{32}$/);
  assert.equal(f.results(first.id)[0].state,'waiting');
  assert.equal(f.poll(token),null);
  f.advance(2*minute);
  assert.equal(f.claim(token,first),false);
  const second=f.poll(token);
  assert.equal(second.id,first.id);
  assert.notEqual(second.reservation,first.reservation);
  assert.equal(f.claim(token,first),false);
  assert.equal(f.claim(token,second),true);
  assert.equal(f.claim(token,second),true);
  assert.equal(f.results(second.id)[0].state,'running');
  assert.ok(!('reservation' in f.results(second.id)[0]));
});

test('reservations respect host, channel and parallel limits',t=>{
  const f=setup(t);
  const one=f.register('one','windows-update'), two=f.register('two','windows-update'), winget=f.register('one','winget');
  f.inventory(one); f.inventory(two); f.inventory(winget);
  f.plan('reboot',['one','two']);
  f.plan('winget');
  f.advance(minute);
  const job=f.poll(one);
  assert.equal(f.claim(two,job),false);
  assert.equal(f.claim(winget,job),false);
  assert.equal(f.poll(two),null);
  assert.equal(f.poll(winget),null);
  assert.equal(f.claim(one,job),true);
  f.api('runner/report',{id:job.id,state:'verified',message:'Restart verified'},one);
  assert.equal(f.poll(two).id,job.id);
  assert.equal(f.poll(winget).action,'winget');
});

test('expired start windows and cancelled offers cannot start',t=>{
  const f=setup(t), token=f.register('one','windows-update');
  f.inventory(token);
  const planId=f.plan('reboot',['one'],5);
  f.advance(5*minute);
  const job=f.poll(token);
  assert.ok(job);
  f.advance(minute);
  assert.equal(f.claim(token,job),false);
  assert.equal(f.results(job.id)[0].state,'missed');
  const another=f.plan('windows-update');
  assert.notEqual(another,planId);
  f.advance(minute);
  const pending=f.poll(token);
  f.api('schedule/cancel',{id:another});
  assert.equal(f.claim(token,pending),false);
  assert.equal(f.results(pending.id)[0].state,'cancelled');
});

test('a started legacy job keeps blocking and can be released only after verification',t=>{
  const f=setup(t), token=f.register('one','windows-update'), winget=f.register('one','winget');
  f.inventory(token); f.inventory(winget);
  f.plan('windows-update');
  f.advance(minute);
  const legacy=f.poll(token,{});
  assert.equal(legacy.reservation,undefined);
  assert.equal(f.results(legacy.id)[0].state,'running');
  const planId=f.plan('winget');
  f.advance(minute);
  assert.equal(f.poll(winget),null);
  const listed=f.api('schedule');
  const next=listed.runs.find(run=>run.plan_id===planId);
  assert.equal(f.results(next.id)[0].blocking_id,legacy.id);
  assert.equal(f.results(next.id)[0].blocking_state,'running');
  assert.throws(()=>f.api('schedule/release',{id:legacy.id,host:'one',state:'running'}),/Confirm/);
  assert.throws(()=>f.api('schedule/release',{id:legacy.id,host:'one',state:'unknown',confirmed:true}),/fresh, complete inventory/);
  f.api('runner/report',{id:legacy.id,state:'unknown',message:'Agent interrupted'},token);
  assert.equal(f.results(next.id)[0].blocking_state,'unknown');
  assert.equal(f.poll(winget),null);
  f.advance(minute);
  f.api('runner/poll',{inventory:{system:{},updateState:'ok',repoState:'ok',updates:[],repos:[]}},token);
  f.api('schedule/release',{id:legacy.id,host:'one',state:'unknown',confirmed:true});
  assert.equal(f.results(legacy.id)[0].state,'action');
  assert.equal(f.poll(winget).id,next.id);
});

test('acknowledged work remains blocked even when a result goes missing',t=>{
  const f=setup(t), token=f.register('one','windows-update');
  f.plan('reboot');
  f.advance(minute);
  const job=f.poll(token);
  assert.equal(f.claim(token,job),true);
  f.advance(13*60*minute);
  f.plan('windows-update');
  f.advance(minute);
  assert.equal(f.poll(token),null);
  assert.equal(f.results(job.id)[0].state,'unknown');
  assert.equal(f.claim(token,job),false);
});

test('host removal waits for both Windows channels and cancels pending patch work',t=>{
  const f=setup(t), windows=f.register('one','windows-update'), winget=f.register('one','winget');
  const plan=f.plan('reboot');
  f.advance(minute);
  const oldOffer=f.poll(windows);
  const request=f.api('schedule/host-removal',{host:'one',confirmed:true});
  assert.equal(request.finished,null);
  assert.equal(f.claim(windows,oldOffer),false);
  assert.equal(f.results(oldOffer.id)[0].state,'cancelled');
  assert.throws(()=>f.plan('reboot'),/being removed/);
  assert.equal(f.poll(windows,{}),null);
  const status=()=>f.api('schedule/host-removal').removals;
  for (const [channel,credential] of [['windows-update',windows],['winget',winget]]) {
    assert.equal(f.api('runner/poll',{supportsRemoval:true},credential).removal,undefined);
    assert.throws(()=>f.api('runner/poll',{removalResult:{id:request.id,ok:true}},credential),/administrator/);
    f.api('schedule/host-removal',{host:'one',action:'confirm-local-removal',channel,confirmed:true});
  }
  assert.deepEqual(status(),[]);
  assert.ok(!f.api('schedule').inventory.some(x=>x.id==='one'));
  assert.throws(()=>f.poll(windows),/credentials/);
  assert.deepEqual(f.api('schedule/targets',null,null,{id:plan}).targets,[]);
  assert.equal(f.results(oldOffer.id)[0].state,'cancelled');
});

test('host removal is blocked by active maintenance and removes empty registrations immediately',t=>{
  const f=setup(t), windows=f.register('one','windows-update');
  f.plan('reboot');
  f.advance(minute);
  const job=f.poll(windows);
  assert.equal(f.claim(windows,job),true);
  assert.throws(()=>f.api('schedule/host-removal',{host:'one',confirmed:true}),/running or unconfirmed/);
  assert.throws(()=>f.api('schedule/host-removal',{host:'two'}),/confirm/);
  assert.ok(f.api('schedule/host-removal',{host:'two',confirmed:true}).finished);
  assert.deepEqual(f.api('schedule').inventory.map(host=>host.id),['one']);
});

test('an administrator can recover a dispatched removal per channel after verifying local cleanup',t=>{
  const f=setup(t), windows=f.register('one','windows-update'), winget=f.register('one','winget');
  const route='schedule/host-removal';
  const remove=f.api(route,{host:'one',confirmed:true});
  const confirm=(channel,confirmed=true)=>f.api(route,{host:'one',action:'confirm-local-removal',channel,confirmed});
  assert.throws(()=>confirm('invalid'),/pending/);
  const poll=(token,options)=>f.api('runner/poll',options,token);
  assert.equal(poll(windows,{supportsRemoval:true}).removal,undefined);
  assert.throws(()=>poll(windows,{removalResult:{id:remove.id,ok:false}}),/administrator/);
  assert.throws(()=>confirm('windows-update',false),/confirm/);
  assert.equal(confirm('windows-update').finished,null);
  assert.equal(f.api(route).removals.find(row=>row.channel==='windows-update').state,'done');
  assert.equal(f.api(route).removals.find(row=>row.channel==='winget').state,'waiting');
  assert.equal(poll(winget,{supportsRemoval:true}).removal,undefined);
  assert.ok(confirm('winget').finished);
  assert.ok(confirm('winget').finished);
  assert.deepEqual(f.api(route).removals,[]);
  assert.throws(()=>poll(windows,{supportsRemoval:true}),/credentials/);
});

test('force removal unlocks an offline renamed host and preserves other targets and run history',t=>{
  const f=setup(t);
  const win=f.register('one','windows-update'), winget=f.register('one','winget'), other=f.register('two','windows-update');
  f.inventory(win); f.inventory(winget); f.inventory(other);
  const route='schedule/host-removal';
  const plan=f.plan('windows-update',['one','two']);
  f.advance(minute);
  const offer=f.poll(win);
  assert.ok(offer);
  const editWorkspace = update => {
    const row=f.db.prepare('SELECT revision,payload FROM rollout_workspace WHERE id=1').get();
    const workspace=JSON.parse(row.payload);
    update(workspace);
    f.db.prepare('UPDATE rollout_workspace SET revision=?,payload=? WHERE id=1').run(row.revision+1,JSON.stringify(workspace));
    return workspace;
  };
  editWorkspace(workspace=>{workspace.hosts[0].name='192.0.2.41';});
  const force=(removalId,confirmed=true)=>f.api(route,{action:'force-removal',host:'one',removalId,confirmed});
  assert.throws(()=>force('missing'),/pending removal/);
  const removal=f.api(route,{host:'one',confirmed:true});
  assert.ok(f.api(route).removals.every(row=>row.state==='waiting'));
  assert.throws(()=>force('wrong-id'),/pending removal/);
  assert.throws(()=>force(removal.id,false),/pending removal/);
  const finished=force(removal.id).finished;
  assert.ok(finished);
  assert.equal(force(removal.id).finished,finished);
  assert.deepEqual(f.api(route).removals,[]);
  assert.deepEqual(f.api('schedule/targets',null,null,{id:plan}).targets.map(row=>row.id),['two']);
  assert.equal(f.results(offer.id).find(row=>row.host==='one').state,'cancelled');
  assert.equal(f.poll(other).id,offer.id);
  for (const token of [win,winget]) assert.throws(()=>f.poll(token),/credentials/);
  assert.equal(f.db.prepare("SELECT count(*) AS total FROM host_removal_channel WHERE removal_id=? AND state='abandoned'").get(removal.id).total,2);
  const workspace=editWorkspace(data=>data.hosts.push({id:'readded',name:'192.0.2.41',os:'Windows',site:'QA',group:'QA',env:'Test'}));
  assert.equal(workspace.history[0].title,'Host force-removed');
  assert.equal(workspace.history[0].detail,'192.0.2.41');
  const replacement=f.register('readded','windows-update');
  assert.equal(f.poll(replacement),null);
  assert.throws(()=>f.poll(win),/credentials/);
});

test('restart warnings clear on verified reboot or newer boot evidence, not on incomplete inventory',t=>{
  const f=setup(t);
  const one=f.register('one','windows-update'), two=f.register('two','windows-update');
  f.inventory(one); f.inventory(two);
  const required=()=>f.api('schedule/reboot-required').hostIds;
  const report=(token,state,reboot=false)=>{
    const job=f.poll(token);
    assert.ok(job);
    assert.equal(f.claim(token,job),true);
    f.api('runner/report',{id:job.id,state,message:'Test report',reboot},token);
  };
  const inventory=(token,boot)=>f.poll(token,{
    inventory:{system:{boot},updateState:'ok',repoState:'ok',updates:[],repos:[]},
  });

  f.plan('windows-update',['one','two']);
  f.advance(minute);
  report(one,'installed',true);
  report(two,'failed',true);
  assert.deepEqual(required(),['one','two']);

  f.advance(minute);
  inventory(two,f.time()-2*minute);
  assert.deepEqual(required(),['one','two']);
  inventory(two,f.time()+minute);
  assert.deepEqual(required(),['one','two']);

  f.plan('reboot',['one']);
  f.advance(minute);
  report(one,'verified');
  assert.deepEqual(required(),['two']);

  inventory(two,f.time()-1);
  assert.deepEqual(required(),[]);
  f.advance(minute);
  inventory(two,undefined);
  assert.deepEqual(required(),[]);

  f.plan('windows-update',['two']);
  f.advance(minute);
  report(two,'installed',true);
  assert.deepEqual(required(),['two']);
});

test('automatic rollout status follows agent contact, patch inventory, jobs and reboot evidence',t=>{
  const f=setup(t);
  const info=()=>f.api('schedule/rollout').statuses.find(row=>row.host==='one');
  const inventory=(token,{state='ok',total=0,boot=undefined}={})=>f.poll(token,{
    inventory:{system:{boot},updateState:state,repoState:'ok',updates:total?[{id:'KB123456',candidate:'2'}]:[],repos:[],total},
  });
  assert.equal(info().state,'Planned');
  const windows=f.register('one','windows-update');
  assert.equal(info().state,'Awaiting first contact');
  f.poll(windows);
  assert.equal(info().state,'Awaiting inventory');
  inventory(windows,{state:'error'});
  assert.equal(info().state,'Action required');
  inventory(windows,{total:1});
  assert.equal(info().state,'Action required');
  inventory(windows);
  assert.equal(info().state,'Verified');
  assert.equal(info().verified,f.time());
  f.advance(minute);
  f.api('runner/poll',{inventoryFailure:'Temporary scan failure'},windows);
  const stale=f.api('schedule/inventory').coverage.one;
  assert.equal(stale.complete,false);
  assert.notEqual(stale.status,'clear');
  inventory(windows);


  const winget=f.register('one','winget');
  assert.equal(info().state,'Awaiting first contact');
  inventory(winget);
  assert.equal(info().state,'Verified');

  f.plan('windows-update');
  f.advance(minute);
  const offer=f.poll(windows);
  assert.equal(f.claim(windows,offer),true);
  assert.equal(info().state,'Maintenance in progress');
  f.api('runner/report',{id:offer.id,state:'failed',message:'Installation failed'},windows);
  assert.equal(info().state,'Failed');
  f.advance(minute);
  inventory(windows);
  assert.equal(info().state,'Verified');

  f.plan('windows-update');
  f.advance(minute);
  const next=f.poll(windows);
  assert.equal(f.claim(windows,next),true);
  f.api('runner/report',{id:next.id,state:'installed',message:'Installed an update',reboot:true},windows);
  assert.equal(info().state,'Restart required');
  assert.deepEqual(f.api('schedule/rollout').rebootRequired,['one']);
  f.advance(minute);
  inventory(windows,{boot:f.time()-1});
  assert.equal(info().state,'Verified');
  assert.equal(f.api('schedule/rollout').rebootRequired.length,0);

  f.advance(49*60*minute);
  assert.equal(info().state,'Action required');
  assert.match(info().reason,/stopped reporting/);
});

test('OS version comes from the newest usable inventory of the registered OS family',t=>{
  const f=setup(t);
  const version=()=>f.api('schedule/rollout').statuses.find(row=>row.host==='one').reportedOsVersion;
  const snapshot=(token,number)=>f.poll(token,{
    inventory:{system:{version:number},updateState:'ok',repoState:'ok',updates:[],repos:[]},
  });
  assert.equal(version(),'');
  const windows=f.register('one','windows-update');
  const winget=f.register('one','winget');
  snapshot(windows,'10.0.26100');
  f.advance(minute);
  snapshot(winget,'');
  assert.equal(version(),'10.0.26100');
  f.advance(minute);
  snapshot(winget,'10.0.26200');
  assert.equal(version(),'10.0.26200');

  const workspace=JSON.parse(f.db.prepare('SELECT payload FROM rollout_workspace WHERE id=1').get().payload);
  workspace.hosts[0].os='Linux';
  f.db.prepare('UPDATE rollout_workspace SET payload=? WHERE id=1').run(JSON.stringify(workspace));
  assert.equal(version(),'');
  const linux=f.register('one','linux');
  f.advance(minute);
  snapshot(linux,'24.04');
  assert.equal(version(),'24.04');
});

test('Enterprise download checks the certificate and leaves the code available for enrollment',t=>{
  const f=setup(t,{enterprise:true}), fingerprint='b'.repeat(64);
  const register=()=>f.api('schedule/runner',{host:'one',channel:'winget',fingerprint}).token;
  let auth='Bearer '+register();
  assert.throws(()=>f.schedule.downloadHost(auth,'c'.repeat(64),'winget'),{status:401});
  assert.equal(f.schedule.downloadHost(auth,fingerprint,'winget').id,'one');
  const enrolled=f.schedule.api('/api/runner/enroll','POST',{channel:'winget'},auth,new URLSearchParams(),fingerprint);
  assert.match(enrolled.token,/^[a-f0-9]{64}$/);
  assert.throws(()=>f.schedule.downloadHost(auth,fingerprint,'winget'),{status:401});
  auth='Bearer '+register();
  f.advance(16*minute);
  assert.throws(()=>f.schedule.downloadHost(auth,fingerprint,'winget'),{status:401});
});

test('Proxy handling uses the final client hop only from a trusted HTTPS proxy',async ()=>{
  const context=downloadProxyContext('172.21.0.1');
  assert.deepEqual(context('172.21.0.2','192.0.2.10','https'),{peer:'172.21.0.2',error:'proxy_not_trusted'});
  assert.equal(context('172.21.0.1','192.0.2.10','http').error,'proxy_https_header_invalid');
  assert.equal(context('172.21.0.1',undefined,'https').error,'proxy_client_ip_invalid');
  const {source}=context('::ffff:172.21.0.1','192.0.2.99, 192.0.2.10','https');
  assert.equal(source,'192.0.2.10');
  assert.equal(await matchesHostAddress('192.0.2.10',source),true);
  assert.equal(await matchesHostAddress('192.0.2.99',source),false);
  assert.equal(await matchesHostAddress('2001:0db8::1','2001:db8::1'),true);
  assert.equal(await matchesHostAddress('localhost','127.0.0.1'),true);
});

test('legacy bootstrap entry points refuse executable downloads without returning credentials',()=>{
  const origin='https://agents.example.invalid';
  for(const channel of ['windows-update','winget','linux']){
    const source=agentBootstrap(channel,origin).body;
    assert.match(source,/Server bootstrap is disabled/);
    assert.doesNotMatch(source,/Invoke-PatchplanRequest|curl |wget |Invoke-WebRequest|enroll-[a-f0-9]{64}/);
  }
  assert.ok(Object.hasOwn(agentBundle('windows-update','test').files,'Transport.ps1'));
});

test('scan requests stay isolated by channel and rejected or partial reports retry after an hour',t=>{
  const f=setup(t), token=f.register('one','windows-update'), other=f.register('one','winget');
  const snapshot={system:{},updateState:'partial',repoState:'partial',updates:[],repos:[]};
  const scan=(credential,body={})=>f.api('runner/poll',body,credential);
  scan(token,{inventory:snapshot});
  scan(other,{inventory:snapshot});
  const request=()=>f.api('schedule/inventory/rescan',{host:'one',channel:'windows-update'});
  request(); request();
  assert.equal(scan(other).inventoryDue,false);
  const rejected=scan(token,{inventory:{}});
  assert.equal(rejected.inventoryDue,false);
  assert.equal(rejected.inventoryFailureRecorded,true);
  const channel=f.api('schedule/inventory',null,null,{host:'one'}).channels.find(row=>row.id==='windows-update');
  assert.match(channel.scanError,/Inventory report rejected/);
  assert.equal(channel.scanRequested,null);
  request();
  assert.equal(scan(token,{inventory:snapshot}).inventoryDue,false);
  f.advance(59*minute);
  assert.equal(scan(token).inventoryDue,false);
  f.advance(minute);
  assert.equal(scan(token).inventoryDue,true);
  scan(token,{inventory:{...snapshot,updateState:'ok'}});
  f.advance(60*minute);
  assert.equal(scan(token).inventoryDue,false);
  assert.throws(()=>f.api('schedule/inventory/rescan',{host:'two',channel:'winget'}));
});

test('a rescan invalidates a waiting patch reservation and superseded scan results',t=>{
  const f=setup(t), token=f.register('one','windows-update');
  const snapshot={system:{},updateState:'ok',repoState:'ok',updates:[],repos:[]};
  const poll=body=>f.api('runner/poll',{inventoryAttemptProtocol:true,reserveJob:true,...body},token);
  const queue=()=>f.api('schedule/inventory/rescan',{host:'one',channel:'windows-update'});
  const channel=()=>f.api('schedule/inventory',null,null,{host:'one'}).channels[0];
  const initial=poll({}).inventoryAttempt;
  assert.ok(initial);
  assert.equal(channel().scanStartedAt,null);
  assert.equal(channel().scanOfferedAt,f.time());
  assert.equal(poll({inventoryStart:initial}).inventoryStartAccepted,true);
  assert.equal(poll({inventoryAttempt:initial,inventory:snapshot}).inventoryAccepted,true);
  f.plan('windows-update');
  f.advance(minute);
  const reservation=poll({}).job;
  assert.ok(reservation);
  queue();
  assert.equal(f.claim(token,reservation),false);
  const previous=poll({}).inventoryAttempt;
  assert.equal(poll({inventoryStart:previous}).inventoryStartAccepted,true);
  queue();
  const current=poll({}).inventoryAttempt;
  assert.notEqual(current,previous);
  assert.equal(poll({inventoryStart:previous}).inventoryStartAccepted,false);
  assert.equal(poll({inventoryAttempt:previous,inventory:snapshot}).inventorySuperseded,true);
  assert.equal(poll({inventoryAttempt:previous,inventoryFailure:'old failure'}).inventorySuperseded,true);
  assert.ok(channel().scanRequested);
  assert.equal(channel().scanError,null);
  assert.equal(poll({inventoryAttempt:current,inventory:snapshot}).inventoryAccepted,false);
  assert.equal(poll({inventoryStart:current}).inventoryStartAccepted,true);
  const latest=poll({inventoryAttempt:current,inventory:snapshot});
  assert.equal(latest.inventoryAccepted,true);
  assert.ok(latest.job);
  assert.equal(f.claim(token,latest.job),true);
  queue();
  assert.equal(f.claim(token,latest.job),true);
});

test('host inventory can queue package scans for multiple registered channels idempotently',t=>{
  const f=setup(t), windows=f.register('one','windows-update'), winget=f.register('one','winget');
  const snapshot={system:{},updateState:'ok',repoState:'ok',updates:[],repos:[]};
  const poll=(token,body={})=>f.api('runner/poll',body,token);
  poll(windows,{inventory:snapshot});
  poll(winget,{inventory:snapshot});
  const request=()=>f.api('schedule/inventory/rescan',{host:'one',channels:['windows-update','winget']});
  const first=request();
  assert.deepEqual(first.channels,['windows-update','winget']);
  assert.deepEqual(first.requeued,[]);
  assert.equal(poll(windows).inventoryDue,true);
  const duplicate=request();
  assert.deepEqual(duplicate.requeued,['windows-update','winget']);
  assert.equal(poll(winget).inventoryDue,true);
  assert.throws(()=>f.api('schedule/inventory/rescan',{host:'one',channels:['windows-update','linux']}));
});

test('a registered channel without inventory can queue its first scan and report failure',t=>{
  const f=setup(t), token=f.register('one','windows-update');
  const queued=f.api('schedule/inventory/rescan',{host:'one',channel:'windows-update'});
  assert.deepEqual(queued.requeued,[]);
  let detail=f.api('schedule/inventory',null,null,{host:'one'});
  assert.equal(detail.channels[0].scanRequested!=null,true);
  assert.equal(f.api('runner/poll',{},token).inventoryDue,true);
  const failed=f.api('runner/poll',{inventoryFailure:'Windows Update scan timed out'},token);
  assert.equal(failed.inventoryFailureRecorded,true);
  detail=f.api('schedule/inventory',null,null,{host:'one'});
  assert.equal(detail.channels[0].scanRequested,null);
  assert.match(detail.channels[0].scanError,/Windows Update scan timed out/);
  assert.equal(detail.snapshots[0].updateState,'error');
});

test('a queued inventory scan blocks patch dispatch, reports scan errors and retries without a stuck queue',t=>{
  const f=setup(t), token=f.register('one','windows-update');
  const snapshot={system:{},updateState:'ok',repoState:'ok',updates:[],repos:[]};
  f.inventory(token,snapshot);
  const previous=f.api('schedule/inventory',null,null,{host:'one'}).snapshots[0].received;
  f.plan('windows-update',['one'],180);
  f.advance(minute);
  const request=()=>f.api('schedule/inventory/rescan',{host:'one',channel:'windows-update'});
  assert.deepEqual(request().requeued,[]);
  assert.deepEqual(request().requeued,['windows-update']);
  const held=f.api('runner/poll',{reserveJob:true},token);
  assert.equal(held.inventoryDue,true);
  assert.equal(held.job,null,'a queued patch cannot bypass the requested fresh inventory');

  const failed=f.api('runner/poll',{inventoryFailure:'apt-get timed out'},token);
  assert.equal(failed.inventoryFailureRecorded,true);
  assert.equal(failed.job,null);
  let detail=f.api('schedule/inventory',null,null,{host:'one'});
  assert.equal(detail.channels[0].scanRequested,null,'a failed attempt is not left marked as queued');
  assert.match(detail.channels[0].scanError,/apt-get timed out/);
  assert.equal(detail.snapshots[0].received,previous,'a failed refresh does not relabel old package data as fresh');

  assert.equal(f.api('runner/poll',{reserveJob:true},token).job,null,'failed inventory keeps package work paused');
  f.advance(59*minute);
  assert.equal(f.api('runner/poll',{reserveJob:true},token).inventoryDue,false,'failed scans use a retry backoff');
  f.advance(minute);
  assert.equal(f.api('runner/poll',{reserveJob:true},token).inventoryDue,true,'the scan retries after the backoff');
  const recovered=f.api('runner/poll',{inventory:snapshot,reserveJob:true},token);
  assert.equal(recovered.inventoryAccepted,true);
  assert.ok(recovered.job?.reservation,'patch work resumes only after a complete fresh inventory');
  detail=f.api('schedule/inventory',null,null,{host:'one'});
  assert.equal(detail.channels[0].scanError,null);
});

test('a scan request that never returns inventory times out and becomes retryable',t=>{
  const f=setup(t), token=f.register('one','windows-update');
  f.inventory(token);
  f.api('schedule/inventory/rescan',{host:'one',channel:'windows-update'});
  const started=f.api('runner/poll',{reserveJob:true},token);
  assert.equal(started.inventoryDue,true);
  let detail=f.api('schedule/inventory',null,null,{host:'one'});
  assert.ok(detail.channels[0].scanStartedAt);
  f.advance(31*minute);
  f.api('runner/poll',{reserveJob:true},token);
  detail=f.api('schedule/inventory',null,null,{host:'one'});
  assert.equal(detail.channels[0].scanRequested,null);
  assert.equal(detail.channels[0].scanStartedAt,null);
  assert.match(detail.channels[0].scanError,/within 30 minutes/);
});

test('patch pages clamp out-of-range requests and stale offers cannot be queued',t=>{
  const f=setup(t), token=f.register('one','winget');
  const updates=Array.from({length:42},(_,i)=>({id:'Vendor.App'+i,candidate:'2'}));
  f.poll(token,{inventory:{system:{},updates,repos:[],updateState:'ok',repoState:'ok'}});
  const list=params=>f.api('schedule/patches',null,null,params);
  assert.equal(list({}).rows.length,40);
  assert.equal(list({page:'500'}).rows.length,2);
  assert.equal(list({q:'unmatched',page:'2'}).page,0);
  const target={channel:'winget',package:'Vendor.App1'};
  const eligible=()=>f.api('schedule/patches/hosts',null,null,target).hosts[0].selectable;
  assert.equal(eligible(),true);
  f.advance(721*minute);
  assert.equal(eligible(),false);
  assert.throws(()=>f.api('schedule/patches',{...target,requestId:crypto.randomUUID(),when:'now',parallel:1,
    selected:[{host:'one',version:'2'}]}),error=>error.status===409);
});

test('after downtime a recurring job can use today’s window exactly once',t=>{
  for (const [repeat,days] of [['daily',3],['weekly',14]]) {
    const f=setup(t), token=f.register('one','windows-update');
    f.api('schedule/plans',{name:'Restart',action:'reboot',targets:['one'],confirmReboot:true,
      window:60,parallel:1,wall:wallTime(f.time()+minute),repeat,scope:'selected'});
    f.advance((days*1440+30)*minute);
    const job=f.poll(token);
    assert.ok(job && f.claim(token,job));
    assert.deepEqual(f.api('schedule').runs.map(row=>[row.running,row.issues]),[[1,0],[0,1]]);
    assert.equal(f.poll(token),null);
  }
});

test('a report superseded by completed maintenance cannot schedule the package a second time',t=>{
  const f=setup(t), token=f.register('one','winget');
  const target={channel:'winget',package:'Vendor.App'};
  const snapshot={system:{},updateState:'ok',repoState:'ok',updates:[{id:target.package,candidate:'2'}],repos:[]};
  f.poll(token,{inventory:snapshot});
  f.plan('winget'); f.advance(minute);
  const job=f.poll(token);
  assert.ok(f.claim(token,job));
  f.api('runner/report',{id:job.id,state:'noop',message:'Already current'},token);
  assert.equal(f.api('schedule/patches/hosts',null,null,target).hosts[0].selectable,false);
  assert.throws(()=>f.api('schedule/patches',{...target,requestId:crypto.randomUUID(),when:'now',parallel:1,
    selected:[{host:'one',version:'2'}]}),error=>error.status===409);
  assert.equal(f.api('runner/poll',{},token).inventoryDue,true);
  f.advance(minute);
  f.poll(token,{inventory:{...snapshot,updates:[]}});
  assert.equal(f.api('schedule/patches/hosts',null,null,target).hosts.length,0);
});

test('a failed inventory without package data respects the retry interval',t=>{
  const f=setup(t), token=f.register('one','windows-update');
  const flags={wantInstalledPackages:true};
  const scan=f.api('runner/poll',{...flags,inventory:{system:{},updates:[],repos:[],updateState:'error',repoState:'error'}},token);
  assert.equal(scan.inventoryDue,false);
  f.advance(60*minute);
  assert.equal(f.api('runner/poll',flags,token).inventoryDue,true);
});

test('server refuses old clients and offers no executable or mutable operation to migration clients',t=>{
 const f=setup(t,{agentRelease:'2.2.0',autoUpdate:true}), token=f.register('one','windows-update');
 f.plan('reboot');f.advance(minute);
 for(const agentVersion of ['2.0.157','1.99.999','0.0.1','2.1','2.00.158',null])assert.throws(()=>f.poll(token,{agentVersion}),/2.0.158/);
 for(const agentVersion of ['2.0.158','2.1.6']){
  assert.equal(f.poll(token,{agentVersion,reserveJob:true}),null);
  assert.equal(f.api('runner/poll',{agentVersion,checkAgentUpdate:true},token).update,null);
  assert.throws(()=>f.api('runner/poll',{claim:{}},token),/Migration/);
 }
 assert.equal(f.poll(token,{agentVersion:'2.2.0',reserveJob:true}).action,'reboot');
 assert.throws(()=>f.api('runner/poll',{windowsRuntimeArtifact:'a'.repeat(64)},token),/External deployment/);
 assert.throws(()=>f.api('runner/go-stage',{},token),/External deployment/);
});
test('interactive WinGet launcher forwards the runner arguments and waits without showing a window',()=>{
  const installer=readFileSync(new URL('../agents/windows/Install-Runner.ps1',import.meta.url),'utf8');
  const source=/\$launcherSource = @'\r?\n([\s\S]+?)\r?\n'@/.exec(installer)[1];
  const args=['C:\\Windows\\powershell.exe','-File','C:\\Users\\Test User\\Runner.ps1','-Config','C:\\Users\\Test User\\runner.json'];
  let calls=0;
  let exit;
  runInNewContext(source,{
    WScript:{Arguments:{length:args.length,Item:index=>args[index]},Quit:code=>{exit=code;}},
    ActiveXObject:function(name){
      assert.equal(name,'WScript.Shell');
      return {Run(command,window,wait){
        calls++;
        assert.equal(command,args.map(value=>'"'+value+'"').join(' '));
        assert.equal(window,0);
        assert.equal(wait,true);
        return 7;
      }};
    }
  });
  assert.equal(calls,1);
  assert.equal(exit,7);
});

test('remote upgrades are retired for both single and bulk requests',t=>{
 const f=setup(t);for(const b of [{all:true},{host:'one',channel:'winget'}])assert.throws(()=>f.api('schedule/agent-update',b),/externally/);
});
test('Trivy queues independently, authenticates the Linux host and records daily scan outcomes',t=>{
  const f=setup(t);
  const data=JSON.parse(f.db.prepare('SELECT payload FROM rollout_workspace').get().payload);
  data.hosts.push({id:'linux',name:'Lab Linux',os:'Linux',site:'QA',group:'QA',env:'Test'});
  f.db.prepare('UPDATE rollout_workspace SET payload=?').run(JSON.stringify(data));
  const linux=f.register('linux','linux'), windows=f.register('one','windows-update');
  const inventory={system:{},updateState:'ok',repoState:'ok',updates:[],repos:[]};
  const scan=(token,options)=>f.api('runner/poll',options,token);
  const info=()=>f.api('schedule/vulnerabilities',null,null,{host:'linux'});
  assert.equal(info().hosts[0].available,false);
  assert.equal(info().hosts[0].capabilityStatus,'awaiting');
  assert.throws(()=>scan(windows,{trivy:{action:'claim'}}),/registered Linux/);
  scan(linux,{inventory,trivyAvailable:true});
  assert.equal(info().hosts[0].available,true);
  assert.equal(info().hosts[0].capabilityStatus,'ready');
  assert.equal(info().hosts[0].status,null);
  assert.equal(scan(linux,{trivyAvailable:true}).trivyDue,undefined);
  f.api('schedule/vulnerabilities',{host:'linux',action:'scan'});
  f.plan('reboot',['linux']);
  f.advance(minute);
  const patchJob=scan(linux,{trivyAvailable:true,reserveJob:true});
  assert.ok(patchJob.job);
  assert.equal(patchJob.trivyDue,undefined);
  assert.equal(f.claim(linux,patchJob.job),true);
  assert.equal(scan(linux,{trivy:{action:'claim'}}).id,null);
  f.api('runner/report',{id:patchJob.job.id,state:'verified',message:'Restart verified'},linux);
  f.advance(minute);
  assert.equal(scan(linux,{inventory,trivyAvailable:true}).trivyDue,true);
  const {id}=scan(linux,{trivy:{action:'claim'}});
  assert.ok(id);
  assert.equal(scan(linux,{trivy:{action:'claim'}}).id,null);
  assert.throws(()=>scan(linux,{trivy:{action:'report',id:'invalid',report:{}}}),/expired/);
  const report={status:'completed',total:1,findings:[{id:'CVE-EXAMPLE',package:'curl',installed:'1',fixed:'2',severity:'HIGH'}]};
  assert.equal(scan(linux,{trivy:{action:'report',id,report}}).accepted,true);
  assert.equal(info().report.findings[0].package,'curl');
  assert.equal(info().hosts[0].next,null);
});

test('central Trivy accepts package evidence and completes a queued scan after a server restart',t=>{
  const f=setup(t,{centralTrivy:true});
  const data=JSON.parse(f.db.prepare('SELECT payload FROM rollout_workspace').get().payload);
  data.hosts.push({id:'linux',name:'Lab Linux',os:'Linux',site:'QA',group:'QA',env:'Test'});
  f.db.prepare('UPDATE rollout_workspace SET payload=?').run(JSON.stringify(data));
  const linux=f.register('linux','linux');
  const inventory={system:{},updateState:'ok',repoState:'ok',updates:[],repos:[]};
  f.api('runner/poll',{inventory,trivyEvidence:true},linux);
  f.api('schedule/vulnerabilities',{host:'linux',action:'scan'});
  assert.equal(f.api('runner/poll',{trivyEvidence:true},linux).trivyMode,'central');
  const {id}=f.api('runner/poll',{trivy:{action:'claim'}},linux);
  const input={distro:'debian',release:'12',arch:'x86_64',state:'complete',
    packages:[['libcurl4','1:8.1-3+deb12u1','amd64','curl','8.1','3+deb12u1','1']]};
  const sbom=makeSbom(input);
  assert.match(sbom.components[1].purl,/pkg:deb\/debian\/libcurl4@8.1-3%2Bdeb12u1\?.*epoch=1/);
  assert.ok(sbom.components[1].properties.some(item=>item.name.endsWith('SrcName') && item.value==='curl'));
  assert.ok(sbom.components[1].properties.some(item=>item.name.endsWith('SrcEpoch') && item.value==='1'));
  const evidence=gzipSync(JSON.stringify(input)).toString('base64');
  assert.equal(f.api('runner/poll',{trivy:{action:'evidence',id,evidence}},linux).accepted,true);
  const restarted=scheduler(f.db,f.time,{centralTrivy:true});
  const pending=restarted.nextTrivy();
  assert.deepEqual(JSON.parse(pending.payload),input);
  restarted.saveTrivy(pending.host,pending.id,{status:'completed',total:0,findings:[],source:'central',packages:1});
  assert.equal(restarted.nextTrivy(),undefined);
  assert.equal(f.api('schedule/vulnerabilities',null,null,{host:'linux'}).report.source,'central');
});

test('Trivy scans can be cancelled and retried after agent or scanner interruptions',t=>{
  const f=setup(t,{centralTrivy:true});
  const data=JSON.parse(f.db.prepare('SELECT payload FROM rollout_workspace').get().payload);
  data.hosts.push({id:'linux',name:'Lab Linux',os:'Linux',site:'QA',group:'QA',env:'Test'});
  f.db.prepare('UPDATE rollout_workspace SET payload=?').run(JSON.stringify(data));
  const linux=f.register('linux','linux');
  const inventory={system:{},updateState:'ok',repoState:'ok',updates:[],repos:[]};
  const poll=body=>f.api('runner/poll',body,linux);
  const details=()=>f.api('schedule/vulnerabilities',null,null,{host:'linux'});
  poll({inventory,trivyEvidence:true});
  f.api('schedule/vulnerabilities',{host:'linux',action:'scan'});
  poll({trivyEvidence:true});
  const first=poll({trivy:{action:'claim'}}).id;
  assert.ok(first);
  assert.equal(details().hosts.find(host=>host.id==='linux').running,true);

  f.api('schedule/vulnerabilities',{host:'linux',action:'cancel'});
  assert.equal(details().hosts.find(host=>host.id==='linux').queued,false);
  assert.equal(details().hosts.find(host=>host.id==='linux').running,false);
  assert.throws(()=>poll({trivy:{action:'evidence',id:first,evidence:'bad'}}),/expired/);

  f.api('schedule/vulnerabilities',{host:'linux',action:'retry'});
  assert.equal(details().hosts.find(host=>host.id==='linux').queued,true);
  poll({trivyEvidence:true});
  const second=poll({trivy:{action:'claim'}}).id;
  assert.ok(second);
  assert.notEqual(second,first);
  f.schedule.saveTrivy('linux',second,{status:'failed',total:0,findings:[],source:'central',reason:'temporary failure'});
  assert.equal(details().hosts.find(host=>host.id==='linux').status,'failed');
  assert.equal(details().hosts.find(host=>host.id==='linux').queued,false);

  f.api('schedule/vulnerabilities',{host:'linux',action:'retry'});
  assert.equal(details().hosts.find(host=>host.id==='linux').queued,true);
  assert.equal(details().report.status,'failed');
});

test('a verification scan can run while maintenance awaits review without unblocking installs',t=>{
  const f=setup(t,{centralTrivy:true});
  const data=JSON.parse(f.db.prepare('SELECT payload FROM rollout_workspace').get().payload);
  data.hosts.push({id:'linux',name:'Lab Linux',os:'Linux',site:'QA',group:'QA',env:'Test'});
  f.db.prepare('UPDATE rollout_workspace SET payload=?').run(JSON.stringify(data));
  const linux=f.register('linux','linux');
  const poll=body=>f.api('runner/poll',body,linux);
  poll({inventory:{system:{},updateState:'ok',repoState:'ok',updates:[],repos:[]},trivyEvidence:true});
  f.plan('linux',['linux']);
  f.advance(minute);
  const job=poll({reserveJob:true});
  assert.ok(job.job);
  assert.equal(f.api('runner/poll',{claim:{id:job.job.id,reservation:job.job.reservation}},linux).accepted,true);
  f.api('runner/report',{id:job.job.id,state:'unknown',message:'The interrupted update needs verification.'},linux);

  f.api('schedule/vulnerabilities',{host:'linux',action:'scan'});
  f.advance(minute);
  const scanOffer=poll({trivyEvidence:true,inventory:{system:{},updateState:'ok',repoState:'ok',updates:[],repos:[]}});
  assert.equal(scanOffer.trivyDue,true);
  assert.equal(scanOffer.job,null);
  const scan=poll({trivy:{action:'claim'}});
  assert.ok(scan.id);
  assert.equal(f.poll(linux),null,'unknown maintenance must still prevent a second package operation');

  f.api('schedule/release',{id:job.job.id,host:'linux',state:'unknown',confirmed:true});
  assert.deepEqual(f.api('runner/report',{id:job.job.id,state:'failed',message:'Late retry after operator release.'},linux),
    {ok:true,stale:true});
  assert.equal(f.results(job.job.id)[0].state,'action');
});

test('a Go agent with a damaged journal reports the interrupted job and requests fresh inventory',t=>{
  const f=setup(t,{centralTrivy:true});
  const data=JSON.parse(f.db.prepare('SELECT payload FROM rollout_workspace').get().payload);
  data.hosts.push({id:'linux',name:'Lab Linux',os:'Linux',site:'QA',group:'QA',env:'Test'});
  f.db.prepare('UPDATE rollout_workspace SET payload=?').run(JSON.stringify(data));
  const linux=f.register('linux','linux'), inventory={system:{},updateState:'ok',repoState:'ok',updates:[],repos:[]};
  f.api('runner/poll',{agentRuntime:'go',agentVersion:'2.2.0',inventory,trivyEvidence:true},linux);
  f.plan('linux',['linux']);
  f.advance(minute);
  const job=f.api('runner/poll',{agentRuntime:'go',agentVersion:'2.2.0',reserveJob:true},linux).job;
  assert.ok(job);
  assert.equal(f.api('runner/poll',{claim:{id:job.id,reservation:job.reservation}},linux).accepted,true);
  f.api('schedule/vulnerabilities',{host:'linux',action:'scan'});

  const recovery=f.api('runner/poll',{agentRuntime:'go',agentVersion:'2.2.0',trivyEvidence:true,
    agentRecovery:{journalInvalid:true}},linux);
  assert.equal(recovery.inventoryDue,true);
  assert.equal(f.results(job.id)[0].state,'unknown');
  const refreshed=f.api('runner/poll',{agentRuntime:'go',agentVersion:'2.2.0',trivyEvidence:true,inventory},linux);
  assert.equal(refreshed.inventoryAccepted,true);
  assert.equal(refreshed.trivyDue,true);
  assert.ok(f.api('runner/poll',{trivy:{action:'claim'}},linux).id);
  assert.equal(f.poll(linux),null,'unknown operation remains blocked from retry until verified');
});

test('an unconfirmed job queues a fresh status scan and cannot be released on stale evidence',t=>{
  const f=setup(t);
  const data=JSON.parse(f.db.prepare('SELECT payload FROM rollout_workspace').get().payload);
  data.hosts.push({id:'linux',name:'Lab Linux',os:'Linux',site:'QA',group:'QA',env:'Test'});
  f.db.prepare('UPDATE rollout_workspace SET payload=?').run(JSON.stringify(data));
  const linux=f.register('linux','linux'),inventory={system:{},updateState:'ok',repoState:'ok',updates:[],repos:[]};
  f.api('runner/poll',{agentRuntime:'go',agentVersion:'2.2.0',inventory},linux);
  f.plan('linux',['linux']);f.advance(minute);
  const job=f.api('runner/poll',{agentRuntime:'go',agentVersion:'2.2.0',reserveJob:true},linux).job;
  f.api('runner/poll',{claim:{id:job.id,reservation:job.reservation}},linux);
  f.api('runner/report',{id:job.id,state:'unknown',message:'Agent restarted during installation.'},linux);
  assert.ok(f.db.prepare('SELECT scan_requested FROM runner_inventory WHERE host=? AND channel=?').get('linux','linux').scan_requested);
  assert.throws(()=>f.api('schedule/release',{id:job.id,host:'linux',state:'unknown',confirmed:true}),/fresh, complete inventory/);
  const status=f.api('schedule/rollout').statuses.find(row=>row.host==='linux');
  assert.equal(status.state,'Verification pending');
  assert.equal(status.nextAction,'Wait for agent contact');

  f.advance(minute);
  f.api('runner/poll',{agentRuntime:'go',agentVersion:'2.2.0',inventory},linux);
  const refreshed=f.api('schedule/rollout').statuses.find(row=>row.host==='linux');
  assert.equal(refreshed.state,'Verification pending');
  assert.equal(refreshed.nextAction,'Review inventory and confirm the host is idle before release');
  f.advance(minute);
  f.api('runner/poll',{inventoryFailure:'The next scan failed.'},linux);
  assert.equal(f.api('schedule/result',null,null,{id:job.id}).rows[0].verification,'failed');
  assert.throws(()=>f.api('schedule/release',{id:job.id,host:'linux',state:'unknown',confirmed:true}),/fresh, complete inventory/);
  f.advance(minute);
  f.api('runner/poll',{inventory},linux);
  assert.deepEqual(f.api('schedule/release',{id:job.id,host:'linux',state:'unknown',confirmed:true}),{ok:true});
});

test('central scan cannot report success when the scanner reads fewer packages',async t=>{
  const folder=mkdtempSync(join(tmpdir(),'patchplan-test-scanner-'));
  t.after(()=>rmSync(folder,{recursive:true,force:true}));
  const executable=join(folder,'trivy'), publicCA=join(folder,'public.pem');
  writeFileSync(publicCA,rootCertificates[0]);
  writeFileSync(executable,`#!/bin/sh
printf '%s' '{"Results":[{"Class":"os-pkgs","Packages":[{"Name":"curl"}]}]}'
`,{mode:0o700});
  const result=await scanPackageEvidence({distro:'ubuntu',release:'24.04',arch:'amd64',state:'complete',
    packages:[['curl','1','amd64','curl','1','',''],['bash','2','amd64','bash','2','','']]},executable,folder,{publicCA});
  assert.equal(result.status,'partial');
  assert.equal(result.packages,2);
});

test('central Trivy classifies findings from the installed kernel and other package scopes',async t=>{
  const folder=mkdtempSync(join(tmpdir(),'patchplan-test-scopes-'));
  t.after(()=>rmSync(folder,{recursive:true,force:true}));
  const executable=join(folder,'trivy'), publicCA=join(folder,'public.pem');
  writeFileSync(publicCA,rootCertificates[0]);
  const names=['linux-image-6.8.0-155-generic','linux-modules-6.8.0-151-generic','linux-headers-6.8.0-155','curl'];
  const packages=names.map(name=>[name,'1','amd64',name,'1','','']);
  const rows=names.map((name,i)=>({PkgName:name,InstalledVersion:i===0?'0:1':'1',VulnerabilityID:'CVE-2026-'+i,Severity:'HIGH'}));
  packages.push(['curl','2','amd64','curl','2','','']);
  rows.push({...rows[0],InstalledVersion:'1',Severity:'CRITICAL',FixedVersion:'2'},
    {...rows[3],InstalledVersion:'2',VulnerabilityID:rows[0].VulnerabilityID},
    {...rows[3],VulnerabilityID:rows[0].VulnerabilityID});
  const report={Results:[{Class:'os-pkgs',PackageCount:packages.length,Vulnerabilities:rows}]};
  writeFileSync(executable,`#!/bin/sh
printf '%s' '${JSON.stringify(report)}'
`,{mode:0o700});
  const result=await scanPackageEvidence({distro:'ubuntu',release:'24.04',arch:'amd64',state:'complete',
    runningKernel:'6.8.0-155-generic',packages},executable,folder,{publicCA});
  assert.equal(result.runningKernelMatched,true);
  assert.deepEqual(result.findings.map(row=>row.scope),['running','other-kernel','build','other','other','other']);
  assert.equal(result.total,6);
  assert.equal(result.uniqueCves,4);
  assert.equal(result.findings[0].severity,'CRITICAL');
  assert.equal(result.findings[0].fixed,'2');
  assert.equal(result.scopeCounts.other,2);
});

test('Trivy uses the data cache for temporary downloads and reports sanitized storage errors',async t=>{
  const folder=mkdtempSync(join(tmpdir(),'patchplan-test-scanner-'));
  t.after(()=>rmSync(folder,{recursive:true,force:true}));
  const executable=join(folder,'trivy'), publicCA=join(folder,'public.pem');
  writeFileSync(publicCA,rootCertificates[0]);
  writeFileSync(executable,`#!/bin/sh
[ "$TMPDIR" = "$PWD" ] || exit 99
case "$TMPDIR" in "$3"/work-*) ;; *) exit 98 ;; esac
printf '%s' 'failed to download: no space left on device (private registry metadata)' >&2
exit 1
`,{mode:0o700});
  const result=await scanPackageEvidence({distro:'ubuntu',release:'24.04',arch:'amd64',state:'complete',
    packages:[['curl','1','amd64','curl','1','','']]},executable,folder,{publicCA});
  assert.equal(result.status,'failed');
  assert.match(result.reason,/ran out of space/);
  assert.doesNotMatch(result.reason,/private/);
});

test('Trivy uses its public CA bundle plus a configured proxy CA and rejects malformed PEM',async t=>{
  const folder=mkdtempSync(join(tmpdir(),'patchplan-test-scanner-'));
  t.after(()=>rmSync(folder,{recursive:true,force:true}));
  const executable=join(folder,'trivy'), publicCA=join(folder,'public.pem'), extraCA=join(folder,'extra.pem');
  writeFileSync(publicCA,rootCertificates[0]);
  writeFileSync(extraCA,rootCertificates[1]);
  writeFileSync(executable,`#!/bin/sh
[ "$(grep -c -- 'BEGIN CERTIFICATE' "$SSL_CERT_FILE")" -eq 2 ] || exit 1
[ "$SSL_CERT_FILE" = "$TMPDIR/registry-ca.pem" ] || exit 2
printf '%s' '{"Results":[{"Class":"os-pkgs","Packages":[{"Name":"curl"}]}]}'
`,{mode:0o700});
  const evidence={distro:'ubuntu',release:'24.04',arch:'amd64',state:'complete',
    packages:[['curl','1','amd64','curl','1','','']]};
  assert.equal((await scanPackageEvidence(evidence,executable,folder,{publicCA,extraCA})).status,'completed');
  writeFileSync(extraCA,'invalid');
  const failure=await scanPackageEvidence(evidence,executable,folder,{publicCA,extraCA});
  assert.equal(failure.status,'failed');
  assert.match(failure.reason,/extra Trivy CA file/);
});

test('scheduled Trivy scans enforce Linux scope, concurrency and central completion',t=>{
  const f=setup(t,{centralTrivy:true});
  assert.throws(()=>f.plan('trivy'),/operating system/);
  f.db.exec("UPDATE rollout_workspace SET payload=json_set(payload,'$.hosts[0].os','Linux','$.hosts[1].os','Linux')");
  const tokens=['one','two'].map(host=>f.register(host,'linux'));
  const inventory={system:{},updateState:'ok',repoState:'ok',updates:[],repos:[]};
  const scanPoll=token=>f.api('runner/poll',{inventory,trivyEvidence:true},token);
  const claim=token=>f.api('runner/poll',{trivy:{action:'claim'}},token).id;
  const plan=f.plan('trivy',['one','two']);
  assert.equal(scanPoll(tokens[0]).trivyDue,undefined);
  f.advance(minute);
  for (const token of tokens) assert.equal(scanPoll(token).trivyMode,'central');
  const first=claim(tokens[0]);
  assert.ok(first);
  assert.equal(claim(tokens[1]),null);
  const restarted=scheduler(f.db,f.time,{centralTrivy:true});
  restarted.saveTrivy('one',first,{status:'completed',total:1,findings:[
    {id:'DEMO',package:'sample',installed:'1',severity:'HIGH'}],source:'central'});
  const second=claim(tokens[1]);
  assert.ok(second);
  f.advance(11*minute);
  restarted.tick();
  const run=f.db.prepare('SELECT id FROM schedule_run WHERE plan_id=?').get(plan);
  assert.deepEqual(f.results(run.id).map(r=>r.state),['scanned','failed']);
});

test('partial Windows coverage can have offers and host installs are atomic and retryable',t=>{
  const f=setup(t), token=f.register('one','windows-update'), winget=f.register('one','winget');
  const snapshot={system:{},updateState:'ok',repoState:'ok',repos:[],updates:[{id:'KB123456',candidate:'2'}]};
  f.poll(token,{inventory:snapshot});
  const overview=f.api('schedule/overview');
  assert.equal(overview.stats.pending,1);
  assert.equal(overview.stats.incomplete,2);
  assert.equal(f.api('schedule/inventory').coverage.one.complete,false);
  const body={host:'one',channels:['windows-update','winget'],confirmed:true,requestId:'host-update-request-1'};
  assert.throws(()=>f.api('schedule/install-all',body),/channel changed/);
  assert.equal(f.db.prepare('SELECT count(*) n FROM schedule_plan').get().n,0);
  f.poll(winget,{inventory:{...snapshot,updates:[{id:'Example.App'}]}});
  const result=f.api('schedule/install-all',body);
  assert.equal(result.ids.length,2);
  assert.deepEqual(f.api('schedule/install-all',body),result);
});

test('pilot rollout waits for a new complete channel report and pauses on failure',t=>{
  for (const fail of [true,false]) {
    const f=setup(t), pilot=f.register('one','windows-update'), production=f.register('two','windows-update');
    f.inventory(pilot); f.inventory(production);
    const payload={name:'Pilot rollout',action:'windows-update',targets:['one','two'],pilots:['one'],window:60,parallel:2,
      wall:wallTime(f.time()+minute),repeat:'daily',scope:'selected',all:true};
    f.api('schedule/plans',payload);
    f.advance(minute);
    assert.equal(f.poll(production),null);
    const job=f.poll(pilot);
    assert.ok(job && f.claim(pilot,job));
    f.api('runner/report',{id:job.id,state:fail?'failed':'installed',message:'Test outcome'},pilot);
    assert.equal(f.poll(production),null);
    f.advance(minute);
    f.poll(pilot,{inventory:{system:{},repos:[],updateState:'ok',repoState:'ok',total:0,updates:[]}});
    assert.equal(Boolean(f.poll(production)),!fail);
    assert.equal(f.api('schedule').runs[0].gateState,fail?'paused':'released');
    if (fail) assert.equal(f.api('schedule').plans[0].next_due,null);
  }
});

test('dynamic group membership is resolved at execution and run history keeps the original targets',t=>{
  const f=setup(t), plan=f.api('schedule/plans',{name:'Dynamic',action:'winget',group:'QA',site:'QA',env:'Test',
    dynamic:true,scope:'group',window:30,parallel:1,wall:wallTime(f.time()+minute),repeat:'daily',all:true});
  const workspace=JSON.parse(f.db.prepare('SELECT payload FROM rollout_workspace').get().payload);
  workspace.hosts[0].group='Pilot';
  const save=()=>f.db.prepare('UPDATE rollout_workspace SET payload=?').run(JSON.stringify(workspace));
  save();
  assert.deepEqual(f.api('schedule/targets',null,null,{id:plan.id}).targets.map(h=>h.id),['two']);
  f.advance(minute);
  const run=f.api('schedule').runs[0];
  workspace.hosts[0].group='QA'; save();
  assert.deepEqual(f.results(run.id).map(h=>h.host),['two']);
});

test('offers survive partial inventories and exceptions require capable agents',t=>{
  const f=setup(t), token=f.register('one','winget');
  const scan=(updates,updateState)=>f.poll(token,{inventory:{system:{},repos:[],repoState:'ok',updates,updateState}});
  scan([{id:'Example.App',candidate:'2'}],'ok');
  f.advance(minute);
  scan([],'partial');
  assert.equal(f.db.prepare('SELECT resolved FROM offer_history').get().resolved,null);
  scan([],'ok');
  assert.equal(f.db.prepare('SELECT resolved FROM offer_history').get().resolved,f.time());
  f.api('schedule/exceptions',{channel:'winget',package:'Example.App',group:'QA',reason:'Pilot regression',expires:f.time()+60*minute});
  f.plan('winget');f.advance(minute);
  assert.equal(f.poll(token),null);
  scan([],'ok');
  f.plan('winget');f.advance(minute);
  assert.deepEqual(f.poll(token,{reserveJob:true,packageExceptions:true}).excluded,['Example.App']);
});

test('existing Trivy intervals migrate once and retain their next due time',t=>{
  const f=setup(t);
  const workspace=JSON.parse(f.db.prepare('SELECT payload FROM rollout_workspace').get().payload);
  workspace.hosts[0].os='Linux';
  f.db.prepare('UPDATE rollout_workspace SET payload=?').run(JSON.stringify(workspace));
  f.db.prepare('INSERT INTO trivy_scan(host,interval,next_due) VALUES(?,?,?)').run('one',168,f.time()+minute);
  for (let i=0;i<2;i++) scheduler(f.db,f.time);
  const plans=f.api('schedule').plans;
  assert.equal(plans.length,1);
  assert.equal(plans[0].repeat,'weekly');
  assert.equal(plans[0].next_due,f.time()+minute);
  assert.equal(f.db.prepare('SELECT interval FROM trivy_scan').get().interval,0);
});

test('host start delay applies to every scheduled rollout',t=>{
  const f=setup(t), one=f.register('one','windows-update'), two=f.register('two','windows-update');
  f.inventory(one); f.inventory(two);
  f.api('schedule/plans',{name:'Staggered patch',action:'windows-update',targets:['one','two'],window:60,
    parallel:2,hostDelay:10,wall:wallTime(f.time()+minute),repeat:'once',scope:'selected',all:true});
  f.advance(minute);
  const first=f.poll(one);
  assert.ok(first);
  assert.equal(f.poll(two),null);
  assert.equal(f.claim(one,first),true);
  assert.equal(f.poll(two),null);
  f.advance(10*minute);
  assert.ok(f.poll(two));
});

test('Windows Update agent can submit central evidence for a manually queued Windows scan', t=>{
  const f=setup(t,{centralTrivy:true});
  const update=f.register('one','windows-update'), winget=f.register('one','winget');
  f.inventory(update);
  f.api('runner/poll',{trivyEvidence:true},update);
  f.api('schedule/vulnerabilities',{host:'one',action:'scan'});
  assert.throws(()=>f.api('runner/poll',{trivy:{action:'claim'}},winget));
  const {id}=f.api('runner/poll',{trivy:{action:'claim'}},update);
  assert.ok(id);
  const evidence={platform:'windows',product:'Professional',build:'26100.25',apps:[]};
  f.api('runner/poll',{trivy:{action:'evidence',id,evidence}},update);
  assert.deepEqual(JSON.parse(f.schedule.nextTrivy().payload),evidence);
  f.schedule.saveTrivy('one',id,{platform:'windows',source:'central',status:'partial',total:0,uniqueCves:0,findings:[],
    scopeCounts:{'windows-os':0,'third-party':0}});
  const report=f.api('schedule/vulnerabilities',null,null,{host:'one'}).report;
  assert.equal(report.platform,'windows');
  assert.deepEqual(report.applications,[]);
  assert.equal(report.scopeCounts,undefined);
});

test('a Windows readiness probe cannot claim maintenance or publish a new agent version', t=>{
  const f=setup(t,{agentRelease:'2.0.101'});
  const token=f.register('one','windows-update');
  const request={windowsRuntimeProbe:true,agentVersion:'2.2.0',reserveJob:true};
  const probe=(secure,credential=token)=>f.schedule.api('/api/runner/poll','POST',request,'Bearer '+credential,
    new URLSearchParams(),f.devices.get(credential),secure);
  f.plan('reboot');
  f.advance(minute);
  assert.throws(()=>probe(false),/over HTTPS/);
  assert.throws(()=>probe(true,'a'.repeat(64)),/Invalid agent credentials/);
  assert.deepEqual(probe(true),{ok:true});
  const runner=f.db.prepare('SELECT agent_version FROM schedule_runner WHERE host=?').get('one');
  assert.notEqual(runner.agent_version,'2.0.101');
  assert.equal(f.poll(token).action,'reboot');
});

test('Windows inventory endpoints omit obsolete vulnerability findings',t=>{
  const f=setup(t,{centralTrivy:true}), token=f.register('one','windows-update');
  f.inventory(token);
  f.api('runner/poll',{trivyEvidence:true},token);
  f.api('schedule/vulnerabilities',{host:'one',action:'scan'});
  const {id}=f.api('runner/poll',{trivy:{action:'claim'}},token);
  const evidence={platform:'windows',product:'Professional',build:'26100.25',apps:[]};
  f.api('runner/poll',{trivy:{action:'evidence',id,evidence}},token);
  assert.equal(f.schedule.nextTrivy('linux'),undefined);
  assert.equal(f.schedule.nextTrivy('windows').id,id);
  const findings=Array.from({length:1501},(_,i)=>({id:'CVE-2000-'+(10000+i),package:'Windows',
    installed:'26100.25',scope:'windows-os'}));
  f.schedule.saveTrivy('one',id,{platform:'windows',source:'central',status:'partial',total:findings.length,
    findings,queueWaitMs:2000,scanDurationMs:500});
  const preview=f.api('schedule/vulnerabilities',null,null,{host:'one'}).report;
  assert.equal(preview.findings,undefined);
  const full=f.api('schedule/vulnerabilities',null,null,{host:'one',full:'1'}).report;
  assert.deepEqual(full,preview);
});

test('blocked Windows journals report contact without claiming or releasing maintenance', t=>{
  const f=setup(t), token=f.register('one','windows-update');
  f.inventory(token);
  f.plan('reboot');
  f.advance(minute);
  assert.deepEqual(f.api('runner/poll',{windowsJournalBlocked:'conflict',reserveJob:true},token),{ok:true});
  const runner=f.db.prepare('SELECT last_seen FROM schedule_runner WHERE host=? AND channel=?').get('one','windows-update');
  assert.equal(runner.last_seen,f.time());
  const job=f.poll(token);
  assert.ok(job);
  assert.equal(f.claim(token,job),true);
  assert.deepEqual(f.api('runner/poll',{windowsJournalBlocked:'unreadable'},token),{ok:true});
  assert.equal(f.results(job.id)[0].state,'running');
});

test('package inventory filters Linux packages and offers without exposing host-local Windows software',t=>{
  const f=setup(t);
  f.db.exec(`UPDATE rollout_workspace SET payload=json_set(payload,'$.hosts[0].os','Linux')`);
  const token=f.register('one','linux');
  f.inventory(token,{system:{os:'Ubuntu 24.04'},repoState:'ok',updateState:'ok',repos:[],
    updates:[{name:'curl (amd64)',id:'curl',current:'1',candidate:'2',security:true}],
    installedPackages:{state:'ok',rows:[{name:'curl:amd64',installed:'1',latest:'2',comparison:'different'},
      {name:'bash',installed:'5',latest:'5',comparison:'current'}]}});
  const report={platform:'windows',status:'completed',applications:[{name:'Editor',publisher:'Vendor',installed:'4'}],
    localApplications:[{name:'Secret',scope:'user',installed:'8'}]};
  f.db.prepare('INSERT INTO trivy_scan(host,received,result) VALUES(?,?,?)').run('two',20,JSON.stringify(report));
  const rows=params=>f.api('schedule/package-inventory',null,null,params).rows;
  assert.equal(rows({}).length,3);
  assert.deepEqual(rows({security:'1',distribution:'Ubuntu',site:'QA',q:'CURL'}).map(r=>[r.name,r.state,r.latest]),[['curl:amd64','offered','2']]);
  assert.equal(rows({os:'Windows',q:'Vendor'}).length,1);
  assert.equal(rows({scope:'user'}).length,0);
  assert.equal(rows({host:'two',scope:'user'}).length,0);
  assert.equal(rows({identity:'bash',scope:'linux'})[0].installed,'5');
});

test('incomplete package evidence cannot produce a clear inventory',async ()=>{
  const {normalizeInventory}=await import('../inventory.mjs');
  const raw={system:{},updateState:'ok',repoState:'ok',repos:[],updates:[{}],
    installedPackages:{state:'ok',rows:[{}]},repoPackages:{state:'ok',rows:[null]}};
  const scan=normalizeInventory(raw);
  assert.equal(scan.truncated,true);
  assert.equal(scan.updateState,'partial');
  assert.equal(scan.installedPackages.state,'partial');
  assert.equal(scan.repoPackages.state,'partial');
});

test('package inventory keeps team and system filters, groups KBs and flags missing evidence',t=>{
  const f=setup(t);
  f.db.exec(`UPDATE rollout_workspace SET payload=json_set(payload,'$.hosts[0].team','Ops','$.hosts[0].system','ERP')`);
  const token=f.register('one','windows-update');
  const get=params=>f.api('schedule/package-inventory',null,null,params);
  assert.equal(get({team:'Ops',scope:'windows-update'}).incomplete,1);
  f.inventory(token,{system:{},repoState:'ok',updateState:'ok',repos:[],updates:[],
    installedPackages:{state:'ok',rows:[{name:'Fix',installed:'KB123456, KB234567'},{name:'Duplicate',installed:'KB123456'}]}});
  assert.equal(get({team:'Ops',system:'ERP',q:'kb123456'}).total,1);
  assert.equal(get({team:'Ops',system:'Other'}).total,0);
  assert.equal(get({scope:'windows-update',host:'one'}).total,2);
  assert.equal(get({scope:'windows-update',host:'one'}).incomplete,0);
  f.advance(13*60*minute);
  assert.equal(get({scope:'windows-update',host:'one'}).incomplete,1);
});

import {snapshot,restore,service} from '../backup.mjs';
import {windowOpen} from '../operations.mjs';
test('maintenance and team policy are checked again at confirmation',t=>{
  const f=setup(t), token=f.register('one','windows-update'),o=f.schedule.ops;
  f.plan('reboot');f.advance(minute);
  const job=f.poll(token);
  const rule={key:'group',value:'QA',days:[0],start:'22:00',end:'02:00'};
  o.save({...o.settings(),windows:[rule]});
  assert.equal(f.claim(token,job),false);
  assert.equal(o.health()[0].window,false);
  assert.equal(windowOpen({group:'QA'},[rule],Date.parse('2026-12-06T23:10:00Z')),true);
  o.save({...o.settings(),restrict:true,teams:[{user:'sam',team:'QA'}]});
  assert.throws(()=>o.authorize({role:'operator',id:'sam'},'/api/schedule/plans',{scope:'selected',targets:['one']}),/Team access/);
  assert.throws(()=>o.save({...o.settings(),revision:0}),/Reload/);
});
test('partial inventories never remove packages and complete versions are compared',t=>{
  const f=setup(t),o=f.schedule.ops,token=f.register('one','windows-update');
  const scan=(rows,total)=>f.inventory(token,{system:{},updateState:'ok',repoState:'ok',updates:[],repos:[],installedPackages:{state:'ok',rows,total}});
  scan([{name:'Fix',installed:'KB1234567'}],1);
  scan([],1);
  assert.equal(o.history('one','').length,0);
  assert.equal(o.health().find(h=>h.id==='one').coverage,'partial');
  scan([],0);
  assert.equal(o.history('one','')[0].before,'KB1234567');
});
test('only a new boot with a complete update scan recovers interrupted reboot',t=>{
  const f=setup(t),token=f.register('one','windows-update');
  f.plan('reboot');f.advance(minute);
  const job=f.poll(token);
  assert.ok(f.claim(token,job));
  f.advance(90*minute);
  f.db.prepare("UPDATE schedule_result SET state='unknown',finished=? WHERE run_id=?").run(f.time()-minute,job.id);
  const scan=(boot,updateState)=>f.inventory(token,{system:{boot},updateState,repoState:'ok',updates:[],repos:[]});
  scan(f.time()-100*minute,'ok');
  scan(f.time()-2*minute,'partial');
  assert.equal(f.results(job.id)[0].state,'unknown');
  scan(f.time()-2*minute,'ok');
  assert.equal(f.results(job.id)[0].state,'verified');
});
test('verified snapshot retention and restore to a separate paused database',async t=>{
  const f=setup(t),root=mkdtempSync(join(tmpdir(),'backup-'));
  t.after(()=>rmSync(root,{recursive:true,force:true}));
  f.db.exec(readFileSync(new URL('../drizzle/0005_reports.sql',import.meta.url),'utf8'));
  f.plan('reboot');
  const old=await snapshot(f.db,root,1),file=await snapshot(f.db,root,1);
  await assert.rejects(restore(root,old));
  const copy=new DatabaseSync(await restore(root,file));
  assert.equal(copy.prepare('SELECT cancelled FROM schedule_plan').get().cancelled,1);
  copy.close();
  assert.equal(f.db.prepare('SELECT cancelled FROM schedule_plan').get().cancelled,0);
  await assert.rejects(restore(root,file));
});
test('operations notifications are deduplicated after acceptance',async t=>{
  const f=setup(t),o=f.schedule.ops;
  o.save({...o.settings(),alerts:'ops@example.com'});
  const calls=[];
  const s={ops:{settings:o.settings,health:()=>[{id:'a',name:'a',channel:'linux',contact:'Offline',job:'failed',jobTime:1}]},rebootRequiredHosts:()=>['a']};
  for(let i=0;i<2;i++){
    const task=service(f.db,'',s,{notify:async(to,text)=>calls.push(text)});
    task.tick();await task.stop();
  }
  assert.equal(calls.length,1);
  assert.match(calls[0],/Offline.*\n.*failed.*\n.*Restart required/);
});

test('team reassignment prevents dispatch for an operator plan',t=>{
  const f=setup(t),o=f.schedule.ops,token=f.register('one','windows-update');
  const move=team=>f.db.prepare("UPDATE rollout_workspace SET payload=json_set(payload,'$.hosts[0].team',?)").run(team);
  move('Alpha');
  o.save({...o.settings(),restrict:true,teams:[{user:'sam',team:'Alpha'}]});
  const create=targets=>f.schedule.api('/api/schedule/plans','POST',{name:'Restart',action:'reboot',confirmReboot:true,
    wall:wallTime(f.time()+minute),repeat:'once',window:60,parallel:1,scope:'selected',targets},null,null,'',true,{role:'operator',id:'sam'});
  assert.throws(()=>create(['one','two']),/Team access/);
  create(['one']);
  move('Beta');f.advance(minute);
  assert.equal(f.poll(token),null);
  move('Alpha');
  assert.ok(f.poll(token));
});
test('inventory cache invalidates when a different KB replaces the previous one',t=>{
  const f=setup(t),token=f.register('one','windows-update');
  const scan=installed=>f.inventory(token,{system:{},updateState:'ok',repoState:'ok',updates:[],repos:[],
    installedPackages:{state:'ok',rows:[{name:'Update',installed}]}});
  const list=()=>f.api('schedule/package-inventory',null,null,{scope:'windows-update'}).rows;
  scan('KB1234567');
  assert.equal(list()[0].installed,'KB1234567');
  assert.equal(list()[0].installed,'KB1234567');
  scan('KB1234568');
  assert.equal(list()[0].installed,'KB1234568');
});
test('an interrupted KB job requires exact installed evidence and a later boot',t=>{
  const f=setup(t),token=f.register('one','windows-update');
  const scan=installed=>f.inventory(token,{system:{boot:f.time()-minute*2},updateState:'ok',repoState:'ok',updates:[],repos:[],
    installedPackages:{state:'ok',rows:[{name:'Update',installed}]}});
  f.api('schedule/plans',{name:'Update',action:'windows-update',scope:'selected',targets:['one'],packages:'KB1234567',
    wall:wallTime(f.time()+minute),repeat:'once',window:60,parallel:1});
  scan('KB1234566');f.advance(minute);
  const job=f.poll(token);
  assert.ok(f.claim(token,job));
  f.advance(90*minute);
  f.db.prepare("UPDATE schedule_result SET state='unknown',finished=? WHERE run_id=?").run(f.time()-minute,job.id);
  scan('KB1234566');
  assert.equal(f.results(job.id)[0].state,'unknown');
  scan('KB1234567');
  assert.equal(f.results(job.id)[0].state,'noop');
});

test('team and system restrict patch results, targets and schedule inventory',t=>{
  const f=setup(t);
  f.db.exec("UPDATE rollout_workspace SET payload=json_set(payload,'$.hosts[0].team','Ops','$.hosts[0].system','ERP','$.hosts[1].team','Dev','$.hosts[1].system','Web')");
  for(const name of ['one','two']){
    const token=f.register(name,'winget');
    f.inventory(token,{system:{},updateState:'ok',repoState:'ok',repos:[],updates:[{id:'Vendor.App',candidate:'2'}]});
  }
  const params={channel:'winget',package:'Vendor.App',team:'Ops',system:'ERP'};
  const list=p=>f.api('schedule/patches',null,null,p);
  assert.equal(list(params).rows[0].host_count,1);
  assert.equal(list({...params,system:'Web'}).total,0);
  assert.deepEqual(f.api('schedule/patches/hosts',null,null,params).hosts.map(h=>h.host),['one']);
  f.plan('reboot',['one']);
  const result=f.api('schedule');
  assert.equal(result.inventory[0].team,'Ops');
  assert.deepEqual(result.plans[0].targetIds,['one']);
});
test('policy interval and deadline list reflect fresh and resolved evidence',t=>{
  const f=setup(t),o=f.schedule.ops,token=f.register('one','winget');
  assert.throws(()=>o.save({...o.settings(),interval:0}),/policy/);
  o.save({...o.settings(),interval:2});
  const report={system:{},updateState:'ok',repoState:'ok',repos:[],updates:[{id:'Vendor.App',candidate:'2',security:true}]};
  f.inventory(token,report);
  const due=()=>f.api('runner/poll',{},token).inventoryDue;
  f.advance(119*minute);
  assert.equal(due(),false);
  f.advance(minute);
  assert.equal(due(),true);
  assert.equal(o.overdue().length,0);
  f.advance(7*86400000);
  assert.equal(o.overdue()[0].package,'Vendor.App');
  f.inventory(token,{...report,updates:[]});
  assert.equal(o.overdue().length,0);
});

test('host summary omits package lists and distinguishes limited WinGet coverage',t=>{
  const f=setup(t), token=f.register('one','winget');
  f.inventory(token,{system:{os:'Windows',ips:['192.0.2.1']},repoState:'ok',updateState:'ok',updates:[],repos:[],
    installedPackages:{state:'partial',total:1,rows:[{name:'Sample',installed:'1'}]}});
  const summary=f.api('schedule/host-summary',null,null,{host:'one'});
  assert.equal(summary.channels.find(c=>c.id==='winget').status,'Limited inventory');
  assert.equal(summary.channels.find(c=>c.id==='windows-update').status,'Missing');
  assert.ok(!JSON.stringify(summary).includes('Sample'));
  assert.throws(()=>f.api('schedule/host-summary',null,null,{host:'absent'}));
});
test('schedule host scope filters run membership and result rows by ID',t=>{
  const f=setup(t);
  for(const id of ['one','two'])f.register(id,'windows-update');
  f.plan('reboot',['one','two']);
  f.advance(minute);
  const runs=f.api('schedule',null,null,{host:'one'}).runs;
  assert.equal(runs.length,1);
  assert.equal(f.api('schedule',null,null,{host:'absent'}).runs.length,0);
  const detail=f.api('schedule/result',null,null,{id:runs[0].id,host:'one'});
  assert.deepEqual(detail.rows.map(r=>r.host),['one']);
});

test('regular Windows Update inventories refresh machine applications without WinGet or integrations',t=>{
  const f=setup(t,{centralTrivy:true}), token=f.register('one','windows-update');
  const inventory={system:{os:'Windows 11 Pro'},updateState:'ok',repoState:'ok',updates:[],repos:[],
    installedPackages:{state:'ok',rows:[{name:'Security update',installed:'KB1234567'}],total:1}};
  const poll=body=>f.api('runner/poll',body,token);
  assert.equal(poll({inventory,trivyEvidence:true}).trivyDue,true);
  const {id}=poll({trivy:{action:'claim'}});
  assert.ok(id);
  assert.equal(poll({inventory,trivyEvidence:true}).trivyDue,undefined);
  const evidence={platform:'windows',product:'Professional',build:'26300.10248',apps:[['Test Vendor','Editor','4.1']]};
  poll({trivy:{action:'evidence',id,evidence}});
  f.schedule.saveTrivy('one',id,windowsInventory(JSON.parse(f.schedule.nextTrivy('windows').payload)));
  assert.equal(poll({trivyEvidence:true}).trivyDue,undefined);
  assert.deepEqual(f.schedule.sbomHostIds(new URLSearchParams({host:'one',group:'QA'})),['one']);
  const rows=()=>project(f.db,f.schedule.ops,{hosts:['one'],inventory:true},f.time());
  const bom=sbom(rows(),f.time());
  assert.equal(bom.components.length,3);
  assert.equal(bom.components.find(x=>x.type==='operating-system').version,'26300.10248');
  assert.equal(bom.components.find(x=>x.name==='Editor').publisher,'Test Vendor');
  assert.equal(rows()[0].applicationStatus,'current');
  f.advance(13*60*minute);
  assert.equal(rows()[0].applicationStatus,'stale');
  assert.equal(poll({inventory,trivyEvidence:true}).trivyDue,true);
  assert.equal(rows()[0].inventoryStatus,'current');
  const second=poll({trivy:{action:'claim'}}).id;
  f.schedule.saveTrivy('one',second,windowsInventory({failed:true}));
  assert.equal(rows()[0].applicationStatus,'failed');
  assert.equal(rows()[0].applicationsReceived,f.time()-13*60*minute);
  assert.equal(sbom(rows()).components.length,3);
  assert.equal(poll({inventory,trivyEvidence:false}).trivyDue,undefined);
});
import {windowsInventory} from '../windows-central.mjs';
import {project} from '../integration-export.mjs';
import {sbom} from '../integrations/sbom.mjs';

test('Proxy handling accepts mixed proxy CIDRs only for the immediate peer',()=>{
  const proxy=downloadProxyContext('10.42.8.0/28, 192.0.2.9,2001:db8:42::/64');
  for(const ip of ['10.42.8.0','::ffff:10.42.8.15','192.0.2.9','2001:db8:42::abcd'])
    assert.equal(proxy(ip,'192.0.2.1','https').source,'192.0.2.1');
  for(const ip of ['10.42.8.16','10.42.7.255','2001:db8:42:1::1','bad'])
    assert.equal(proxy(ip,'10.42.8.1','https').error,'proxy_not_trusted');
  assert.equal(proxy('10.42.8.2','192.0.2.1','http').error,'proxy_https_header_invalid');
  assert.equal(downloadProxyContext('::/1')('::ffff:10.42.8.1','192.0.2.1','https').error,'proxy_not_trusted');
  for(const value of ['0.0.0.0/0','::/0','::/129','10.0.0.0/33','10.0.0.1/','10.0.0.1/8/1','::ffff:192.0.2.1/120','bad/8'])
    assert.throws(()=>downloadProxyContext(value),/TRUSTED_PROXIES/);
});

test('permissions are HTTPS-only, scoped to the credential, role and channel, and expire independently',t=>{
 const f=setup(t), token=f.register('one','windows-update'), other=f.register('one','winget');
 const values={account:'SYSTEM',patch:true,bulk:false,reboot:false,update:true,remove:false,tuf:true};
 const send=(permissions,secure=true,key=token)=>f.schedule.api('/api/runner/poll','POST',{agentVersion:'2.2.0',reserveJob:true,permissions},'Bearer '+key,new URLSearchParams(),f.devices.get(key),secure);
 const rows=(role='viewer')=>f.schedule.api('/api/schedule/agents','GET',{},null,new URLSearchParams(),'',true,{id:'tester',role}).runners;
 const status=(role)=>rows(role).find(r=>r.channel==='windows-update').permissions;
 send(values,false);assert.equal(status().state,'unknown');
 send(values);assert.deepEqual(status().values,values);assert.equal(status().canSchedule,false);
 assert.equal(status('admin').admin,true);assert.equal(status('operator').canSchedule,true);
 assert.equal(rows().find(r=>r.channel==='winget').permissions.state,'unknown');
 assert.equal(JSON.stringify(rows()).includes(token),false);
 send({...values,patch:'true'});assert.equal(status().state,'unknown');
 send({...values,extra:'ignored'});assert.equal(status().state,'unknown');
 send(values);f.advance(301000);assert.equal(status().state,'stale');assert.equal(status().values,undefined);
 send(values);f.register('one','windows-update');assert.equal(status().state,'unknown');
 assert.throws(()=>send(values));assert.throws(()=>send(values,true,'0'.repeat(64)));
});

test('permission baseline is external, channel-specific and independent of submitted policy or role',t=>{
 const dir=mkdtempSync(join(tmpdir(),'permission-test-')),path=join(dir,'policy.json');
 const previous=process.env.PATCHPLAN_PERMISSION_BASELINE_FILE;
 try{
  const expected={account:'SYSTEM',patch:true,bulk:false,reboot:false,update:true,remove:false,tuf:true};
  writeFileSync(path,JSON.stringify({'windows-update':expected}));
  process.env.PATCHPLAN_PERMISSION_BASELINE_FILE=path;
  const f=setup(t), token=f.register('one','windows-update');
  const send=permissions=>f.schedule.api('/api/runner/poll','POST',{agentVersion:'2.2.0',reserveJob:true,permissions,expected:permissions,role:'admin',host:'two',channel:'winget'},'Bearer '+token,new URLSearchParams(),f.devices.get(token),true);
  const state=()=>f.api('schedule/agents').runners[0].permissions;
  send(expected);assert.equal(state().state,'match');
  send({...expected,remove:true});assert.equal(state().state,'review');assert.deepEqual(state().differences,['remove']);
  assert.equal(state().expected.remove,false);assert.equal(state().admin,false);
  const restarted=scheduler(f.db,f.time);
  assert.equal(restarted.api('/api/schedule/agents','GET',{},null,new URLSearchParams()).runners[0].permissions.state,'unknown');
  writeFileSync(path,'{"linux":{"patch":true}}');assert.throws(()=>setup(t),/Invalid permission baseline/);
 }finally{
  if(previous===undefined)delete process.env.PATCHPLAN_PERMISSION_BASELINE_FILE;else process.env.PATCHPLAN_PERMISSION_BASELINE_FILE=previous;
  rmSync(dir,{recursive:true,force:true});
 }
});

test('local check accepts only admin hints, never server-selected inputs',t=>{
 const f=setup(t), channel='windows-update',token=f.register('one',channel);
 const post=(body,role='admin')=>f.schedule.api('/api/schedule/agent-check','POST',body,null,new URLSearchParams(),'',true,{role});
 const body={host:'one',channel};
 assert.throws(()=>post(body));
 const poll=()=>f.api('runner/poll',{agentVersion:'2.2.1',localReleaseCheck:true,reserveJob:true},token);
 poll();
 assert.throws(()=>post(body,'operator'));
 for(const key of ['url','route','args','version','command','key'])assert.throws(()=>post({...body,[key]:'test'}));
 assert.equal(post(body).requested,true);
 f.inventory(token);
 assert.equal(poll().checkLocalRelease,true);
 assert.equal(poll().checkLocalRelease,undefined);
});

test('a delayed local check expires without delivering an instruction',t=>{
 const f=setup(t), channel='windows-update',token=f.register('one',channel);
 const poll=()=>f.api('runner/poll',{agentVersion:'2.2.1',localReleaseCheck:true,reserveJob:true},token);
 poll();
 const request=()=>f.schedule.api('/api/schedule/agent-check','POST',{host:'one',channel},null,new URLSearchParams(),'',true,{role:'admin'});
 request();
 assert.equal(poll().checkLocalRelease,undefined);
 f.advance(1441*minute);
 f.inventory(token);
 assert.equal(poll().checkLocalRelease,undefined);
 f.api('runner/poll',{agentVersion:'2.2.1',localReleaseCheck:false,reserveJob:true},token);
 assert.throws(request);
});

test('fresh inventory-only permission rejects maintenance; stale reports do not become local authority',t=>{
 const f=setup(t), token=f.register('one','windows-update');
 const send=()=>f.schedule.api('/api/runner/poll','POST',{agentVersion:'3.0.0',reserveJob:true,agentProfile:'inventory',guardStatus:'LOCAL_POLICY_DENIED',permissions:{account:'SYSTEM',patch:false,bulk:false,reboot:false,update:true,remove:false,tuf:true}},'Bearer '+token,new URLSearchParams(),f.devices.get(token),true);
 send();
 assert.throws(()=>f.plan('reboot'),/policy|permission|allowed|LOCAL_POLICY_DENIED/i);
 f.advance(301000);
 assert.ok(f.plan('reboot'));
 send(); f.advance(minute);assert.equal(send().job,null);
});

test('rotation is blocked while work is running; revocation marks work unconfirmed',t=>{
 const f=setup(t), token=f.register('one','windows-update');
 f.plan('reboot');f.advance(minute);const job=f.poll(token);
 assert.equal(f.claim(token,job),true);
 const code=f.api('schedule/runner',{host:'one',channel:'windows-update'}).token;
 assert.throws(()=>f.api('runner/enroll',{channel:'windows-update'},code),/running or unconfirmed/);
 f.api('schedule/runner',{host:'one',channel:'windows-update',revoke:true});
 assert.equal(f.results(job.id)[0].state,'unknown');
 assert.throws(()=>f.poll(token),/credentials/);
 assert.throws(()=>f.api('runner/enroll',{channel:'windows-update'},code),/expired|used/);
});

test('new host with same name after confirmed local removal receives only new credentials',t=>{
 const f=setup(t), old=f.register('one','windows-update');
 f.api('schedule/host-removal',{host:'one',confirmed:true});
 f.api('schedule/host-removal',{host:'one',action:'confirm-local-removal',channel:'windows-update',confirmed:true});
 const row=f.db.prepare('SELECT revision,payload FROM rollout_workspace WHERE id=1').get();
 const workspace=JSON.parse(row.payload);
 workspace.hosts.push({id:'new-one',name:'one',os:'Windows',site:'QA',group:'QA',env:'Test'});
 f.db.prepare('UPDATE rollout_workspace SET revision=?,payload=? WHERE id=1').run(row.revision+1,JSON.stringify(workspace));
 const token=f.register('new-one','windows-update');
 assert.notEqual(old,token);assert.throws(()=>f.poll(old),/credentials/);
 assert.equal(f.db.prepare('SELECT count(*) n FROM schedule_runner WHERE host=?').get('one').n,0);
 assert.equal(f.api('schedule/agents').runners.find(r=>r.host==='new-one').host,'new-one');
});
test('Enrollment and polling reject credentials without the bound device',t=>{
 const f=setup(t),fp='a'.repeat(64),channel='winget';
 const code=f.api('schedule/runner',{host:'one',channel,fingerprint:fp}).token;
 const post=(path,token,cert)=>f.schedule.api('/api/runner/'+path,'POST',{channel},'Bearer '+token,new URLSearchParams(),cert,true);
 assert.match(code,/^enroll-[a-f0-9]{64}$/);
 assert.throws(()=>post('enroll',code,''),{status:401});
 assert.throws(()=>post('enroll',code.replace('enroll-','home-'),fp),{status:401});
 const {token}=post('enroll',code,fp);
 assert.throws(()=>post('enroll',code,fp),{status:401});
 assert.throws(()=>post('poll',token,''),{status:401});
 f.db.exec('DELETE FROM agent_identity');
 assert.throws(()=>post('poll',token,fp),{status:401});
});
