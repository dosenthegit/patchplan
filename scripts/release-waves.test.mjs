import test from 'node:test';
import assert from 'node:assert/strict';
import {DatabaseSync} from 'node:sqlite';
import {waves} from '../release-waves.mjs';
import {controls} from '../release-control.mjs';
const target='linux-amd64',version='2.0.158';
function setup(){
 const db=new DatabaseSync(':memory:');
 const p={keys:[],profile:'prod',mode:'enforced',pilots:{[target]:['a']},waves:{[target]:{members:['a','b','c'],batch:1,minutes:1}},services:[{id:'svc:s',role:'signer',pairing:true,expires:4000000000}]};
 const c=controls(db,p,version);
 const w=waves(db,p,version,c,[target]);
 db.exec(`CREATE TABLE signing_release(id,profile,version,target,state,expires);
 CREATE TABLE schedule_runner(host,channel,agent_version,last_seen);
 CREATE TABLE signing_agent(host,channel,mode,seen);
 CREATE TABLE runner_inventory(host,channel,received,update_state,payload,scan_error_at);
 CREATE TABLE schedule_result(host,state,finished);`);
 db.prepare("INSERT INTO signing_release VALUES('r','prod',?,?,'published',4000000000)").run(version,target);
 w.bind('r');w.start('r',target);
 function report(h,t){
 db.prepare("INSERT INTO schedule_runner VALUES(?,'linux',?,?)").run(h,version,t);
 db.prepare("INSERT INTO signing_agent VALUES(?,'linux','enforced',?)").run(h,t);
 db.prepare("INSERT INTO runner_inventory VALUES(?,'linux',?,'ok','{}',NULL)").run(h,t);
 }
 return {db,p,w,c,report,t:w.get('r').since+1};
}
test('Wave requires healthy dwell, fixed membership and fresh evidence',()=>{
 const {db,w,t,report}=setup();
 assert.equal(w.allowed('r',target,'a'),true);assert.equal(w.allowed('r',target,'b'),false);
 report('a',t);w.tick(t);w.tick(t+59999);assert.equal(w.get('r').n,1);
 w.tick(t+60000);assert.equal(w.get('r').n,2);assert.equal(w.allowed('r',target,'b'),true);
 w.tick(t+120000);assert.equal(w.get('r').n,2);
 report('b',t+120001);db.prepare('UPDATE runner_inventory SET received=?').run(t+120001);
 db.prepare('UPDATE signing_agent SET seen=?').run(t+120001);
 w.tick(t+120002);w.tick(t+180002);assert.equal(w.get('r').n,3);
 assert.equal(w.allowed('r',target,'other'),false);
});
test('Failed scans, failed jobs and lost enforcement halt the release',()=>{
 for(const sql of ["UPDATE runner_inventory SET scan_error_at=received","UPDATE signing_agent SET mode='invalid'","INSERT INTO schedule_result SELECT host,'failed',seen FROM signing_agent"]){
  const {db,w,t,report}=setup();report('a',t);db.exec(sql);w.tick(t+1);
  assert.equal(w.get('r').state,'halted');assert.equal(w.allowed('r',target,'a'),false);
 }
});
test('New scope needs new approvals and invalid pilot IDs fail closed',()=>{
 const {db,w,c,p}=setup();p.waves[target].members.push('d');
 const changed=waves(db,p,version,c,[target]);assert.equal(changed.validBinding('r'),false);
 p.pilots[target]=['ghost'];assert.throws(()=>waves(db,p,version,c,[target]));
});
test('Authenticated pairing invitation is single-use and bound to identity',()=>{
 const {w}=setup();
 const ticket=w.pairing('alice','invite',{service:'svc:s'},false);
 assert.throws(()=>w.pairing('svc:s','status',{},true));
 assert.throws(()=>w.pairing('svc:s','pair',{secret:'wrong'},true));
 assert.ok(w.pairing('svc:s','pair',ticket,true).connected);
 assert.throws(()=>w.pairing('svc:s','pair',ticket,true));
 w.pairing('svc:s','status',{},true);
});
