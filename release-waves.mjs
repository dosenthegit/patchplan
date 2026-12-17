import {createHash,randomBytes} from 'node:crypto';
import {InputError} from './schedule.mjs';
const minute=60000;
const sha=s=>createHash('sha256').update(s).digest('hex');
const valid=(ok,msg)=>{if(!ok)throw new InputError(msg,400)};
export function waves(db,policy,version,control,targets){
  const q=s=>db.prepare(s);
  const plans=policy.waves??{};
  valid(typeof plans==='object'&&!Array.isArray(plans),'Invalid rollout policy');
  for(const key of ['autoRenew','publishOnApproval'])valid(policy[key]===undefined||typeof policy[key]==='boolean','Expected a boolean policy flag');
  if(policy.publishOnApproval)valid(policy.tier==='Enterprise Strict','Automatic publication requires strict pilots');
  const tier=policy.tier??(policy.fourEyes?'Custom strict':policy.mode==='enforced'?'Managed':policy.mode==='disabled'?'Standard':'Custom');
  if(policy.tier!==undefined){
    valid(['Standard','Managed','Enterprise Strict'].includes(tier),'Invalid tier');
    valid(policy.mode===(tier==='Standard'?'disabled':'enforced'),'Policy mode mismatch');
    if(tier==='Enterprise Strict')valid(policy.fourEyes===true&&Object.keys(plans).length,'Strict requires approvals and pilots');
  }
  for(const [target,plan] of Object.entries(plans)){
    const pilot=policy.pilots?.[target],ids=plan?.members;
    valid(policy.mode==='enforced'&&targets.includes(target)&&Array.isArray(pilot)&&pilot.length&&Array.isArray(ids)&&ids.length&&
      ids.every(x=>typeof x==='string'&&x.length>0&&x.length<=256)&&new Set(ids).size===ids.length&&
      new Set(pilot).size===pilot.length&&pilot.every(id=>ids.includes(id)),'Invalid pilot or member IDs');
    valid(Number.isInteger(plan.batch)&&plan.batch>=1&&plan.batch<=1000&&Number.isInteger(plan.minutes)&&plan.minutes>=1&&plan.minutes<=1440,'Invalid batch or observation time');
  }
  const enabled=target=>Object.hasOwn(plans,target);
  const permitted=target=>tier!=='Enterprise Strict'||enabled(target);
  db.exec(`CREATE TABLE IF NOT EXISTS signing_tuf_agent(host TEXT,channel TEXT,configured INTEGER,seen INTEGER,PRIMARY KEY(host,channel));
    CREATE TABLE IF NOT EXISTS release_wave(id TEXT PRIMARY KEY,policy TEXT,n INTEGER,since INTEGER,healthy INTEGER,state TEXT,reason TEXT);
    CREATE TABLE IF NOT EXISTS release_binding(id TEXT PRIMARY KEY,scope TEXT,validUntil INTEGER,renewedFrom TEXT);
    CREATE TABLE IF NOT EXISTS release_resume(profile TEXT PRIMARY KEY,actor TEXT);
    CREATE TABLE IF NOT EXISTS signer_pair(profile TEXT,actor TEXT,challenge TEXT,expires INTEGER,scope TEXT,activated INTEGER,PRIMARY KEY(profile,actor));
    CREATE TABLE IF NOT EXISTS release_seen(profile TEXT,actor TEXT,seen INTEGER,PRIMARY KEY(profile,actor));`);
  const {services,profiles,...scopeFields}=policy;
  const scope=sha(JSON.stringify(scopeFields));
  const order=t=>[...policy.pilots[t],...plans[t].members.filter(h=>!policy.pilots[t].includes(h))];
  const get=id=>q('SELECT * FROM release_wave WHERE id=?').get(id);
  const binding=id=>q('SELECT * FROM release_binding WHERE id=?').get(id);
  const validBinding=id=>{
    const b=binding(id);
    if(!policy.tier&&!policy.fourEyes&&!Object.keys(plans).length)return true;
    return b?b.scope===scope&&b.validUntil>Date.now():!policy.tier&&!Object.keys(plans).length;
  };
  const days=policy.approvalDays??90;
  valid(Number.isInteger(days)&&days>=1&&days<=365,'Invalid approval lifetime');
  function bind(id){
    q('INSERT OR REPLACE INTO release_binding VALUES(?,?,?,NULL)').run(id,scope,Date.now()+days*86400000);
  }
  function start(id,t){
    if(enabled(t))q("INSERT OR REPLACE INTO release_wave VALUES(?,?,?,?,NULL,'observing','Waiting for fresh inventory')").run(id,scope,policy.pilots[t].length,Date.now());
  }
  function allowed(id,t,host){
    if(!permitted(t)||!validBinding(id))return false;
    if(!enabled(t))return true;
    const wave=get(id);
    return !!wave&&wave.policy===scope&&wave.state!=='halted'&&order(t).slice(0,wave.n).includes(host);
  }
  function evaluate(id,t,now){
    const w=get(id);
    if(!w||w.state!=='observing'||w.policy!==scope||!validBinding(id))return;
    const list=order(t);
    const channels=t.startsWith('windows')?['windows-update','winget']:['linux'];
    const evidence=q(`SELECT r.agent_version,r.last_seen,s.mode,s.seen,t.configured AS tufReady,t.seen AS tufSeen,i.received,i.update_state,i.scan_error_at,
      json_extract(i.payload,'$.truncated') AS truncated FROM schedule_runner r
      LEFT JOIN signing_agent s USING(host,channel) LEFT JOIN signing_tuf_agent t USING(host,channel) LEFT JOIN runner_inventory i USING(host,channel)
      WHERE r.host=? AND r.channel=?`);
    const failure=q("SELECT 1 FROM schedule_result WHERE host=? AND finished>=? AND state IN ('failed','action') LIMIT 1");
    let waiting=false;
    const stop=reason=>{
      q("UPDATE release_wave SET state='halted',reason=?,healthy=NULL WHERE id=?").run(reason,id);
      control.audit('system','halt:'+reason,id);
    };
    for(const host of list.slice(0,w.n)){
      if(failure.get(host,w.since))return stop('Maintenance failure');
      for(const channel of channels){
        const e=evidence.get(host,channel);
        if(e?.scan_error_at>=w.since)return stop('Inventory failed');
        const enforcing=policy.tufRequired?e?.tufReady===1&&e.tufSeen>w.since&&(e.mode==='enforced'||policy.provider==='official'&&e.mode==='tuf'):e?.mode==='enforced';
        if(e?.seen>w.since&&!enforcing)return stop('Enforcement lost');
        if(e?.received>w.since&&(e.update_state!=='ok'||e.truncated))return stop('Incomplete inventory');
        if(!e||!enforcing||e.agent_version!==version||!(e.seen>w.since&&e.seen>now-5*minute&&e.last_seen>now-5*minute&&e.received>w.since&&e.update_state==='ok'&&!e.scan_error_at&&!e.truncated))waiting=true;
      }
    }
    if(waiting){
      if(w.healthy||now-w.since>24*60*minute)return stop('Missing or stale pilot evidence');
      return;
    }
    if(!w.healthy){
      q("UPDATE release_wave SET healthy=?,reason='Observation in progress' WHERE id=?").run(now,id);
      return;
    }
    if(now-w.healthy<plans[t].minutes*minute)return;
    const done=w.n===list.length;
    const n=Math.min(list.length,w.n+plans[t].batch);
    q('UPDATE release_wave SET n=?,since=?,healthy=NULL,state=?,reason=? WHERE id=?').run(n,now,done?'complete':'observing',done?'All waves observed':'Waiting for fresh inventory',id);
    control.audit('system',done?'completed':'wave:'+n,id);
  }
  function tick(now=Date.now()){
    if(control.paused()||!Object.keys(plans).length)return;
    for(const row of q("SELECT id,target FROM signing_release WHERE profile=? AND version=? AND state='published' AND expires>?").all(policy.profile,version,Math.floor(now/1000))){
      if(enabled(row.target))evaluate(row.id,row.target,now);
    }
  }
  return {tier,scope,plans,get,allowed,start,enabled,permitted,tick,bind,binding,validBinding,
    pairing(actor,action,p,machine){
      const id=machine?actor:p.service;
      const svc=services?.find(s=>s.id===id&&s.role==='signer');
      if(!svc?.pairing)return;
      const scopeID=sha(JSON.stringify([scope,svc]));
      const rec=q('SELECT * FROM signer_pair WHERE profile=? AND actor=? AND scope=?').get(policy.profile,id,scopeID);
      if(action==='invite'&&!machine){
        valid(!rec?.activated,'Signer already connected');
        const secret=randomBytes(32).toString('hex'),expires=Date.now()+600000;
        q('INSERT OR REPLACE INTO signer_pair VALUES(?,?,?,?,?,NULL)').run(policy.profile,id,sha(secret),expires,scopeID);
        control.audit(actor,'invite',id);
        return {service:id,profile:policy.profile,expires,secret,fingerprints:policy.keys.map(k=>sha(Buffer.from(k,'base64')))};
      }
      if(action==='pair'&&machine){
        valid(rec&&!rec.activated&&rec.expires>Date.now()&&typeof p.secret==='string'&&sha(p.secret)===rec.challenge,'Invalid pairing request');
        q("UPDATE signer_pair SET activated=?,challenge='' WHERE profile=? AND actor=?").run(Date.now(),policy.profile,id);
        control.audit(actor,'paired',id);
        return {connected:true};
      }
      if(machine)valid(rec?.activated,'Pair this signer before use');
    },
    invites:()=>services?.filter(s=>s.role==='signer'&&s.pairing).map(s=>s.id)||[],
    service(actor){q('INSERT OR REPLACE INTO release_seen VALUES(?,?,?)').run(policy.profile,actor,Date.now())},
    services:()=>q('SELECT actor,seen FROM release_seen WHERE profile=?').all(policy.profile),
    pause(value,actor){
      if(!value&&control.strict){
        const first=q('SELECT actor FROM release_resume WHERE profile=?').get(policy.profile);
        if(!first||!policy.approvers.includes(first.actor)){
          q('INSERT OR REPLACE INTO release_resume VALUES(?,?)').run(policy.profile,actor);
          control.audit(actor,'request-resume',policy.profile);return false;
        }
        valid(first.actor.toLowerCase()!==actor.toLowerCase(),'Another approver must resume');
      }
      q('DELETE FROM release_resume WHERE profile=?').run(policy.profile);
      control.pause(value);
      if(!value)for(const r of q("SELECT id,target FROM signing_release WHERE profile=? AND state='published'").all(policy.profile)){
        if(enabled(r.target)&&get(r.id)?.state==='halted')start(r.id,r.target);
        else q("UPDATE release_wave SET healthy=NULL,since=? WHERE id=? AND state='observing'").run(Date.now(),r.id);
      }
      return true;
    }};
}
