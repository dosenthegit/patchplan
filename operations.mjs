import {timeZone} from './timezone.mjs';
import {inventoryMaxAge,inventoryChangingStates} from './inventory.mjs';
import {applicationKey} from './windows-central.mjs';

const day=86400000;
const civil=new Intl.DateTimeFormat('sv-SE',{timeZone,year:'numeric',month:'2-digit',day:'2-digit',hour:'2-digit',minute:'2-digit',hourCycle:'h23'});
export const defaults={interval:6,windows:[],teams:[],restrict:false,days:30,securityDays:7,alerts:'',backupHours:0,keep:7};
export function windowOpen(host,rules,now) {
  const relevant=rules.filter(r=>host[r.key]===r.value);
  if (!relevant.length) return true;
  const [date,time]=civil.format(now).split(' ');
  const weekday=new Date(date+'T00:00Z').getUTCDay();
  // Alternatives within a dimension, intersection across dimensions.
  return [...new Set(relevant.map(r=>r.key))].every(key=>relevant.some(r=>{
    if (r.key!==key) return false;
    const overnight=r.end<r.start;
    const d=overnight && time<r.end?(weekday+6)%7:weekday;
    return r.days.includes(d) && (overnight?time>=r.start||time<r.end:time>=r.start&&time<r.end);
  }));
}
const valid=v=>typeof v==='string' && v===v.trim() && v.length>0 && v.length<=256 && !/[\x00-\x1f]/.test(v);
const time=v=>typeof v==='string'&&/^([01]\d|2[0-3]):[0-5]\d$/.test(v);
export function validateSettings(s) {
  return Number.isInteger(s?.interval??6)&&(s.interval??6)>=1&&(s.interval??6)<=12&&typeof s?.restrict==='boolean' && Array.isArray(s.teams)&&s.teams.length<=2000 &&
    s.teams.every(t=>valid(t?.user)&&valid(t.team)) &&
    Array.isArray(s.windows)&&s.windows.length<=500 && s.windows.every(w=>
      ['team','system','group'].includes(w?.key)&&valid(w.value)&&time(w.start)&&time(w.end)&&w.start!==w.end&&
      Array.isArray(w.days)&&w.days.length>0&&w.days.length<=7&&w.days.every(n=>Number.isInteger(n)&&n>=0&&n<=6)) &&
    ['days','securityDays','keep','backupHours'].every(k=>Number.isInteger(s[k])&&s[k]>=(k==='backupHours'?0:1)&&s[k]<=(k==='keep'?90:k==='backupHours'?168:365)) &&
    typeof s.alerts==='string' && s.alerts.length<=1000 && (!s.alerts||s.alerts.split(',').every(a=>/^[\w.+-]+@[a-z\d.-]+\.[a-z]{2,}$/i.test(a.trim())));
}

export function operations(db,clock,workspace,registered,ErrorType,lockedPolicy=null) {
  db.exec(`CREATE TABLE IF NOT EXISTS ops_expected(host TEXT,run TEXT,payload TEXT,PRIMARY KEY(host,run));
    CREATE TABLE IF NOT EXISTS ops_config(id INTEGER PRIMARY KEY,revision INTEGER,settings TEXT);
    CREATE TABLE IF NOT EXISTS ops_owner(plan TEXT PRIMARY KEY,actor TEXT);
    CREATE TABLE IF NOT EXISTS ops_baseline(host TEXT,channel TEXT,payload TEXT,PRIMARY KEY(host,channel));
    CREATE TABLE IF NOT EXISTS ops_change(id INTEGER PRIMARY KEY,host TEXT,channel TEXT,at INTEGER,package TEXT,before TEXT,after TEXT);
    CREATE INDEX IF NOT EXISTS ops_history ON ops_change(host,id DESC);
    CREATE INDEX IF NOT EXISTS ops_jobs ON schedule_result(host,channel,finished DESC);
    CREATE INDEX IF NOT EXISTS ops_age ON offer_history(host,resolved,first_seen);
    CREATE TABLE IF NOT EXISTS ops_state(key TEXT PRIMARY KEY,value TEXT);`);
  const q=sql=>db.prepare(sql);
  const settings=()=>{if(lockedPolicy)return {...structuredClone(lockedPolicy),revision:0,locked:true};const r=q('SELECT * FROM ops_config WHERE id=1').get();return r?{...defaults,...JSON.parse(r.settings),revision:r.revision}:{...defaults,revision:0};};
  const teams=(s,user)=>new Set(s.teams.filter(x=>x.user===user).map(x=>x.team));
  const allow=(s,user,h)=>!s.restrict || !user || teams(s,user).has(h.team);
  function permitted(id,plan,now,scan=false){
    const s=settings();
    if(!s.restrict&&!s.windows.length)return true;
    const h=workspace().hosts.find(h=>h.id===id);
    return h && allow(s,q('SELECT actor FROM ops_owner WHERE plan=?').get(plan)?.actor,h) && (scan || windowOpen(h,s.windows,now));
  }
  function authorize(principal,path,body){
    const s=settings();
    if (!s.restrict || principal.role==='admin') return;
    const owned=teams(s,principal.id);
    const available=new Set(workspace().hosts.filter(h=>owned.has(h.team)).map(h=>h.id));
    const action=path.slice('/api/schedule/'.length);
    let ids=[];
    if (['inventory/rescan','install-all','vulnerabilities','release'].includes(action)) ids=[body.host];
    if (action==='patches'&&Array.isArray(body.selected)) ids=body.selected.map(x=>x?.host);
    if (action==='plans'&&body.scope==='selected'&&!body.dynamic&&Array.isArray(body.targets)) ids=body.targets;
    if (['cancel','delete','edit'].includes(action)){
      const plan=q('SELECT targets FROM schedule_plan JOIN ops_owner ON plan=id WHERE id=? AND actor=?').get(body.id??'',principal.id);
      if(plan && (action!=='edit'||body.scope==='selected'&&!body.dynamic&&Array.isArray(body.targets)))
        ids=[...JSON.parse(plan.targets).map(t=>t.id),...(action==='edit'?body.targets:[])];
    }
    if(!ids.length||!ids.every(id=>available.has(id))) throw new ErrorType('Team access requires explicit hosts from your assigned teams. Shared operations require an administrator.',403);
  }
  const insert=q('INSERT INTO ops_change(host,channel,at,package,before,after) VALUES(?,?,?,?,?,?)');
  function track(host,channel,section,at){
    if(section?.state!=='ok'||!Array.isArray(section.rows)||section.total>section.rows.length)return;
    const current=new Map();
    for(const row of section.rows){
      if(!row.name||(!row.installed&&channel!=='applications'))return;
      const key=channel==='applications'?applicationKey(row):channel==='windows-update'?row.installed:row.id||row.name;
      if(!current.has(key))current.set(key,{name:row.name,versions:[]});
      current.get(key).versions.push(row.installed||'Unknown version');
    }
    const next=Object.fromEntries([...current].map(([k,v])=>[k,[v.name,[...new Set(v.versions)].sort().join(', ')]]));
    const prior=q('SELECT payload FROM ops_baseline WHERE host=? AND channel=?').get(host,channel);
    if(prior){
      const before=JSON.parse(prior.payload);
      for(const key of new Set([...Object.keys(before),...Object.keys(next)])){
        const a=Object.hasOwn(before,key)?before[key]:null,b=Object.hasOwn(next,key)?next[key]:null;
        if(a?.[1]!==b?.[1])insert.run(host,channel,at,b?.[0]??a[0],a?.[1]??'',b?.[1]??'');
      }
    }
    q('INSERT OR REPLACE INTO ops_baseline VALUES(?,?,?)').run(host,channel,JSON.stringify(next));
    q('DELETE FROM ops_change WHERE host=? AND id IN (SELECT id FROM ops_change WHERE host=? ORDER BY id DESC LIMIT -1 OFFSET 2000)').run(host,host);
  }
  function expect(runner,job){
    if(!job.packages.length)return;
    const raw=q('SELECT payload FROM runner_inventory WHERE host=? AND channel=?').get(runner.host,runner.channel);
    const offers=JSON.parse(raw?.payload||'{}').updates||[];
    const values=Object.create(null);
    for(const id of job.packages){
      const matches=offers.filter(o=>(o.id||o.name)===id);
      if(matches.length===1&&matches[0].candidate)values[id]=matches[0].candidate;
    }
    q('DELETE FROM ops_expected WHERE host=?').run(runner.host);
    q('INSERT INTO ops_expected VALUES(?,?,?)').run(runner.host,job.id,JSON.stringify(values));
  }
  function observe(runner,snap,now){
    const section=snap.installedPackages??snap.repoPackages;
    if(snap.updateState!=='ok'||snap.truncated)return;
    track(runner.host,runner.channel,section,now);
    const boot=snap.system?.boot;
    if(!boot||boot>now||section&&section.state!=='ok')return;
    const job=q(`SELECT r.action,r.packages,q.started,q.run_id,q.report FROM schedule_result q JOIN schedule_run r ON r.id=q.run_id
      WHERE q.host=? AND q.channel=? AND q.state='unknown' AND q.finished<? AND q.started<? AND q.started>0`).get(runner.host,runner.channel,now,boot-60000);
    if(!job)return;
    const restart=job.action==='reboot';
    if(!restart){
      const packages=JSON.parse(job.packages);
      if(!packages.length||section?.state!=='ok'||section.total>section.rows.length||snap.total!==0)return;
      const expected=JSON.parse(q('SELECT payload FROM ops_expected WHERE host=? AND run=?').get(runner.host,job.run_id)?.payload||'null');
      if(!expected||!packages.every(id=>section.rows.some(row=>runner.channel==='windows-update'?
        row.installed.split(',').map(s=>s.trim()).includes(id):
        (row.id||row.name)===id&&expected[id]&&row.installed===expected[id])))return;
    }
    const message=restart?'Restart verified by a later boot and fresh inventory.':'New boot and complete inventory confirm the requested packages. Installation origin unknown.';
    q(`UPDATE schedule_result SET state=?,reservation=NULL,reservation_expires=NULL,
       report=json_set(coalesce(report,'{}'),'$.originalMessage',json_extract(report,'$.message'),'$.message',?,'$.recoveredAt',?)
       WHERE run_id=? AND host=? AND state='unknown'`).run(restart?'verified':'noop',message,now,job.run_id,runner.host);
    q("INSERT INTO host_agent_event(host,channel,recorded,kind,message) VALUES(?,?,?,'recovery',?)").run(runner.host,runner.channel,now,message);
  }
  function health(now=clock()){
    const data=workspace(), config=settings(), byId=new Map(data.hosts.map(h=>[h.id,h]));
    const active=q(registered).all();
    const seen=new Set(active.map(r=>r.host+'|'+r.channel));
    for(const h of data.hosts){
      const channel=h.os==='Linux'?'linux':'windows-update';
      if(!seen.has(h.id+'|'+channel))active.push({host:h.id,channel,missing:true});
    }
    const inventory=q(`SELECT i.host,i.channel,i.received,i.update_state,i.total,i.scan_requested,i.scan_started_at,i.scan_error_at,
      i.payload->>'$.truncated' truncated,json_array_length(i.payload,'$.updates') offers,
      coalesce(json_array_length(i.payload,'$.installedPackages.rows'),json_array_length(i.payload,'$.repoPackages.rows')) collected,
      coalesce(i.payload->>'$.installedPackages.total',i.payload->>'$.repoPackages.total') expected,
      coalesce(i.payload->>'$.installedPackages.state',i.payload->>'$.repoPackages.state') coverage,
      EXISTS(SELECT 1 FROM schedule_result q WHERE q.host=i.host AND q.channel=i.channel
        AND q.finished>i.received AND q.state IN (${inventoryChangingStates})) outdated
      FROM runner_inventory i`).all();
    const key=r=>r.host+'|'+r.channel;
    const scans=new Map(inventory.map(r=>[key(r),r]));
    const jobs=new Map(q(`SELECT host,channel,state,finished,started FROM (SELECT *,row_number() OVER(PARTITION BY host,channel
      ORDER BY state IN ('unknown','running') DESC,coalesce(finished,started,0) DESC,rowid DESC) pos FROM schedule_result WHERE state<>'waiting') WHERE pos=1`).all().map(r=>[key(r),r]));
    const installs=new Map(q(`SELECT host,channel,state,finished FROM (
      SELECT q.host,q.channel,q.state,q.finished,row_number() OVER(PARTITION BY q.host,q.channel ORDER BY q.finished DESC,q.rowid DESC) pos
      FROM schedule_result q JOIN schedule_run r ON r.id=q.run_id
      WHERE r.action IN ('linux','winget','windows-update') AND q.started IS NOT NULL AND q.finished IS NOT NULL) WHERE pos=1`).all().map(r=>[key(r),r]));
    const age=new Map(q(`SELECT host,channel,min(first_seen) oldest,count(*) outstanding,
      sum(first_seen<=? - (CASE WHEN security THEN ? ELSE ? END)*86400000) overdue FROM offer_history WHERE resolved IS NULL GROUP BY host,channel`)
      .all(now,config.securityDays,config.days).map(r=>[key(r),r]));
    return active.filter(r=>byId.has(r.host)).map(r=>{
      const h=byId.get(r.host),row=scans.get(key(r)),job=jobs.get(key(r)),a=age.get(key(r));
      const contact=r.missing?'Missing':!r.last_seen?'Never':now-r.last_seen>(data.threshold||48)*3600000?'Offline':'Reporting';
      const scan=row?.scan_started_at?'Scanning':row?.scan_requested?'Queued':row?.scan_error_at?'Failed':!row?.received?'Missing':row.outdated?'Rescan needed':
        now-row.received>inventoryMaxAge?'Stale':row.update_state!=='ok'?row.update_state:row.truncated||row.coverage==='partial'?'Limited':'Current';
      return {id:h.id,name:h.name,team:h.team,system:h.system,group:h.group,channel:r.channel,contact,seen:r.last_seen,scan,truncated:row?.truncated===1,
        received:row?.received,packages:row?.collected,total:row?.expected,coverage:row?.coverage,offers:row?.offers,reported:row?.total,
        installation:installs.get(key(r))?.state,installedAt:installs.get(key(r))?.finished,job:job?.state||'None',jobTime:job?.finished||job?.started,overdue:a?.overdue||0,oldest:a?Math.floor((now-a.oldest)/day):null,
        window:windowOpen(h,config.windows,now)};
    });
  }
  function history(id,search){
    return q(`SELECT * FROM ops_change WHERE (?='' OR host=?) AND instr(lower(package),lower(?)) ORDER BY id DESC LIMIT 200`).all(id,id,search);
  }
  function overdue(){
    const s=settings();
    return q(`WITH due AS (
      SELECT host,channel,package,installed,version,security,first_seen,last_seen,
        first_seen+(CASE WHEN security THEN ? ELSE ? END)*86400000 AS deadline
      FROM offer_history WHERE resolved IS NULL)
      SELECT *,count(*) OVER() AS total FROM due WHERE deadline<=? ORDER BY deadline,host,package LIMIT 500`)
      .all(s.securityDays,s.days,clock());
  }
  return {overdue,expect,settings,authorize,permitted,track,observe,health,history,save(s){
    if(lockedPolicy)throw new ErrorType('Server policy is deployment-managed. Recreate the container to change it.',403);
    if(!validateSettings(s))throw new ErrorType('Check the policy values, recipients and maintenance days.');
    const current=settings();
    if(s.revision!==current.revision)throw new ErrorType('Settings changed. Reload first.',409);
    q('INSERT OR REPLACE INTO ops_config VALUES(1,?,?)').run(current.revision+1,JSON.stringify(Object.fromEntries(Object.keys(defaults).map(k=>[k,s[k]]))));
  }};
}
