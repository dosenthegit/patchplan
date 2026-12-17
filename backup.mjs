import {DatabaseSync,backup} from 'node:sqlite';
import {join} from 'node:path';
import {mkdirSync,renameSync,rmSync,readdirSync,existsSync} from 'node:fs';
import {randomUUID} from 'node:crypto';

const pattern=/^patchplan-\d{13}-[a-f0-9-]{36}\.sqlite$/;
function verify(file){
  const copy=new DatabaseSync(file,{readOnly:true});
  try {
    if(copy.prepare('PRAGMA integrity_check').get().integrity_check!=='ok'||copy.prepare('PRAGMA foreign_key_check').get())
      throw Error('SQLite integrity check failed');
    copy.prepare('SELECT payload FROM rollout_workspace LIMIT 1').get();
    copy.prepare('SELECT id FROM schedule_plan LIMIT 1').get();
  }finally{copy.close();}
}
export async function snapshot(db,root,keep){
  const folder=join(root,'backups');
  mkdirSync(folder,{recursive:true,mode:0o700});
  const name='patchplan-'+Date.now()+'-'+randomUUID()+'.sqlite';
  const file=join(folder,name);
  try{
    await backup(db,file+'.tmp');
    const copy=new DatabaseSync(file+'.tmp');
    try{copy.exec('PRAGMA journal_mode=DELETE');}finally{copy.close();}
    verify(file+'.tmp');
    renameSync(file+'.tmp',file);
    for(const old of readdirSync(folder).filter(n=>pattern.test(n)&&n!==name).sort().reverse().slice(keep-1))
      rmSync(join(folder,old));
    return name;
  }finally{rmSync(file+'.tmp',{force:true});}
}
// Restore to a new file only. Never replace a live database or its WAL.
export async function restore(root,name){
  if(!pattern.test(name))throw Error('Invalid snapshot name');
  const source=join(root,'backups',name),target=join(root,'restored.sqlite');
  if(['','-wal','-shm','-journal'].some(s=>existsSync(target+s)))throw Error('Restore destination already exists');
  verify(source);
  const old=new DatabaseSync(source,{readOnly:true});
  try{await backup(old,target);}finally{old.close();}
  const db=new DatabaseSync(target);
  try{
    db.exec(`BEGIN;
      UPDATE schedule_plan SET cancelled=1,next_due=NULL;
      UPDATE schedule_result SET state='cancelled',finished=unixepoch()*1000,reservation=NULL WHERE state='waiting';
      UPDATE schedule_result SET state='unknown',finished=unixepoch()*1000,reservation=NULL WHERE state='running';
      UPDATE report_definition SET enabled=0,next_due=NULL;
      UPDATE schedule_runner SET update_requested=NULL;
      DELETE FROM agent_enrollment;
      COMMIT;`);
  }finally{db.close();}
  verify(target);
  return target;
}
if(import.meta.main){
  process.umask(0o077);
  console.log(await restore(process.env.PATCHPLAN_DATA_DIR||process.env.PATCHMON_DATA_DIR||'/data',process.argv[2]));
}
export function service(db,root,schedule,reporting){
  const read=k=>JSON.parse(db.prepare('SELECT value FROM ops_state WHERE key=?').get(k)?.value||'null');
  const save=(k,v)=>db.prepare('INSERT OR REPLACE INTO ops_state VALUES(?,?)').run(k,JSON.stringify(v));
  let copying,sending,next=0;
  function run(){
    if(!copying)copying=snapshot(db,root,schedule.ops.settings().keep)
      .then(name=>save('backup',{at:Date.now(),name}))
      .catch(e=>{save('backup',{at:Date.now(),error:true});throw e;}).finally(()=>{copying=null;});
    return copying;
  }
  async function alert(to){
    const previous=read('alerts'),known=new Set(previous?.to===to?previous.keys:[]);
    const keys=[],lines=[],restart=new Set(schedule.rebootRequiredHosts());
    for(const h of schedule.ops.health()){
      function add(kind,code){
        const id=JSON.stringify([h.id,h.channel,code]);
        keys.push(id);
        if(!known.has(id))lines.push([h.name,h.channel,kind].join(' · '));
      }
      if(h.contact==='Offline')add('Offline','offline');
      if(['unknown','failed','action'].includes(h.installation))add('Installation '+h.installation,h.installation+'-'+h.installedAt);
      if(['unknown','failed','action'].includes(h.job)&&h.jobTime!==h.installedAt)add(h.job,h.job+'-'+h.jobTime);
      if(restart.delete(h.id))add('Restart required','restart');
    }
    if(lines.length)await reporting.notify(to,lines.join('\n'));
    if(lines.length||previous?.error||previous?.to!==to||keys.length!==known.size)
      save('alerts',{to,keys,at:lines.length?Date.now():previous?.at});
  }
  return {run,status(){
    const a=read('alerts');
    return {backup:read('backup'),mailError:a?.error,lastMail:a?.at};
  },tick(){
    const now=Date.now();
    if(next>now)return;
    next=now+60000;
    const s=schedule.ops.settings(),b=read('backup');
    if(s.backupHours&&(!b||now-b.at>=(b.error?300000:s.backupHours*3600000)))
      run().catch(()=>console.error('Database backup failed'));
    if(!sending&&s.alerts)sending=alert(s.alerts).catch(()=>save('alerts',{...read('alerts'),error:true})).finally(()=>{sending=null;});
  },stop:()=>Promise.allSettled([copying,sending])};
}
