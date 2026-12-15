import fs from 'node:fs';
import {createHash,randomUUID} from 'node:crypto';
const clean=x=>typeof x==='string'?x.replace(/[\x00-\x1f]/g,' ').slice(0,200):'';
export function project(db,ops,p,now=Date.now()){
  if(!Array.isArray(p.hosts)||!p.hosts.length||p.hosts.some(x=>typeof x!=='string'||!x))throw Error('Host IDs required');
  const hosts=JSON.parse(db.prepare('SELECT payload FROM rollout_workspace WHERE id=1').get()?.payload||'{}').hosts||[];
  const allowed=new Set(hosts.filter(h=>p.hosts.includes(h.id)&&(!p.team||h.team===p.team)).map(h=>h.id));
  const old=t=>!t||now-t>12*3600000;
  const rows=ops.health().filter(r=>allowed.has(r.id)).map(r=>{
    const {id,channel,contact,scan,job,jobTime,offers,overdue,packages,received}=r;
    const out={id,channel,contact,scan,job,jobTime,offers,overdue,packages,received};
    if(p.signing===true){
      const mode=db.prepare('SELECT mode FROM signing_agent WHERE host=? AND channel=?').get(id,channel)?.mode;
      out.signingMode=mode||'unknown';
    }
    if(p.names===true)out.name=clean(r.name);
    if(channel!=='winget'&&(p.inventory===true||p.findings===true)){
      const scanRow=db.prepare('SELECT result,received FROM trivy_scan WHERE host=?').get(id);
      const result=JSON.parse(scanRow?.result||'{}');
      if(p.inventory===true){
        const inv=JSON.parse(db.prepare('SELECT payload FROM runner_inventory WHERE host=? AND channel=?').get(id,channel)?.payload||'{}');
        const pkg=inv.installedPackages??inv.repoPackages;
        const items=pkg?.rows??[];
        out.inventoryStatus=scan==='Failed'||pkg?.state==='error'?'failed':!received||!pkg?'missing':old(received)?'stale':
          scan==='Current'&&pkg.state==='ok'&&!inv.truncated?'current':'incomplete';
        if(channel==='linux'&&inv.system){
          const {os,distro,version,kernel,arch,manager}=inv.system;
          out.linux={os:clean(os),distro:clean(distro),version:clean(version),kernel:clean(kernel),arch:clean(arch),manager:clean(manager)};
        }
        const pick=(a,kind)=>a.filter(x=>kind!=='linux'||clean(x.installed)).map(x=>{
          const item={kind,name:clean(x.name),version:clean(x.installed)};
          if(kind==='machine'&&clean(x.publisher))item.publisher=clean(x.publisher);
          if(kind==='linux')for(const key of ['arch','vendor','maintainer']){
            const value=clean(x[key]).split('<')[0].trim();
            if(value&&!value.includes('@'))item[key]=value;
          }
          return item;
        }).filter(x=>x.name);
        out.components=pick(items,channel==='linux'?'linux':'kb');
        if(channel==='windows-update')out.applicationStatus='missing';
        if(channel==='windows-update'&&result.platform==='windows'){
          out.components.push(...pick(result.applications||[],'machine'));
          const at=Object.hasOwn(result,'inventoryReceived')?result.inventoryReceived:scanRow.received;
          out.applicationsReceived=at;
          out.applicationStatus=result.status==='failed'?'failed':!at?'missing':old(at)?'stale':
            result.status!=='completed'||!Array.isArray(result.applications)?'incomplete':
            at<received?'refresh-needed':'current';
          const match=/^(.+) (\d+(?:\.\d+)+)$/.exec(clean(result.os));
          if(!match&&out.applicationStatus==='current')out.applicationStatus='incomplete';
          if(match)out.windows={edition:match[1],build:match[2],name:clean(inv.system?.os)||'Windows'};
        }
      }
      if(p.findings===true&&channel==='linux'){
        out.findings=(result.findings||[]).map(x=>({id:clean(x.id),package:clean(x.package),severity:clean(x.severity)}));
        out.scanReceived=scanRow?.received;
        out.scanStatus=clean(result.status);
      }
    }
    return out;
  });
  return rows;
}
export function bridge(db,ops,enabled=process.env.PATCHPLAN_INTEGRATIONS==='true',dir='/exports',file='/policy.json',status='/feedback/status'){
  if(!enabled)return {info:()=>({state:'Disabled'}),act(){throw Error('Disabled')}};
  let active=false,epoch=randomUUID(),revision,cmd,state='Suspended',count=0,push=false;
  function publish(){
    try{
      const data={active,epoch,cmd,until:Date.now()+30000};
      if(active){
        const raw=fs.readFileSync(file);
        data.hash=createHash('sha256').update(raw).digest('hex');
        if(revision&&revision!==data.hash)throw Error('Changed');
        revision=data.hash;
        const policy=JSON.parse(raw);push=!!policy.push;
        data.rows=project(db,ops,policy);
        count=data.rows.length;
      }
      const body=JSON.stringify(data);
      if(Buffer.byteLength(body)>16000000)throw Error('Too large');
      fs.writeFileSync(dir+'/tmp',body,{mode:0o600});
      fs.renameSync(dir+'/tmp',dir+'/feed');
      state=active?'Enabled':'Suspended';
    }catch{
      active=false;state='Export failed';
      try{fs.unlinkSync(dir+'/feed')}catch{}
    }
  }
  publish();const timer=setInterval(publish,15000);timer.unref();
  return {close:()=>clearInterval(timer),act(action){
    if(action==='resume'){if(active)return;revision=null;epoch=randomUUID();active=true;cmd=null}
    else if(action==='suspend')active=false;
    else if(active&&push&&['test','retry'].includes(action))cmd={action,id:randomUUID()};
    else throw Error('Invalid integration action');
    publish();
  },info(){
    const out={state,push,channels:active?count:0};
    let fd;
    try{
      fd=fs.openSync(status,fs.constants.O_RDONLY|fs.constants.O_NOFOLLOW|fs.constants.O_NONBLOCK);
      const stat=fs.fstatSync(fd);
      if(!stat.isFile()||stat.size>4096)return out;
      const b=Buffer.alloc(4096);
      const x=JSON.parse(b.toString('utf8',0,fs.readSync(fd,b)));
      if(x.epoch===epoch&&Math.abs(Date.now()-x.at)<35000){
        out.connected=true;
        for(const k of ['queued','failed','sent','lastSuccess','lastFailure','dropped','apiDenied','apiReads'])
          if(Number.isSafeInteger(x[k]))out[k]=x[k];
      }
    }catch{}finally{if(fd!==undefined)fs.closeSync(fd)}
    return out;
  }};
}
