import {refreshed} from './workspace.js?v=3.0.0';
import {isDemoMode,jobStatus} from './model.js?v=3.0.0';
const $=id=>document.getElementById(id);
const esc=v=>String(v??'—').replace(/[&<>"']/g,c=>'&#'+c.charCodeAt(0)+';');
import {timeZone} from '/workspace-timezone.js';
import {operationsTabs} from './workspace.js?v=3.0.0';
const params=new URLSearchParams(location.search);
const settings=location.pathname==='/settings';
const tab=params.get('tab')||(settings?'general':'health');
const dt=new Intl.DateTimeFormat('en-GB',{timeZone,dateStyle:'short',timeStyle:'short'});
const stamp=v=>v?dt.format(v):'—';
const ratio=(a,b)=>a==null?'—':a+' / '+(b??'?');
function statusCell(state){
  if(!state||state==='None')return esc(jobStatus(state)[0]);
  const [label,tone]=jobStatus(state);
  return '<span class="tag '+tone+'"><i></i>'+esc(label)+'</span>';
}
const table=(cols,rows,statusColumns=[])=>'<div class="table-wrap"><table><thead><tr>'+cols.map(c=>'<th>'+esc(c)+'</th>').join('')+
  '</tr></thead><tbody>'+rows.map(r=>'<tr>'+r.map((v,i)=>'<td>'+(statusColumns.includes(i)?statusCell(v):esc(v))+'</td>').join('')+'</tr>').join('')+'</tbody></table></div>'+
  (!rows.length?'<p class="empty">No matching records</p>':'');
let data,seq=0;
const error=e=>$('notice').textContent=e.message;
async function api(body,query=''){
  const r=await fetch('/api/schedule/operations'+query,body?{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify(body)}:undefined);
  const v=await r.json();
  if(!r.ok)throw Error(v.message||'Operation failed');
  return v;
}
function limitedInventory(r){
  return r.channel==='winget' && r.scan==='Limited' && r.truncated===false &&
    r.coverage==='partial' && r.packages>0 && r.packages===r.total &&
    Number.isInteger(r.offers) && r.offers===r.reported;
}
const inventoryLabel=r=>limitedInventory(r)?'Limited inventory':r.scan;
function draw(countOnly=false){
  if(!data)return;
  const term=$('term').value.trim().toLowerCase(),scope=$('scope').value,boot=new Set(data.restart);
  if(countOnly!==true)history.replaceState({...history.state,op:[...document.querySelectorAll('#health input,#health select')].map(e=>e.value)},'');
  const rows=data.health.filter(r=>{
    const failed=r.job==='failed'||['Failed','failed'].includes(r.scan);
    const attention=failed||r.contact!=='Reporting'||(!limitedInventory(r)&&(r.scan!=='Current'||r.coverage!=='ok'))||['action','unknown','missed'].includes(r.job);
    const flags={Healthy:!attention&&!boot.has(r.id)&&!r.overdue&&!r.reported&&r.job!=='running','Needs attention':attention,Failed:failed,'Not reporting':r.contact!=='Reporting',Overdue:r.overdue,Offline:r.contact==='Offline','Restart required':boot.has(r.id),'Limited inventory':limitedInventory(r),Incomplete:r.scan!=='Current'||r.coverage!=='ok'};
    return (!$('health-host')?.value||$('health-host').value===r.id)&&['team','system'].every(k=>!$(k).value||$(k).value===r[k])&&(!scope||flags[scope])&&[r.name,r.team,r.system,r.group,r.channel,inventoryLabel(r),r.contact,r.job,r.installation,jobStatus(r.job)[0],jobStatus(r.installation)[0]].join(' ').toLowerCase().includes(term);
  });
  if(scope==='Healthy'){
    const eligible=new Set(rows);
    const bad=new Set(data.health.filter(h=>!eligible.has(h)).map(h=>h.id));
    for(let i=rows.length-1;i>=0;i--)if(bad.has(rows[i].id))rows.splice(i,1);
  }
  if(countOnly===true)return new Set(rows.map(r=>r.id)).size;
  for(const b of $('cards').children)b.classList.toggle('primary',b.dataset.scope===scope);
  $('count').textContent=new Set(rows.map(r=>r.id)).size+' hosts · '+rows.length+' channels';
  if(tab==='overdue'&&scope==='Overdue'&&data.due){
    const hosts=new Map(rows.map(h=>[JSON.stringify([h.id,h.channel]),h]));
    const due=data.due.filter(r=>hosts.has(JSON.stringify([r.host,r.channel])));
    $('count').textContent=due.length+' overdue offers'+(data.due[0]?.total>500?' · First 500 before filtering':'');
    $('rows').innerHTML=table(['Host','Channel','Package','Installed','Offered','Security','First seen','Deadline','Last seen','Inventory'],due.map(r=>{
      const h=hosts.get(JSON.stringify([r.host,r.channel]));
      return [h.name,r.channel,r.package,r.installed,r.version,r.security?'Yes':'No',stamp(r.first_seen),stamp(r.deadline),stamp(r.last_seen),h.scan];
    }));
    $('rows').querySelectorAll('tbody tr').forEach((tr,i)=>{
      const r=due[i],a=document.createElement('a'),b=document.createElement('a');
      a.href='/?host='+encodeURIComponent(r.host)+'#hosts';a.textContent=tr.cells[0].textContent;tr.cells[0].replaceChildren(a);
      b.href='/patches?'+new URLSearchParams({target:r.host,channel:r.channel,q:r.package});b.textContent=r.package;tr.cells[2].replaceChildren(b);
    });
    return;
  }
  $('rows').innerHTML=table(['Host','Channel','Contact','Last contact','Inventory','Last report','Packages / total','Offers / total','Last job','Job time','Last installation','Finished','Restart','Oldest offer','Overdue','Window'],
    rows.map(r=>[r.name,r.channel,r.contact,stamp(r.seen),inventoryLabel(r),stamp(r.received),ratio(r.packages,r.total)+' · '+(r.coverage||'unknown'),
    ratio(r.offers,r.reported),r.job,stamp(r.jobTime),r.installation,stamp(r.installedAt),boot.has(r.id)?'Required':'—',r.oldest==null?'—':r.oldest+' d',r.oldest==null?'—':r.overdue,r.window?'Open':'Closed']),[8,10]);
  $('rows').querySelectorAll('tbody tr').forEach((tr,i)=>{
    const a=document.createElement('a');a.textContent=rows[i].name;a.href='/?host='+encodeURIComponent(rows[i].id)+'#hosts';
    if(limitedInventory(rows[i])){
      const cell=tr.cells[4];
      cell.title='The update check is current. All reported rows were received, but WinGet may not list every installed application.';
      cell.tabIndex=0;
      cell.setAttribute('aria-label',cell.textContent+'. '+cell.title);
    }
    tr.cells[0].replaceChildren(a);
  });
}
const field=(label,name,value,type='text',extra='')=>'<label class="field">'+label+'<input type="'+type+'" name="'+name+'" value="'+esc(value)+'" '+extra+'></label>';
function addRule(key,r={}){
  const line=document.createElement('div');
  line.className='actions';
  line.innerHTML=(key==='teams'?field('Operator ID','user',r.user||'','text','required')+field('Team','team',r.team||'','text','required'):
    '<label class="field">Scope<select name="key">'+['team','system','group'].map(k=>'<option '+(r.key===k?'selected':'')+'>'+k+'</option>').join('')+'</select></label>'+
    field('Exact name','value',r.value||'','text','required')+field('Days (Sun 0 – Sat 6)','days',(r.days||[1,2,3,4,5]).join(','),'text','required pattern="[0-6](,[0-6])*"')+
    field('From','start',r.start||'22:00','time','required')+field('Until','end',r.end||'04:00','time','required'))+
    '<button class="button" type="button">Remove</button>';
  line.querySelector('button').onclick=()=>line.remove();
  $(key).append(line);
}
function policy(){
  const s=data.policy,b=data.status.backup;
  $('policy').innerHTML='<h2>Patch deadlines</h2><div class="actions">'+
    field('Security (days)','securityDays',s.securityDays,'number','required min="1" max="365"')+
    field('Other (days)','days',s.days,'number','required min="1" max="365"')+'</div>'+
    '<h2>Maintenance windows · '+esc(data.timeZone)+'</h2><p>Start restrictions apply to installations and restarts. Multiple scopes must overlap. Hosts without matching rules are unrestricted.</p>'+
    '<div id="windows"></div><button type="button" class="button" id="addWindow">Add window</button>'+
    '<h2>Operator access</h2><label><input type="checkbox" name="restrict" '+(s.restrict?'checked':'')+'> Restrict operator actions to assigned teams</label>'+
    '<p>Use exact account IDs and team names. Unassigned operators cannot schedule jobs. Read access is unchanged.</p><div id="teams"></div><button class="button" id="addTeam" type="button">Assign team</button>'+
    '<h2>Email alerts</h2>'+field('Failed or interrupted jobs, offline agents and pending restarts · comma-separated recipients','alerts',s.alerts,'email','multiple')+
    '<p>'+esc(data.status.mailError?'Delivery failed. Check SMTP.':'Last delivery · '+stamp(data.status.lastMail))+'</p>'+
    '<h2>SQLite backups</h2><div class="actions">'+field('Interval in hours (0 disables)','backupHours',s.backupHours,'number','required min="0" max="168"')+
    field('Copies to retain','keep',s.keep,'number','required min="1" max="90"')+'</div><p>'+esc(b?(b.error?'Backup failed':'Verified · '+b.name)+' · '+stamp(b.at):'No backup recorded')+
    '</p><div class="actions"><button type="button" class="button" id="backup">Back up now</button><button class="button primary">Save policies</button></div>';
  const names=['patch','windows','access','notifications','backup'];
  const form=$('policy');
  const sections=[...form.querySelectorAll('h2')];
  for(const [i,h] of sections.entries()){
    const section=document.createElement('section');section.dataset.section=names[i];
    h.before(section);
    while(section.nextElementSibling&&section.nextElementSibling!==sections[i+1])section.append(section.nextElementSibling);
  }
  const save=form.querySelector('button.primary');
  form.append(save);
  form.insertAdjacentHTML('afterbegin','<section data-section="agents"><h2>Agent settings</h2>'+field('Inventory interval (hours)','interval',s.interval,'number','min="1" max="12" required')+
    '<p>Failed or partial update scans retry after one hour. Deploy verified agent releases through your external management system.</p>'+(s.locked?'<p>Contact threshold · '+esc(data.serverLock.contactThreshold)+' hours</p>':'<a class="button" href="/?threshold=1#agents">Change contact threshold</a>')+'</section>');
  const smtp=data.smtpInfo;
  const section=form.querySelector('[data-section=notifications]');
  section.insertAdjacentHTML('afterbegin','<div id="smtp-test"><h2>SMTP delivery</h2>'+
    (smtp.configured?'<p>'+esc(smtp.name+' <'+smtp.from+'>')+' · Port '+esc(smtp.port)+' · '+esc(smtp.mode.toUpperCase())+'</p>'+
      '<div class="actions"><label class="field">Test recipient<input type="email" form="smtp-standalone" id="smtp-to" maxlength="254" placeholder="you@example.com" required></label>'+
      '<button class="button" type="button" id="smtp-send">Send test email</button></div>'+
      '<p id="smtp-result" role="status">Sends one message without saving or changing alert recipients.</p>':
      '<p role="status">SMTP unavailable · '+esc(smtp.error)+'</p><p>Update the container environment and recreate the workspace service.</p>')+'</div>');
  if(smtp.configured){
    const button=$('smtp-send'),recipient=$('smtp-to'),status=$('smtp-result');
    $('smtp-standalone').onsubmit=event=>{event.preventDefault();button.click();};
    button.onclick=async()=>{
      if(!recipient.reportValidity())return;
      button.disabled=recipient.disabled=true;
      status.textContent='Submitting test email…';
      try{
        const response=await fetch('/api/reports/test-email',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({to:recipient.value})});
        const result=await response.json();
        status.textContent=result.message||'SMTP result unavailable.';
      }catch{status.textContent='Connection interrupted. Check delivery before retrying.';}
      finally{button.disabled=recipient.disabled=false;}
    };
  }
  form.querySelector('[data-section=patch]').insertAdjacentHTML('beforeend','<div id="exceptions"></div>');
  exceptions().catch(error);
  for(const key of ['teams','windows'])s[key].forEach(r=>addRule(key,r));
  $('addWindow').onclick=()=>addRule('windows');
  $('addTeam').onclick=()=>addRule('teams');
  if(s.locked){
    for(const input of form.querySelectorAll('input[name],select[name],textarea[name],#addWindow,#addTeam'))if(!input.closest('#exceptions'))input.disabled=true;
    for(const button of form.querySelectorAll('#windows button,#teams button'))button.disabled=true;
    save.hidden=true;
    const notice=document.createElement('p');notice.className='muted';notice.textContent='Deployment-managed policy. Edit the read-only policy source and recreate the workspace to change settings.';form.prepend(notice);
  }
  $('backup').onclick=async()=>{
    try{await api({backup:true});$('notice').textContent='Backup verified. Refresh to see the timestamp.';}catch(e){error(e);}
  };
}
$('policy').onsubmit=e=>{
  e.preventDefault();
  if(data.policy.locked)return;
  const f=new FormData(e.target),s={revision:data.policy.revision,restrict:f.has('restrict'),alerts:f.get('alerts')};
  for(const k of ['interval','days','securityDays','keep','backupHours'])s[k]=Number(f.get(k));
  for(const k of ['teams','windows'])s[k]=Array.from($(k).children,line=>{
    const r=Object.fromEntries(Array.from(line.querySelectorAll('[name]'),el=>[el.name,el.value.trim()]));
    if(r.days)r.days=r.days.split(',').map(Number);
    return r;
  });
  load(s).catch(error);
};
async function load(body){
  data=await api(body);
    refreshed();
  $('notice').textContent=body?'Policies saved.':'';
  $('subtitle').textContent='Overdue from first offer · Security '+data.policy.securityDays+' days · Other '+data.policy.days+' days. Check inventory freshness before acting.';
  if(settings){dirty=false;setupSettings();return;}
  $('tabs').innerHTML=operationsTabs(tab);
  $('scope').value=params.get('scope')||({attention:'Needs attention',restart:'Restart required',overdue:'Overdue'})[tab]||$('scope').value;
  for(const k of ['team','system']){
    const select=$(k),previous=select.value;
    select.length=1;
    for(const v of [...new Set(data.health.map(r=>r[k]).filter(Boolean))].sort())select.add(new Option(v,v));
    select.value=previous;
    select.onchange=draw;
  }
  let picker=$('health-host');
  if(!picker){
    picker=document.createElement('select');picker.id='health-host';picker.setAttribute('aria-label','Host');
    $('system').after(picker);
    picker.onchange=()=>{
      const u=new URL(location.href);
      if(picker.value)u.searchParams.set('host',picker.value);else u.searchParams.delete('host');
      history.replaceState(history.state,'',u);draw();
    };
  }
  const hostId=new URL(location.href).searchParams.get('host')||'';
  const names=new Map(data.health.map(h=>[h.id,h.name]));
  picker.replaceChildren(new Option('All hosts',''));
  if(hostId&&!names.has(hostId))names.set(hostId,'Unavailable host');
  for(const [id,name] of names)picker.add(new Option(name,id));
  picker.value=hostId;
  if(history.state?.op)document.querySelectorAll('#health input,#health select').forEach((el,i)=>el.value=history.state.op[i]||'');
  const current=$('scope').value;
  if(tab==='overdue')data.due=(await api(null,'?overdue=1')).rows;
  $('cards').replaceChildren();
  for(const name of ['Healthy','Needs attention','Failed','Restart required','Overdue','Not reporting']){
    $('scope').value=name;const total=draw(true);
    const button=document.createElement('button');button.className='button';
    button.textContent=name+' · '+total;
    button.dataset.scope=name;button.onclick=()=>{$('scope').value=name;draw();};
    $('cards').append(button);
  }
  $('scope').value=current;draw();
}
async function exceptions(){
  const url='/api/schedule/exceptions';
  const r=await fetch(url),v=await r.json();
  if(!r.ok)throw Error('Could not load exceptions');
  const box=$('exceptions');
  box.innerHTML='<h2>Package exceptions</h2><p>Choose a package in <a href="/patches">Patches</a> or enter its exact ID below. Exceptions are saved separately.</p>'+
    '<div class="actions"><select id="ex-channel" aria-label="Channel"><option value="linux">Linux</option><option value="windows-update">Windows Update</option><option value="winget">WinGet</option></select>'+
    '<select aria-label="Host group" id="ex-group">'+[...new Set(data.health.map(h=>h.group).filter(Boolean))].sort().map(g=>'<option>'+esc(g)+'</option>').join('')+'</select>'+
    '<input id="ex-id" placeholder="Package ID or KB" aria-label="Package ID or KB"><input id="ex-reason" placeholder="Reason" maxlength="500" aria-label="Reason">'+
    '<label>Days <input id="ex-days" type="number" value="7" min="1" max="365"></label><button class="button" type="button" id="ex-add">Save exception</button></div>';
  $('ex-add').onclick=async()=>{
    const days=Number($('ex-days').value),pkg=$('ex-id').value.trim(),group=$('ex-group').value,channel=$('ex-channel').value,reason=$('ex-reason').value.trim();
    if(!Number.isInteger(days)||days<1||days>365||!pkg||!group||!reason){$('notice').textContent='Enter the package ID, group, reason and duration.';return;}
    if(!confirm('Defer '+pkg+' for '+group+' for '+days+' days? This replaces any matching exception.'))return;
    try{
      const response=await fetch(url,{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({channel,package:pkg,group,reason,expires:Date.now()+days*86400000})});
      if(!response.ok)throw Error((await response.json()).message||'Could not save exception');
      $('notice').textContent='Exception saved.';await exceptions();
    }catch(e){error(e);}
  };
  for(const item of v.rows){
    const row=document.createElement('p');
    row.textContent=[item.package,item.channel,item.host_group,stamp(item.expires),item.reason].join(' · ')+' ';
    const b=document.createElement('button');b.type='button';b.className='button';b.textContent='End exception';
    b.onclick=async()=>{
      if(!confirm('End this package exception?'))return;
      try{
        const r=await fetch(url,{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({channel:item.channel,group:item.host_group,package:item.package,remove:true})});
        if(!r.ok)throw Error('Could not end exception');
        await exceptions();
      }catch(e){error(e);}
    };
    row.append(b);box.append(row);
  }
}
let selected=tab,dirty=false;
$('policy').addEventListener('invalid',e=>{const key=e.target.closest('section[data-section]')?.dataset.section;if(key)$('policy').choose(key);},true);
$('policy').addEventListener('input',e=>{if(!e.target.closest('#exceptions,#smtp-test'))dirty=true;});
$('policy').addEventListener('click',e=>{if(e.target.type==='button'&&e.target.id!=='backup'&&!e.target.closest('#exceptions,#smtp-test'))dirty=true;});
window.addEventListener('beforeunload',event=>{if(dirty){event.preventDefault();event.returnValue=true;}});
function setupSettings(){
  $('health').hidden=true;
  $('subtitle').textContent='Workspace configuration · '+data.timeZone;
  $('general').innerHTML='<h2>General</h2><p>Patchplan '+esc(data.version)+' · '+esc(data.mode)+' mode</p><p>Time zone · '+esc(data.timeZone)+' · PATCHPLAN_TIMEZONE in Docker Compose</p><p>Date format · DD/MM/YYYY · 24-hour clock</p>';
  const lock=data.serverLock;
  if(lock){
    $('general').insertAdjacentHTML('beforeend','<h2>Server protection</h2><p>Server policy · Read-only deployment configuration</p><p>Container startup checks · '+(lock.container?'Passed':'Outside verified container')+'</p><p>Contact threshold · '+esc(lock.contactThreshold)+' hours</p><p>DNS certificate enrollment · '+(lock.dnsEnrollment?'Enabled':'Disabled')+'</p><p class="muted">Policy SHA-256 · '+esc(lock.policySHA256)+'</p><p>Changes require deployment access and a container recreation. This view is diagnostic and cannot attest a compromised process.</p>');
  }
  const items={general:'General',agents:'Agents',patch:'Patch policies',windows:'Maintenance windows',notifications:'Notifications',access:'Access control',integrations:'Integrations',backup:'Backup'};
  $('integrations')?.remove();
  const panel=document.createElement('section');
  panel.id='integrations';$('general').after(panel);
  const x=data.integrations||{},on=x.state==='Enabled';
  panel.innerHTML='<h2>Integrations</h2><p>'+esc(x.state)+'</p>';
  if(x.state==='Disabled')panel.innerHTML+='<p>Enable the optional Compose integration service and configure an approved host list first.</p>';
  else{
    panel.innerHTML+='<p>Destinations and access are restricted by the deployment policy. Resuming starts a new session and discards prior pending deliveries.</p>';
    if(on)panel.innerHTML+=x.connected?
      '<p>'+x.channels+' channels · '+x.queued+' queued · '+x.sent+' delivered · '+x.failed+' failed · '+x.dropped+' dropped</p><p>Last success · '+stamp(x.lastSuccess)+' · Last failure · '+stamp(x.lastFailure)+'</p><p>API reads · '+x.apiReads+' · Denied · '+x.apiDenied+'</p>':
      '<p>Waiting for worker. Refresh to check connectivity.</p>';
    for(const [action,label] of on?[['suspend','Suspend all'],['test','Send test event'],['retry','Retry failed']]:[['resume','Enable exports']]){
      if(!x.push&&['test','retry'].includes(action))continue;
      const btn=document.createElement('button');btn.className='button';btn.type='button';btn.textContent=label;
      btn.onclick=()=>{if(action==='suspend'||confirm(label+' for the configured integration?'))load({integrationAction:action}).catch(error)};
      panel.append(btn,document.createTextNode(" "));
    }
  }
  if(data.status){
    const details=document.createElement('details');
    const ids=new Map(data.health.map(h=>[h.id,h.name]));
    details.innerHTML='<summary>Host IDs for policy.json</summary><pre></pre>';
    details.querySelector('pre').textContent=Array.from(ids,([id,name])=>name+'   '+id).join('\n');
    panel.append(details);
    policy();
  }
  else {$('notice').textContent='Administrator access is required to change settings.';selected='general';}
  $('tabs').replaceChildren();
  for(const [k,label] of Object.entries(items)){
    if(!data.status&&k!=='general')continue;
    const b=document.createElement('button');b.className='button';b.textContent=label;b.dataset.section=k;
    b.onclick=()=>choose(k);$('tabs').append(b);
  }
  function choose(k){
    selected=k;
    $('general').hidden=k!=='general';$('policy').hidden=k==='general'||k==='integrations';panel.hidden=k!=='integrations';
    for(const node of $('policy').querySelectorAll('section[data-section]'))node.hidden=node.dataset.section!==k;
    for(const b of $('tabs').children)b.classList.toggle('primary',b.dataset.section===k);
    history.replaceState(null,'','?tab='+k);
  }
  $('policy').choose=choose;
  choose(Object.hasOwn(items,selected)?selected:'general');
}
if(settings)document.querySelector('h1').textContent='Settings';
if(isDemoMode()){
  $('notice').textContent='Switch to live mode for policies and actual agent health.';
  $('tabs').innerHTML=settings?'':operationsTabs(tab);
  $('ops').hidden=$('refresh').hidden=true;
}else{
  $('term').oninput=$('scope').onchange=draw;
  $('refresh').onclick=()=>{if(!settings||!dirty||confirm('Discard unsaved policy changes?'))load().catch(error);};
  load().catch(error);
}
