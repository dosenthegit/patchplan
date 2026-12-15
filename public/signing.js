import {isDemoMode} from './model.js?v=2.0.158';
const el=id=>document.getElementById(id);
const esc=v=>String(v).replace(/[&<>"']/g,c=>'&#'+c.charCodeAt(0)+';');
const table=(cols,rows)=>rows.length?'<div class="table-wrap"><table><thead><tr>'+cols.map(x=>'<th>'+x+'</th>').join('')+'</tr></thead><tbody>'+rows.map(row=>'<tr>'+row.map(x=>'<td>'+x+'</td>').join('')+'</tr>').join('')+'</tbody></table></div>':'<p>No records yet.</p>';
const stamp=t=>new Date(t).toLocaleString();
async function request(action,data={}){
  if(isDemoMode())throw Error('Switch to the live workspace to manage releases.');
  const res=await fetch('/api/schedule/signing?profile='+encodeURIComponent(el('profile').value),action?{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({action,...data})}:{});
  const result=await res.json();
  if(!res.ok)throw Error(result.error||result.message||'Access denied');
  return result;
}
function save(data,name){
  const a=document.createElement('a');
  a.href=URL.createObjectURL(new Blob([JSON.stringify(data)],{type:'application/json'}));
  a.download=name+'.json';a.click();setTimeout(()=>URL.revokeObjectURL(a.href),10000);
}
async function load(){
  const p=await request();
  el('signing').hidden=false;
  el('profile').replaceChildren(...p.profiles.map(name=>new Option(name,name,false,name===p.profile)));
  el('policy').textContent=[p.profile,'v'+p.version,p.mode,p.strict?'Managed installation required':'',p.dual?'Two administrators required':'',p.deadline?'Deadline '+stamp(p.deadline*1000):''].filter(Boolean).join(' · ');
  el('keys').textContent=p.keys.length?'Ed25519 fingerprints · '+p.keys.join(' · '):'No keys configured. Mount a public policy and set PATCHPLAN_SIGNING_POLICY_FILE.';
  el('import').disabled=p.mode==='disabled';
  el('import').parentElement.hidden=p.mode==='disabled';
  el('releases').innerHTML=table(['Target','Version','Manifest ID','State','Expires','Imported by','Actions'],p.releases.map(r=>[
    esc(r.target),esc(r.version),'<details><summary>'+esc(r.id.slice(0,12))+'</summary>'+esc(r.id)+'</details>',esc(r.state)+(r.expires*1000<=Date.now()?' · expired':r.expires*1000<Date.now()+7*86400000?' · expires soon':'')+(!p.keys.includes(r.keyid)?' · untrusted key':''),stamp(r.expires*1000),esc(r.actor),
    r.version!==p.version||r.state==='revoked'?'—':['verify','download',...(r.state==='pending'?['publish']:[]),'revoke'].map(a=>'<button class="button" data-action-id="'+esc(r.id)+'" data-op="'+a+'">'+a+'</button>').join(' ')]));
  el('agents').innerHTML=table(['Host','Channel','Local mode','Last report'],p.agents.map(r=>[esc(r.host),esc(r.channel),esc(r.mode),r.seen?stamp(r.seen):'—']));
  el('report').onclick=()=>save(p,'patchplan-signing-report');
}
const run=async fn=>{try{el('notice').textContent='';await fn()}catch(e){el('notice').textContent=e.message}};
el('profile').onchange=()=>{el('signing').hidden=true;run(load)};
el('refresh').onclick=()=>run(load);
el('export').onclick=()=>run(async()=>save(await request('export',{target:el('target').value}),'patchplan-'+el('target').value));
el('import').onchange=e=>run(async()=>{
  const file=e.target.files[0];e.target.value='';
  if(!file||file.size>48*1024*1024)throw Error('Select a JSON file under 48 MiB.');
  await request('import',{packet:JSON.parse(await file.text())});await load();
});
el('releases').onclick=e=>run(async()=>{
  const {op,actionId:id}=e.target.dataset;if(!op)return;
  if(['revoke','publish'].includes(op)&&!confirm(op+' release '+id+'?'))return;
  const r=await request(op,{id});
  if(op==='download')return save(r,id);
  if(op==='verify')el('notice').textContent='Valid manifest · '+r.target+' · '+r.keyId;
  await load();
});
run(load);
