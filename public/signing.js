import {isDemoMode} from './model.js?v=3.0.0';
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
  const official=p.provider==='official';
  el('officialStatus').hidden=!official;
  el('organizationReleases').hidden=official;
  el('setup').hidden=official;
  if(official){
    el('officialStatus').innerHTML='<p>'+ (p.configured?'Public release policy configured. Every endpoint must independently verify a locally pinned TUF root.':'Official trust is not provisioned. Agent downloads and runtime upgrades are blocked; maintenance continues with the locally installed agent.')+'</p>'+
      table(['Platform','Release','Distribution','Expires','Actions'],p.officialReleases.map(r=>[
        esc(r.target),esc(r.version),esc(r.state)+(r.wave?' · '+esc(r.wave.state):''),r.expires?esc(stamp(r.expires*1000)):'—',
        (r.state==='pending'&&p.requireApproval?'<button class="button" data-official="publish" data-id="'+esc(r.manifest)+'">Approve</button>':'')+
        (['published','pending'].includes(r.state)?'<button class="button" data-official="revoke" data-id="'+esc(r.manifest)+'">Revoke</button>':'')
      ]))+'<p class="muted">Organization Trust is optional: configure an independently managed signing policy at deployment. See docs/OFFICIAL-TRUST.md.</p>';
    el('officialStatus').onclick=e=>run(async()=>{const {official:action,id}=e.target.dataset;if(action&&confirm(action+' this official release?')){await request(action,{id});await load()}});
  }

  el('reviewPanel').hidden=true;
  if(!official)setup(p);
  el('summary').innerHTML=[['Policy',p.tier],['Distribution',p.paused?'Paused':'Open'],['Awaiting review',(official?p.officialReleases:p.releases).filter(r=>r.state==='pending').length],['Expiring in 7 days',p.releases.filter(r=>r.state==='published'&&r.expires*1000<Date.now()+604800000).length]].map(([k,v])=>'<div><small>'+esc(k)+'</small><strong>'+esc(v)+'</strong></div>').join('');
  el('invite').replaceChildren(...p.invites.map(service=>{
    const button=document.createElement('button');button.className='button';button.textContent='Pair '+service;
    button.onclick=()=>run(async()=>save(await request('invite',{service}),'signer-invitation'));
    return button;
  }));
  el('connections').hidden=official;
  el('connections').textContent=p.services.map(s=>s.actor+' · last contact '+stamp(s.seen)).join(' / ')||'No service contact recorded.';
  el('createRequest').disabled=el('validate').disabled=p.mode==='disabled';
  el('profile').replaceChildren(...p.profiles.map(name=>new Option(name,name,false,name===p.profile)));
  el('pause').textContent=p.paused?'Resume distribution':'Pause distribution';
  el('pause').onclick=()=>run(async()=>{
    if(!confirm(el('pause').textContent+' for '+p.profile+'?'))return;
    const result=await request(p.paused?'resume':'pause');await load();
    if(result.secondRequired)el('notice').textContent='Another approver must confirm resuming distribution.';
  });
  el('events').onclick=()=>run(async()=>save(await request('events'),'signing-audit'));
  el('requests').textContent=p.requests.length+' open requests · '+p.requests.map(r=>r.target+' until '+stamp(r.expires*1000)).join(' · ');
  el('policy').textContent=[p.profile,'v'+p.version,p.mode,p.strict?'Independently verified installation required':'',p.tufRequired?'TUF required':'TUF optional',p.tufMirror?'TUF mirror configured':'External TUF repository / no mirror',p.fourEyes?'Two human approvals required':p.dual?'Two administrators required':'',p.deadline?'Deadline '+stamp(p.deadline*1000):''].filter(Boolean).join(' · ');
  el('keys').textContent=p.keys.length?'Ed25519 fingerprints · '+p.keys.join(' · '):'No trusted release key provisioned.';
  el('import').disabled=p.mode==='disabled';
  el('import').parentElement.hidden=p.mode==='disabled';
  el('releases').innerHTML=table(['Target','Version','Manifest ID','State','Expires','Imported by','Actions'],p.releases.map(r=>[
    esc(r.target),esc(r.version),'<details><summary>'+esc(r.id.slice(0,12))+'</summary>'+esc(r.id)+'</details>',esc(r.state)+(!r.currentPolicy?' · Policy changed or approval expired':'')+(r.binding?.renewedFrom?' · Renewed':'')+(r.state==='published'&&r.wave?' · '+esc(r.wave.state)+' · '+r.wave.n+' eligible · '+esc(r.wave.reason):'')+(r.state==='published'&&!r.wave&&r.pilot?' · Pilot only':'')+(p.fourEyes?' · '+r.approvals.length+'/2 '+esc(r.approvals.join(', ')):'')+(r.expires*1000<=Date.now()?' · expired':r.expires*1000<Date.now()+7*86400000?' · expires soon':'')+(!p.keys.includes(r.keyid)?' · untrusted key':''),stamp(r.expires*1000),esc(r.actor),
    r.version!==p.version||r.state==='revoked'?'—':['review',...(r.state==='pending'?['reject']:r.state==='retired'?['restore']:r.state==='published'&&!r.wave&&r.pilot?['promote']:[]),'revoke'].map(a=>'<button class="button" data-action-id="'+esc(r.id)+'" data-op="'+a+'">'+a+'</button>').join(' ')]));
  el('agents').innerHTML=table(['Host','Channel','Local mode','TUF trust (reported)','Last report'],p.agents.map(r=>[esc(r.host),esc(r.channel),esc(r.mode),r.tufSeen?(r.tufReady?'Configured':'Not configured')+' · '+stamp(r.tufSeen):'Unknown',r.seen?stamp(r.seen):'—']));
  el('report').onclick=()=>save(p,'patchplan-signing-report');
}
const run=async fn=>{try{el('notice').textContent='';await fn()}catch(e){el('notice').textContent=e.message}};
el('profile').onchange=()=>{el('signing').hidden=true;run(load)};
el('refresh').onclick=()=>run(load);
el('export').onclick=()=>run(async()=>{
  const target=el('target').value;
  const requestId=el('import').disabled?undefined:(await request('request',{target})).id;
  save(await request('export',{target,requestId}),'patchplan-'+target+'-request');
});
el('import').onchange=e=>run(async()=>{
  const file=e.target.files[0];e.target.value='';
  if(!file||file.size>48*1024*1024)throw Error('Select a JSON file under 48 MiB.');
  const data=JSON.parse(await file.text());
  await request('import',{packet:data.packet||data,requestId:data.requestId,attestation:data.attestation});await load();
});
el('createRequest').onclick=()=>run(async()=>{
  await request('ensure',{target:el('target').value});await load();
});
el('validate').onclick=()=>el('dryFile').click();
el('dryFile').onchange=e=>run(async()=>{
  const file=e.target.files[0];e.target.value='';
  if(!file||file.size>48*1024*1024)throw Error('Select JSON under 48 MiB');
  const data=JSON.parse(await file.text());
  const r=await request('validate',{packet:data.packet||data,requestId:data.requestId,attestation:data.attestation});
  el('notice').textContent='Validation passed. No import or publication. '+r.id;
});
el('releases').onclick=e=>run(async()=>{
  const {op,actionId:id}=e.target.dataset;if(!op)return;
  if(op==='review'){
    const r=await request('review',{id});
    const box=el('reviewPanel');box.hidden=false;
    box.innerHTML='<div class="page-head"><h3>Review '+esc(r.target)+' · '+esc(r.version)+'</h3><button class="button" id="closeReview">Close</button></div>'+
      '<p>Manifest and hashes verified · '+esc(r.id)+'</p><p>Signing key · '+esc(r.keyId)+'</p><p>Build · '+esc(r.commit||'No independent proof')+' · '+esc(r.image||'')+'</p>'+
      '<p>Approvals · '+esc(r.approvals.join(', ')||'None')+'</p><p>Scope · '+esc(r.plan?.members.join(', ')||'Profile assignments')+'</p>'+
      table(['File','Change','SHA-256'],r.files.map(f=>[esc(f.name),f.changed?'New or changed':'Unchanged',esc(f.value)]))+
      '<p>Removed · '+esc(r.removed.join(', ')||'None')+'</p>';
    for(const action of r.actions){
      const b=document.createElement('button');b.className='button';b.textContent=action==='approve'&&r.publishOnApproval&&r.approvals.length===1?'Approve and publish to pilots':action;
      b.onclick=()=>run(async()=>{if(confirm(b.textContent+' '+r.id+'?')){await request(action,{id});await load()}});
      box.append(b);
    }
    el('closeReview').onclick=()=>box.hidden=true;box.scrollIntoView({block:'nearest'});return;
  }
  if(['reject','revoke','publish','approve','restore','promote'].includes(op)&&!confirm(op+' release '+id+'?'))return;
  const r=await request(op,{id});
  if(op==='verify')el('notice').textContent='Valid manifest · '+r.target+' · '+r.keyId;
  await load();
});
run(load);
function setup(p){
  const form=el('wizard'),steps=[...form.querySelectorAll('fieldset')];
  let step=0;
  const input=name=>form.elements.namedItem(name);
  const val=name=>input(name).value.trim();
  const ids=name=>[...form.querySelectorAll('input[name="'+name+'"]:checked')].map(e=>e.value);
  const show=()=>{
    steps.forEach((s,i)=>s.hidden=i!==step);
    el('setupError').textContent='';
    el('stepTitle').textContent='Step '+(step+1)+' of '+steps.length;
    el('back').disabled=step===0;
    el('next').textContent=step===5?'Download policy draft':'Next';
  };
  const draft=()=>{
    const tier=val('tier'),profile=val('profile');
    if(!/^[a-zA-Z0-9_-]{1,48}$/.test(profile))throw Error('Use a short profile ID with letters, digits, underscores or dashes.');
    if(tier==='Standard')return {tier,profile,keys:[],mode:'disabled'};
    const strict=tier==='Enterprise Strict',key=val('key'),builder=val('builder'),provider=val('provider');
    const validKey=k=>/^[a-zA-Z0-9+/]{43}=$/.test(k)&&btoa(atob(k))===k;
    if(!validKey(key)||strict&&(!validKey(builder)||builder===key))throw Error('Check public keys in step 2.');
    const approvers=val('reviewers').split(',').map(a=>a.trim()).filter(Boolean);
    if(approvers.some(a=>/^svc:/i.test(a))||new Set(approvers.map(a=>a.toLowerCase())).size<(strict?2:1))throw Error('Provide distinct personal approvers in step 4.');
    const services=provider==='Manual'?[]:['deployment','signer'].map((role,i)=>({role,pairing:role==='signer',id:val(i?'service':'deploy'),expires:Math.floor(Date.now()/1000)+90*86400}));
    if(services.some(s=>!/^svc:[a-z0-9_-]{1,60}$/.test(s.id))||services.length&&services[0].id===services[1].id)throw Error('Use two distinct svc: identities in step 3.');
    const members=ids('member'),pilot=ids('pilot'),target=val('target');
    if((strict&&!pilot.length)||(members.length&&!pilot.length)||pilot.some(h=>!members.includes(h)))throw Error('Select at least one pilot inside the rollout scope in step 5.');
    const out={tier,profile,mode:'enforced',tufRequired:input('tufRequired').checked,provider,keys:[key],fourEyes:strict,approvers,services,approvalDays:+val('days'),publishOnApproval:strict&&input('publish').checked,autoRenew:strict&&input('renew').checked};
    if(strict||services.length){
      if(!/^[a-f0-9]{40,64}$/.test(val('commit'))||!/^[a-f0-9]{64}$/.test(val('image')))throw Error('Check the approved commit and image digest in step 3.');
      Object.assign(out,{commit:val('commit'),imageDigest:val('image')});
    }
    if(strict)out.builderKey=builder;
    if(pilot.length){
      out.pilots={[target]:pilot};
      out.waves={[target]:{members,batch:+val('batch'),minutes:+val('minutes')}};
    }
    return out;
  };
  function renderHosts(){
    const windows=val('target').startsWith('windows');
    const hosts=new Map(p.agents.filter(a=>(a.channel!=='linux')===windows).map(a=>[a.id,a.host]));
    el('scopeHosts').innerHTML=table(['Host','Include','Pilot'],[...hosts].map(([id,name])=>[esc(name),...['member','pilot'].map(k=>'<input type="checkbox" name="'+k+'" aria-label="'+k+' '+esc(name)+'" value="'+esc(id)+'">')]));
  }
  input('target').onchange=renderHosts;
  el('setup').onclick=()=>{form.reset();step=0;form.hidden=false;renderHosts();show()};
  el('cancel').onclick=()=>form.hidden=true;
  el('back').onclick=()=>{step=Math.max(0,step-1);show()};
  form.onsubmit=e=>e.preventDefault();
  el('next').onclick=()=>{
    try{
      if(![...steps[step].querySelectorAll('input')].every(i=>i.reportValidity()))return;
      if(step===5){save(JSON.parse(el('draft').textContent),'signing-policy');return}
      if(step===4)el('draft').textContent=JSON.stringify(draft(),null,2);
      step++;show();
    }catch(e){el('setupError').textContent=e.message}
  };
  form.hidden=true;
}
