import { timeZone } from '/workspace-timezone.js';
import { canRefreshInBackground, startAutoRefresh } from './auto-refresh.js';
import { jobStatus, oses, states, agents, errors, guide, empty, keyFor, id, agentStatus, nextStep, outcome, runnerContact, guideTaskKey, importCsv, csvCell, example, normalizeWorkspace, isDemoMode } from './model.js?v=3.0.0';

import {icon,renderNavigation,views} from './navigation.js?v=3.0.0';
const esc = value => String(value ?? '').replace(/[&<>"']/g, char => ({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[char]));
const $ = selector => document.querySelector(selector);
const dateFormat = new Intl.DateTimeFormat('en-GB', { dateStyle:'short', timeStyle:'short', timeZone });
const fmt = value => value ? dateFormat.format(new Date(value)) : '—';
function localTime(value) {
  if (!value) return '';
  const date = new Date(value);
  if (!Number.isFinite(date.getTime())) return '';
  return new Date(date.getTime()-date.getTimezoneOffset()*60000).toISOString().slice(0,16);
}
const readTime = value => value ? new Date(value).toISOString() : '';
const tones = {
  Planned:'neutral', Started:'blue', Installed:'blue', Verified:'green', Failed:'red', 'Action required':'amber', 'Verification pending':'amber',
  'Awaiting first contact':'blue', 'Awaiting inventory':'amber', 'Maintenance in progress':'blue',
  'Restart required':'amber', 'Channel needs attention':'amber', Reporting:'green', 'Missing agent':'amber', 'Not reporting':'red', Unknown:'neutral'
};
const tag = (label, tone = tones[label] ?? 'neutral') => '<span class="tag '+tone+'"><i></i>'+esc(label)+'</span>';
const btn = (label, action, glyph, kind = '') => '<button type="button" class="button '+kind+'" data-action="'+action+'">'+(glyph ? icon(glyph,17) : '')+esc(label)+'</button>';
import {operationsTabs,refreshed} from './workspace.js?v=3.0.0';
const currentRoute = () => {
  const route = location.hash.slice(1);
  return route === 'issues' ? 'agents' : views.has(route) ? route : 'overview';
};
let view = currentRoute();
let demo = isDemoMode();
let exampleData = example(), liveData = empty(), revision = 0, liveReady = false, loadError = '', busy = false;
const sampleHostIds = new Set(exampleData.hosts.map(host=>host.id));
let filters = {}, hostPage = 1, groupBy = '', searchQuery = '', historyPage = 1;
let toastTimer,lastWorkspaceRead;
const data = () => demo ? exampleData : liveData;
const dashboards = { live:{}, demo:{} };
const currentDashboard = () => dashboards[demo?'demo':'live'];
let rolloutCheckedAt = 0, rolloutError = false;
let hostRemovals = [], rebootRequired = new Set(), liveRollout = new Map();
let securityInfo;
let agentAutoUpdate = false;
let contactCheckedAt = 0, rolloutFilter = history.state?.rolloutFilter||'';
const rolloutScope={team:'',system:'',...history.state?.rolloutScope};
let agentTargetRelease;
let agentContacts = null, contactLoad = null, contactError = '';
const channelName = { linux:'Linux', 'windows-update':'Windows Update', winget:'WinGet', trivy:'Trivy' };
const agentViewStates = [...agents.slice(0,3), 'Awaiting first contact', 'Channel needs attention', 'Unknown'];
function contact(h) {
  if (demo) return { status:agentStatus(h, data().threshold), lastSeen:Date.parse(h.report) || 0 };
  const runners=agentContacts?.get(h.id);
  if (!runners?.length) return runnerContact(agentContacts ? [] : null,data().threshold);
  const required=h.os==='Windows'?'windows-update':'linux';
  const expected=[...new Set([required,...runners.map(row=>row.channel)])];
  const states=expected.map(channel=>channelContact(runners.find(row=>row.channel===channel)));
  const lastSeen=Math.max(...states.map(state=>state.lastSeen));
  if (states.every(state=>state.status==='Reporting')) return {status:'Reporting',lastSeen};
  if (states.every(state=>state.status===states[0].status)) return {status:states[0].status,lastSeen};
  return {status:'Channel needs attention',lastSeen};
}
function channelContact(runner) {
  if (runner && !runner.last_seen) return {status:'Awaiting first contact',lastSeen:0};
  return runnerContact(agentContacts ? (runner ? [runner] : []) : null,data().threshold);
}
function refreshContacts(background = false) {
  if (contactLoad) return contactLoad;
  contactLoad = (async () => {
    try {
      const response = await fetch(demo?'/api/demo/agents':'/api/schedule/agents');
      if (!response.ok) throw new Error('Could not load agent contact information.');
      const { runners, agentsAutoUpdate, agentRelease } = await response.json();
      agentAutoUpdate = agentsAutoUpdate;
      agentTargetRelease = agentRelease;
      const indexed = new Map();
      for (const runner of runners) {
        if (!indexed.has(runner.host)) indexed.set(runner.host, []);
        indexed.get(runner.host).push(runner);
      }
      agentContacts = indexed; contactCheckedAt = Date.now();
      contactError = '';
    } catch (error) {
      contactError = 'Agent contact could not be refreshed.'+(contactCheckedAt?' Last successful refresh '+fmt(contactCheckedAt)+'.':'');
    } finally { contactLoad = null; }
  })();
  return contactLoad;
}

async function updateContacts() {
  await refreshContacts();
  if (view === 'agents') render();
}

function notify(message) {
  $('#toast').textContent = message;
  $('#toast').classList.add('visible');
  clearTimeout(toastTimer);
  toastTimer = setTimeout(() => $('#toast').classList.remove('visible'), 6000);
}

async function refreshSecurity() {
  try {
    const response=await fetch('/api/security');
    securityInfo=response.ok ? await response.json() : undefined;
  } catch { securityInfo=undefined; }
}

async function refreshRemovals() {
  const response = await fetch('/api/schedule/host-removal');
  if (response.ok) hostRemovals = (await response.json()).removals;
}
async function refreshRollout() {
  try {
    const response = await fetch('/api/schedule/rollout');
    if (response.ok) {
      const result = await response.json();
      rebootRequired = new Set(result.rebootRequired);
      liveRollout = new Map(result.statuses.map(status=>[status.host,status]));
      rolloutCheckedAt = Date.now();
      rolloutError = false;
    } else rolloutError = true;
  } catch { rolloutError = true; }
}
async function load() {
  if (demo) { if(view==='history')render(); if (view === 'overview') await refreshDashboard(); if(view==='agents') await refreshContacts(); return; }
  try {
    const response = await fetch('/api/workspace');
    const payload = await response.json();
    if (!response.ok) throw new Error(payload.message);
    revision = payload.revision;
    lastWorkspaceRead=Date.now();
    liveData = normalizeWorkspace(payload.data ?? {...empty(),threshold:payload.contactThreshold??48});
    liveReady = true;
    loadError = '';
  } catch (error) {
    loadError = error.message || 'The database is unavailable.';
  }
  if (!demo && liveReady) await Promise.all([refreshSecurity(),refreshRemovals().catch(()=>{})]);
  if (!demo && liveReady && view === 'agents') await refreshContacts();
  if (!demo && liveReady && view === 'hosts') await refreshRollout();
  if (!demo && liveReady && view === 'guide') await Promise.all([refreshRollout(),refreshContacts()]);
  render();
  if (!demo && liveReady && view === 'overview') await refreshDashboard();
}

async function commit(change, event) {
  if (busy) throw new Error('An update is already being saved.');
  if (!demo && !liveReady) throw new Error('Load the workspace before saving.');
  const draft = structuredClone(data());
  change(draft);
  if (event) draft.history.unshift({ time:new Date().toISOString(), ...event });
  if (demo) {
    exampleData = draft;
    return;
  }
  busy = true;
  try {
    const response = await fetch('/api/workspace', { method:'PUT', headers:{'Content-Type':'application/json'}, body:JSON.stringify({revision, data:draft}) });
    const result = await response.json();
    if (!response.ok) throw new Error(result.message || 'Could not save your changes.');
    liveData = draft;
    revision = result.revision;
  } finally { busy = false; }
}

const field = (label, control, full = false) => '<label class="field'+(full?' full':'')+'"><span>'+esc(label)+'</span>'+control+'</label>';
const input = (name, value = '', options = '') => '<input name="'+name+'" value="'+esc(value)+'" '+options+'>';
const area = (name, value = '', options = '') => '<textarea name="'+name+'" rows="3" '+options+'>'+esc(value)+'</textarea>';
const option = (label, value, current) => '<option value="'+esc(value)+'"'+(value===current?' selected':'')+'>'+esc(label)+'</option>';
const select = (name, options, val, attrs = '') => '<select name="'+name+'" '+attrs+'>'+options.map(v => Array.isArray(v)?option(v[0],v[1],val):option(v,v,val)).join('')+'</select>';
const values = (items, key) => [...new Set(items.map(item => item[key]).filter(Boolean))].sort((a,b) => a.localeCompare(b,'en'));
const emptyState = (glyph, title, note, action = '') => '<div class="empty">'+icon(glyph,26)+'<strong>'+esc(title)+'</strong><p>'+esc(note)+'</p>'+action+'</div>';
const panelTitle = (title, text = '', action = '') => '<div class="panel-head"><div><h2>'+esc(title)+'</h2>'+(text?'<p>'+esc(text)+'</p>':'')+'</div>'+action+'</div>';
function go(route, preset = {}) {
  if(route!==view)history.replaceState({...history.state,selection:{filters,hostPage,groupBy,searchQuery,historyPage}},'');
  view = route;
  filters = preset;
  hostPage = 1;
  searchQuery = '';
  groupBy = '';
  historyPage = 1;
  document.body.classList.remove('menu-open');
  if (location.hash !== '#'+route) history.pushState(null,'','/#'+route);
  render();
  window.scrollTo(0,0);
  if ((demo || liveReady) && route === 'agents') updateContacts();
  if (!demo && liveReady && route === 'hosts') {
    refreshRollout().then(()=>{ if (!demo && view === 'hosts') updateHostResults(); });
  }
  if (!demo && liveReady && route === 'guide') refreshRolloutView();
  if ((demo || liveReady) && route === 'overview') refreshDashboard();
}
function header(title, text, actions = '') {
  return '<div class="page-head"><div><h1>'+esc(title)+'</h1><p>'+esc(text)+'</p></div><div class="actions">'+actions+'</div></div>';
}
function render() {
  renderNavigation(view,demo,securityInfo,liveReady);
  const target = $('#content');
  if (!demo && !liveReady) {
    target.innerHTML = header('Live workspace', 'Inventory and documentation for your patch rollout.')+
      '<section class="panel">'+emptyState(loadError?'alert':'clock',loadError?'Could not load the workspace':'Loading workspace',loadError,loadError?btn('Try again','reload','history','primary'):'')+'</section>';
    return;
  }
  const renderer = { overview, hosts:inventory, agents:agentView, guide:guideView, history:historyView };
  target.innerHTML = renderer[view]();
  if(view==='history')historyTimeline();
  if(liveReady||demo)refreshed(view==='overview'?currentDashboard().data?.serverTime:view==='guide'?rolloutCheckedAt:view==='agents'?contactCheckedAt:lastWorkspaceRead);
}

function metrics(items) {
  return '<div class="metrics">'+items.map(([label, count, detail, glyph, tone, action]) =>
    '<'+(action?'button type="button" data-action="'+action+'"':'div')+' class="metric">'+
      '<span class="metric-icon '+tone+'">'+icon(glyph,21)+'</span><span class="metric-body"><span class="metric-label">'+esc(label)+'</span><strong>'+count+'</strong><small>'+esc(detail)+'</small></span>'+
      (action?'<span class="metric-go">'+icon('chevron',16)+'</span>':'')+'</'+(action?'button':'div')+'>').join('')+'</div>';
}

function refreshDashboard(background = false) {
  const state = currentDashboard();
  if (state.loading) return state.loading;
  state.loading = (async () => {
    try {
      const response = await fetch(demo?'/api/demo/overview':'/api/schedule/overview');
      if (!response.ok) throw new Error();
      state.data = await response.json();
      if(!demo){
        const paths=['operations','findings?severity=CRITICAL','patches?state=offered&security=1',''];
        const [ops,critical,patch,jobs]=await Promise.all(paths.map(p=>fetch('/api/schedule'+(p?'/'+p:'')).then(r=>r.ok?r.json():null).catch(()=>null)));
        state.data.detail={ops,critical,patch,jobs};
      }
      state.error = '';
    } catch {
      if (background) return;
      state.error = 'Could not refresh the patch overview.';
    } finally { state.loading = null; }
    if (view === 'overview' && currentDashboard() === state) {
      if (!background) render();
      else if (canRefreshInBackground()) {$('#content').innerHTML = overview();refreshed();}
    }
  })();
  return state.loading;
}

function overview() {
  const {data:dashboard,error:dashboardError}=currentDashboard();
  const title = header('Overview','Host counts, patch status and operating system distribution.',btn('Refresh','refresh-dashboard','history'));
  const message = (demo ? '<p class="scheduler-message">Demo mode · Sample patch status and OS versions.</p>' : '')+
    (dashboardError ? '<p class="scheduler-message" role="status">'+esc(dashboardError)+'</p>' : '');
  if (!dashboard) return title+message+'<section class="panel">'+emptyState(dashboardError?'alert':'clock',
    dashboardError?'Patch status is unavailable':'Loading patch status','')+'</section>';
  const {stats,systems,serverTime} = dashboard;
  const number = new Intl.NumberFormat('en-GB');
  const percent = new Intl.NumberFormat('en-GB',{style:'percent',maximumFractionDigits:1});
  const portion = count => stats.total ? count/stats.total : 0;
  const patchLevels = [
    ['Updates available',stats.pending,'amber'],
    ['Fully updated',stats.clear,'green'],
    ['Inventory incomplete',stats.incomplete,'amber']
  ];
  const distribution = systems.map(system=>'<tr class="os-family"><th scope="row">'+esc(system.os)+'</th><td>'+number.format(system.total)+'</td><td>'+
    '<div class="os-share"><span>'+percent.format(portion(system.total))+'</span><div class="os-track" aria-hidden="true"><div style="width:'+100*portion(system.total)+'%"></div></div></div></td></tr>'+
    system.versions.map(row=>'<tr><th scope="row" class="os-version">'+esc(row.name===system.os ? row.version :
      row.name+(row.version==='Unknown version'||row.name.includes(row.version)?'':' · '+row.version))+'</th><td>'+number.format(row.count)+'</td>'+
      '<td>'+percent.format(portion(row.count))+'</td></tr>').join('')).join('');
  return title+message+metrics([
    ['Total hosts',number.format(stats.total),'Registered in host inventory','server','blue','all-hosts'],
    ...patchLevels.map(([label,count,tone],i)=>[label,number.format(count),
      [number.format(stats.offers)+' update offers across hosts'+(stats.awaitingScan?' · '+number.format(stats.awaitingScan)+' awaiting a new scan':''),'Current scans show no updates','Missing, failed, stale or incomplete scans'][i],
      ['box','shield','info'][i],tone,['open-patches','clear-hosts','hosts-with-incomplete-inventory'][i]])
  ])+insights(dashboard.detail)+'<p class="muted">Scans are current for 12 hours. All registered update channels must report before a host can be marked clear.'+
    '</p><section class="panel space-top">'+panelTitle('Operating systems and versions','Shows the reported OS when available and the recorded OS otherwise.')+
    (distribution?'<div class="table-wrap"><table class="os-table"><thead><tr><th scope="col">Operating system / version</th><th scope="col">Hosts</th><th scope="col">Share of all hosts</th></tr></thead><tbody>'+distribution+'</tbody></table></div>':
    emptyState('server','No registered hosts',''))+'</section>';
}

function rolloutFor(host) {
  if (demo) return host;
  return liveRollout.get(host.id) ?? {state:'Unknown',reason:'Automatic rollout status is unavailable.'};
}

function reportedOsVersion(host) {
  const snapshot = liveRollout.get(host.id);
  if (demo || snapshot?.os!==host.os) return '';
  const name = snapshot.reportedOsName?.trim();
  const version = snapshot.reportedOsVersion?.trim();
  if (!name) return version || '';
  if (!version || name.includes(version)) return name;
  return name+' '+version;
}
const displayedOsVersion = host => reportedOsVersion(host) || host.osVersion;

function getHosts() {
  const d = data(), query = searchQuery.trim().toLocaleLowerCase('en');
  return d.hosts.filter(h => {
    return (!filters.host||filters.host===h.id)&&(!query || [h.name,h.os,displayedOsVersion(h),h.site,h.env,h.group,h.team,h.system].some(value=>String(value??'').toLocaleLowerCase('en').includes(query))) &&
      (!filters.os || h.os===filters.os) && (!filters.site||h.site===filters.site) && (!filters.env||h.env===filters.env) &&
      (!filters.team||h.team===filters.team) && (!filters.system||h.system===filters.system) && (!filters.group||h.group===filters.group) && (!filters.agent||contact(h).status===filters.agent) &&
      (!filters.channel || (agentContacts?.get(h.id) ?? []).some(runner=>filters.channel==='trivy'?runner.trivyAvailable:runner.channel===filters.channel)) &&
      (!filters.errorType||h.errorType===filters.errorType) &&
      (!filters.state||(removalStatus(h)?'Removal pending':rolloutFor(h).state)===filters.state);
  });
}
function filterBar(items) {
  const fields = [['Operating system','os',oses],['Site','site',values(items,'site')],['Environment','env',values(items,'env')],['Host group','group',values(items,'group')],
    ['Team','team',values(items,'team')],['System','system',values(items,'system')],
    ...(view === 'agents' ? [['All hosts','host',items.map(h=>[h.name,h.id])],['Agent status','agent',agentViewStates],['Channel','channel',Object.entries(channelName).map(([id,label])=>[label,id])]] : [['Error type','errorType',errors],['Rollout status','state',demo?states:[...states,'Awaiting first contact','Awaiting inventory','Maintenance in progress','Restart required','Verification pending','Removal pending','Unknown']]])];
  return savedControls()+'<div class="filter-bar"><label class="search">'+icon('search',17)+'<input type="search" id="host-search" placeholder="Search hosts…" aria-label="Search hosts" value="'+esc(searchQuery)+'"></label>'+
    '<div class="filter-controls">'+fields.map(([label,k,options])=>select('filter-'+k,[[label,''],...options],filters[k]??'','data-filter="'+k+'" aria-label="'+label+'"')).join('')+'</div>'+
    '<div class="filter-end">'+(view === 'hosts' ? select('group-by',[['Group by',''],['Operating system','os'],['Environment','env'],['Site','site'],['Host group','group'],['Team','team'],['System','system']],groupBy,'id="group-by" aria-label="Group hosts"'):'')+
    (Object.values(filters).some(Boolean)||searchQuery?btn('Clear filters','clear-filters','close','subtle'):'')+'</div></div>';
}
function removalStatus(host) {
  const work = demo ? [] : hostRemovals.filter(row=>row.host===host.id);
  if (!work.length) return '';
  const labels={waiting:'Local cleanup required',upgrade:'Local cleanup required',sent:'Awaiting confirmation',done:'Agent removed',failed:'Cleanup failed'};
  return tag('Removal pending','amber')+work.map(row=>'<small>'+esc(channelName[row.channel] || row.channel)+
    ' · '+esc(labels[row.state] || row.state)+(row.detail?' · '+esc(row.detail):'')+'</small>').join('');
}
function hostDeleteControl(host) {
  const role = securityInfo?.role;
  const reason = demo ? 'Open the live workspace to delete hosts.' :
    !role ? 'Could not verify access. Refresh Host inventory.' :
    role!=='admin' ? 'Administrator access is required.' : '';
  return '<span class="host-delete-control"><button type="button" class="button danger" data-action="remove-host:'+esc(host.id)+'"'+
    (reason?' disabled':'')+'>Delete host</button>'+(reason?'<small>'+esc(reason)+'</small>':'')+'</span>';
}
async function queueInventoryScanForm(host) {
  if (!host || demo || !['admin','operator'].includes(securityInfo?.role)) return;
  try {
    const response=await fetch('/api/schedule/inventory?host='+encodeURIComponent(host.id));
    const detail=await response.json();
    if (!response.ok) throw new Error(detail.message || 'Could not load registered agent channels.');
    const channels=detail.channels ?? [];
    if (!channels.length) {
      showDialog('Queue inventory scan · '+host.name,'A registered agent is required before Patchplan can request a scan.',
        '<p>No eligible agent channel is registered for this host.</p>','',null);
      return;
    }
    const rows=channels.map(item=>{
      const label=channelName[item.id] || item.id;
      const state=[];
      if (item.scanRequested!=null) state.push('Queued since '+fmt(item.scanRequested));
      if (item.scanStartedAt!=null) state.push('Scan started · '+fmt(item.scanStartedAt)+' · awaiting report');
      else if (item.scanOfferedAt!=null) state.push('Offered to agent · '+fmt(item.scanOfferedAt));
      else if (item.scanRequested!=null && item.lastContact>item.scanRequested) state.push('Agent contacted · waiting for scan start');
      if (item.scanError) state.push('Last scan failed · '+fmt(item.scanErrorAt)+' · '+item.scanError);
      else if (item.scanRequested==null) state.push(item.lastScan?'Last inventory · '+fmt(item.lastScan):'First inventory');
      return '<label class="picker-row"><input type="checkbox" name="channel" value="'+esc(item.id)+'" checked> <b>'+esc(label)+'</b><small>'+esc(state.join(' · '))+'</small></label>';
    }).join('');
    showDialog('Queue inventory scan · '+host.name,
      'Choose the registered package channels to rescan. The request runs when each agent next contacts Patchplan.',
      rows+'<p class="muted">This refreshes package inventory and update offers. It does not install updates or restart the host.</p>',
      'Queue scan',async form=>{
        const selected=form.getAll('channel');
        if (!selected.length) throw new Error('Select at least one agent channel.');
        const queued=await fetch('/api/schedule/inventory/rescan',{method:'POST',headers:{'Content-Type':'application/json'},
          body:JSON.stringify({host:host.id,channels:selected})});
        const result=await queued.json();
        if (!queued.ok) throw new Error(result.message || 'Could not queue inventory scans.');
        await load();
        const requeued=new Set(result.requeued ?? []);
        const refreshed=selected.filter(channel=>requeued.has(channel)).map(channel=>channelName[channel] || channel);
        const newlyQueued=selected.filter(channel=>!requeued.has(channel)).map(channel=>channelName[channel] || channel);
        const details=[refreshed.length?'request refreshed for '+refreshed.join(' and '):'',
          newlyQueued.length?'queued for '+newlyQueued.join(' and '):''].filter(Boolean).join('; ');
        return 'Inventory scan '+details+'. It will run when the agent next contacts Patchplan.';
      });
  } catch(error) { notify(error.message || 'Could not queue an inventory scan.'); }
}
function hostTable(items) {
  if (!items.length) return '<div id="host-results">'+emptyState('server','No matching hosts',data().hosts.length?'Adjust the filters to see more hosts.':'Add a host or import your inventory.',data().hosts.length||view!=='hosts'?'':btn('Add host','host-new','plus','primary'))+'</div>';
  const limit = 25;
  const sorted = groupBy ? [...items].sort((a,b)=>(a[groupBy]||'').localeCompare(b[groupBy]||'','en')) : items;
  const maxPage = Math.ceil(items.length/limit);
  const currentPage = Math.min(hostPage,maxPage);
  const start = (currentPage - 1)*limit;
  const pageItems = sorted.slice(start,start+limit);
  const rows = pageItems.map((h,i) => {
    if (view === 'agents') return agentRow(h);
    const groupRow = groupBy && (i===0||(pageItems[i-1][groupBy]||'')!==(h[groupBy]||'')) ? '<tr class="group-row"><th colspan="7" scope="rowgroup">'+esc(h[groupBy]||'Unassigned')+'</th></tr>' : '';
    const removal = removalStatus(h);
    const rollout = rolloutFor(h);
    const restart = !demo && !removal && rebootRequired.has(h.id)
      ? '<small class="host-reboot-status">Restart required</small>' : '';
    return groupRow + '<tr><td><button class="text-btn host-link" data-action="host:'+esc(h.id)+'"><span class="host-icon '+esc(h.os.toLowerCase())+'">'+icon(h.os==='Windows'?'windows':'linux',16)+'</span><b>'+esc(h.name)+'</b></button>'+restart+'</td>'+
      '<td><b class="cell-major">'+esc(h.os)+'</b><small>'+esc(displayedOsVersion(h))+'</small></td><td><b class="cell-major">'+esc(h.env)+'</b><small>'+esc(h.site)+'</small></td>'+
      '<td>'+esc(h.group)+[ ['Team',h.team],['System',h.system] ].filter(([,v])=>v).map(([label,v])=>'<small>'+label+': '+esc(v)+'</small>').join('')+'</td><td>'+(removal || '<span title="'+esc(rollout.reason)+'">'+tag(rollout.state)+'</span>')+'</td><td class="next-cell">'+esc(rollout.nextAction || h.next || '—')+'</td><td class="time-cell">'+fmt(rollout.verified)+'</td></tr>';
  }).join('');
  return '<div id="host-results"><div class="table-wrap"><table><thead><tr><th>Hostname</th>'+(view === 'agents' ? '<th>Agent status</th><th class="agent-channel-column">Channel</th><th class="agent-channel-column">Channel</th><th>Actions</th>' : '<th>Operating system</th><th>Environment / site</th><th>Host group</th><th>Rollout status</th><th>Next action</th><th>Verified</th>')+'</tr></thead><tbody>'+rows+'</tbody></table></div>'+
    pager(currentPage,maxPage,'host-page',(start+1)+'–'+(start+pageItems.length)+' of '+items.length+' hosts')+'</div>';
}
const pager = (current,total,action,label) => '<div class="table-foot"><span>'+esc(label)+'</span><div class="actions"><button type="button" class="button" data-action="'+action+':'+(current-1)+'" '+(current<=1?'disabled':'')+'>Previous</button><button type="button" class="button" data-action="'+action+':'+(current+1)+'" '+(current>=total?'disabled':'')+'>Next</button></div></div>';
function inventory() {
  const d = data();
  return header('Host inventory','Manage hosts and track each one from planning through verification.',btn('Refresh','reload','history')+btn('Export CSV','export','download')+btn('Import CSV','import','upload')+btn('Bulk edit','hosts-bulk','layers')+btn('Add host','host-new','plus','primary'))+
    '<section class="panel inventory">'+panelTitle('Inventoried hosts','Search, filter or group by operating system, environment, site, host group, team or system.')+
    filterBar(d.hosts)+hostTable(getHosts())+'</section>';
}
function agentView() {
  const d = data(), agentCounts = agentViewStates.map(a => d.hosts.filter(h=>contact(h).status===a).length);
  return header('Agent status','Identify hosts with missing agents, stale contact or unknown status.',btn('Install agent','agent-install','download')+btn('Refresh','refresh-contacts','history')+(securityInfo?.role==='admin'?'<a class="button" href="/settings?tab=agents">Agent settings</a>':''))+
    (!demo && contactError ? '<p class="scheduler-message" role="status">'+esc(contactError)+'</p>' : '')+
    metrics(agentViewStates.map((a,i)=>[a,agentCounts[i],
      ['All expected channels contacted recently','No registered agent','Last contact exceeds the threshold','Registered agent has yet to connect','Expected channels have different contact states','Contact status unavailable'][i],
      ['activity','server','alert','clock','alert','info'][i],['green','amber','red','blue','amber','blue'][i],'agent-filter:'+i]))+
    '<section class="panel inventory">'+panelTitle('Agent inventory',demo?'Demo mode displays sample agent reports.':'Versions are reported per agent channel. Automatic updates are '+(agentAutoUpdate?'enabled.':'disabled.')+(agentTargetRelease?' Server release '+agentTargetRelease+'.':''))+filterBar(d.hosts)+hostTable(getHosts())+'</section>';
}
function permissionBadge(p){
  if(!p||contactError||p.state==='unknown')return tag('Awaiting report','neutral');
  if(p.state==='stale'||Date.now()-contactCheckedAt>300000)return tag('Stale report','amber');
  if(p.state==='review')return tag('Review permissions','amber');
  return p.state==='match'?tag('Reported match','blue'):tag('No baseline','neutral');
}
async function agentPermissions(host){
  if(!host||demo)return;
  showDialog('Permissions · '+host.name,'Read-only snapshot. Local policy is managed on the host.','<div id="permission-detail">Refreshing…</div>','',null);
  const el=$('#permission-detail');
  dialog.querySelector('footer button').textContent='Close';
  await refreshContacts();
  if(!el.isConnected)return;
  if(contactError){el.textContent='Unable to refresh permissions. No cached permissions displayed.';return}
  const runners=agentContacts?.get(host.id)||[];
  const state=v=>v===true?tag('Allowed','blue'):v===false?tag('Blocked','neutral'):'—';
  const lines=[['patch','Targeted patch'],['bulk','Update all'],['reboot','Restart'],['remove','Remove agent'],['update','Agent update']];
  el.innerHTML='<p>Patchplan role · <b>'+esc(securityInfo?.role||'Unknown')+'</b> · '+esc(securityInfo?.mode)+' · '+fmt(contactCheckedAt)+'</p>'+
    (runners.length?runners.map(r=>{
      const p=r.permissions||{},v=p.values;
      const integrity=['restricted','managed'].includes(p.profile)?'Local file check reported · verify independently':'Unknown or inactive';
      const title='<h3>'+esc(channelName[r.channel])+' '+permissionBadge(p)+'</h3><p>Deployment · '+esc(r.deployment||'unknown')+' · Agent profile · '+esc(p.agentProfile||'unknown')+' · Guard profile · '+esc(p.profile||'unknown')+' · '+integrity+'</p>'+(p.guardStatus?'<p class="muted">Guard: '+esc(p.guardStatus)+'</p>':'');
      const detail='<p>'+esc(r.agent_version||'Version unknown')+' · '+(p.at?'Report '+fmt(p.at):'No current HTTPS report')+'</p>';
      if(!v)return title+detail+'<p>Local permissions unknown. Wait for a new report from a compatible agent.</p>';
      const row=(k,label)=>{
        const na=r.channel==='winget'&&k==='reboot';
        const access=k==='remove'||k==='update'?false:p.canSchedule;
        const changed=p.differences.includes(k);
        return '<tr><td>'+label+(changed?' '+tag('Differs','amber'):'')+'</td><td>'+(na?'—':state(access))+'</td><td>'+(na?'—':state(v[k]))+'</td><td>'+(na?'—':state(p.expected?.[k]))+'</td></tr>';
      };
      return title+detail+'<p>Reported account · <b>'+esc(v.account)+'</b>'+(p.differences.includes('account')?' · Expected '+esc(p.expected.account):'')+
        ' · TUF '+(v.tuf?'reported ready':'not ready')+(p.tufRequired?' (required)':'')+(p.differences.includes('tuf')?' · Expected '+(p.expected.tuf?'ready':'off'):'')+'</p>'+
        '<div class="table-wrap"><table class="permissions-table"><thead><tr><th>Action</th><th>Your role</th><th>Agent policy</th><th>Expected</th></tr></thead><tbody>'+lines.map(x=>row(...x)).join('')+'</tbody></table></div>';
    }).join(''):'<p>No agent registered.</p>')+
    '<p>Your role shows request access for this host. Agent policy shows local switches. Release trust, maintenance windows and OS permissions can still prevent execution.</p><p>Fresh reported denials block scheduling, but positive reports never authorize jobs. Self-reported over HTTPS; not attestation of code or OS rights. Reopen to refresh.</p>';
}

function agentRow(host) {
  const summary = contact(host);
  const runners = agentContacts?.get(host.id) ?? [];
  const admin = !demo && securityInfo?.role==='admin';
  const channelIds = host.os==='Windows' ? ['windows-update','winget'] : ['linux'];
  const [primaryChannel, secondaryChannel] = channelIds.map(channel=>{
    const runner = runners.find(entry=>entry.channel===channel);
    const status = channelContact(runner);
    const updateStatus = runner?.local_controller?'Local update route':({external:'External deployment',migration:'Inventory only · upgrade locally',blocked:'Unsupported · local replacement required'})[runner?.deployment];
    return '<div class="agent-channel"><b>'+esc(channelName[channel])+'</b>'+
      '<div class="agent-channel-status">'+tag(status.status)+'<div class="agent-channel-details">'+
      (runner ? '<small>'+esc(runner.agent_version || 'Version unreported')+
        (updateStatus?' · '+esc(updateStatus):'')+'</small>' : '')+
      (admin&&runner?.deployment==='external'&&runner.local_controller&&channel!=='winget'?btn(runner.release_check?'Check requested':'Request local check','agent-check:'+host.id,'history'):'')+
      (status.lastSeen ? '<small>Last contact '+fmt(status.lastSeen)+'</small>' : '')+'</div></div>'+
      '</div>';
  });
  const trivy = !demo && host.os==='Linux' ? runners.find(runner=>runner.channel==='linux') : null;
  const scanner = trivy ? '<div class="agent-channel"><b>Trivy</b><div class="agent-channel-status">'+
    (trivy.trivyAvailable ? tag(trivy.trivyStatus || 'Not scanned',({Completed:'green',Scanning:'blue',Queued:'amber',Failed:'red','Partial results':'amber','Coverage unverified':'amber'})[trivy.trivyStatus]) : '<small>'+esc(trivy.trivyCapabilityStatus==='awaiting'?'Awaiting agent capability report':'Scan capability unavailable')+'</small>')+
    '<a class="text-btn" href="/vulnerabilities?host='+encodeURIComponent(host.id)+'">Scan results</a></div></div>' : '';
  return '<tr><td><button type="button" class="text-btn" data-action="agent-host:'+esc(host.id)+'"><b>'+
    esc(host.name)+'</b></button><small>'+esc(host.os+' · '+host.site)+'</small></td><td>'+
    tag(summary.status)+'</td><td>'+primaryChannel+'</td><td>'+(secondaryChannel || scanner || '—')+'</td><td>'+
    (!demo?btn('Permissions','agent-permissions:'+esc(host.id),'shield')+(runners.some(r=>r.permissions?.state==='review')?tag('Review','amber'):''):'')+
    btn('Agent logs','agent-logs:'+host.id,'history')+(admin?'<button type="button" class="button" data-action="agent-token:'+esc(host.id)+'">Manage token</button>':'')+'</td></tr>';
}

const isAlpineHost = (os, version) => os==='Linux' && /\balpine\b/i.test(version || '');
const alpinePrerequisites = () => '<p>Run as root on the Alpine host to install the prerequisites.</p>'+
  '<pre class="preline">apk add bash python3 util-linux shadow musl-utils ca-certificates</pre>';

function alpineHostSaved(hostId) {
  const canEnroll = securityInfo?.role==='admin';
  showDialog('Install the Alpine agent','Host saved. Complete these steps to bring it online.',
    alpinePrerequisites()+
    '<p>'+ (canEnroll?'Open Manage token to create the Linux credential.':'Ask a Patchplan administrator to create the Linux credential in Manage token.')+
    ' Run the Linux installation command on the host as root. Then check <a href="/#agents" data-nav="agents" data-close-dialog>Agent status</a> for first contact.</p>',
    '',null,canEnroll?btn('Manage token','agent-token:'+hostId,'shield'):'');
}

function certificatePreparation(os) {
  const windows = os !== 'Linux';
  const command = windows ? `$store = 'LocalMachine' # Use CurrentUser for per-user WinGet
$now = Get-Date
$certs = @(Get-ChildItem "Cert:\\$store\\My" | Where-Object {
  $_.HasPrivateKey -and $_.NotBefore -le $now -and $_.NotAfter -gt $now -and
  ($_.EnhancedKeyUsageList.ObjectId -contains '1.3.6.1.5.5.7.3.2')
})
$certs | Format-Table Subject, Issuer, Thumbprint, NotAfter
if ($certs.Count -eq 1) { $cert = $certs[0] }
elseif ($certs.Count -gt 1) { $cert = $certs | Where-Object Thumbprint -eq (Read-Host 'Select approved certificate thumbprint') }
else { throw 'No valid client authentication certificate. Contact your PKI administrator.' }
if (@($cert).Count -ne 1) { throw 'Select exactly one certificate.' }
$sha = [Security.Cryptography.SHA256]::Create()
try { [BitConverter]::ToString($sha.ComputeHash($cert.RawData)).Replace('-','').ToLowerInvariant() } finally { $sha.Dispose() }` : `sudo openssl x509 -in /path/to/device.crt -noout -fingerprint -sha256`;
  return '<section class="agent-install-section"><h3>1. Prepare device certificate</h3><p>Use a client authentication certificate issued by your trusted device CA. The gateway must trust that CA. Never upload or copy the private key.</p>'+
    '<p>'+ (windows?'Run this in elevated Windows PowerShell for Windows Update or system WinGet. For per-user WinGet, run as that user and change the store to CurrentUser. Verify the certificate belongs to this host.':'Run on the registered Linux host using its existing device certificate.')+'</p><pre class="preline">'+esc(command)+'</pre><p>Copy the SHA-256 result below. Verify the fingerprint through your trusted host administration channel.</p><h3>2. Create enrollment code</h3></section>';
}

function agentTokenForm(host) {
  if (!host) return;
  const channels = (host.os==='Linux'?['linux']:['windows-update','winget']).map(c=>[channelName[c],c]);
  const bound=(agentContacts?.get(host.id)||[]).some(c=>c.certificateBound);
  const methods=[...(bound?[['Use registered certificate','registered']]:[]),
    ...(securityInfo?.dnsEnrollment?[['Match verified certificate DNS name','dns']]:[]),
    ['Enter verified fingerprint','fingerprint']];
  showDialog('Register agent · '+host.name,'Use a five-minute, single-use enrollment code and a trusted device certificate.',
    field('Agent channel',select('channel',channels,channels[0][1]))+
    field('Action',select('token-action',[['Create enrollment code','create'],['Revoke credentials','revoke']],'create'))+
    ('<div id="enroll-identity">'+field('Device identity',select('identity',methods,methods[0][1]))+
      '<p id="enroll-identity-help" class="muted"></p><div id="enroll-fingerprint">'+field('Verified certificate SHA-256',input('fingerprint','','maxlength="160" placeholder="Paste SHA-256 result"'))+
      '<details><summary>How to obtain the fingerprint</summary>'+certificatePreparation(host.os)+'</details></div></div>')+
    '<p class="muted">Create the code, then run the installation command from your independently verified agent package.</p>',
    'Apply',async form=>{
      const revoke = get(form,'token-action') === 'revoke', channel = get(form,'channel'), identity=get(form,'identity');
      busy = true;
      try {
        const response = await fetch('/api/schedule/runner',{method:'POST',headers:{'Content-Type':'application/json'},
          body:JSON.stringify({host:host.id,channel,identity,fingerprint:identity==='fingerprint'?get(form,'fingerprint').replace(/^sha256 fingerprint=/i,''):'',revoke})});
        const result = await response.json();
        if (!response.ok) throw new Error(result.message || 'Could not manage the token.');
        await refreshContacts();
        return revoke?'Token revoked.':{token:result.token,expires:result.expires,channel,alpine:isAlpineHost(host.os,displayedOsVersion(host))};
      } finally { busy = false; }
    });
  {
    const action=dialog.querySelector('[name="token-action"]'),method=dialog.querySelector('[name="identity"]');
    const sync=()=>{
      dialog.querySelector('#enroll-identity').hidden=action.value==='revoke';
      dialog.querySelector('#enroll-fingerprint').hidden=method.value!=='fingerprint';
      dialog.querySelector('#enroll-identity-help').textContent=method.value==='dns'?'The gateway must validate a client certificate whose exact DNS SAN matches '+host.name+'. No fingerprint is required.':method.value==='registered'?'Reuse the certificate already bound to this host.':'Verify the fingerprint through your trusted host administration channel.';
    };
    action.addEventListener('change',sync);method.addEventListener('change',sync);sync();
  }
}

async function refreshRolloutView(background = false) {
  await Promise.all([refreshRollout(),refreshContacts(background)]);
  if (!demo && view==='guide' && (!background || canRefreshInBackground())) render();
}

function guideView() {
  const title = header('Operations','Review agent contact, patch inventory and maintenance evidence. An interrupted job triggers a fresh scan. Review its complete results and release the host only after confirming it is idle and has no pending restart.',
    demo ? '' : btn('Refresh','refresh-rollout','history'));
  const hosts = data().hosts.filter(h=>['team','system'].every(k=>!rolloutScope[k]||h[k]===rolloutScope[k]));
  const notice = demo ? 'Demo mode · Sample host records.' :
    rolloutError ? 'Could not refresh rollout status. Showing the last available evidence.' :
    rolloutCheckedAt ? 'Last checked '+fmt(rolloutCheckedAt)+'.' : 'Loading rollout status…';
  const checks = hosts.map(host=>{
    const report = rolloutFor(host);
    const channels = agentContacts?.get(host.id) ?? [];
    const contactEvidence = demo || !agentContacts || !channels.length
      ? contact(host).status+(contact(host).lastSeen?' · '+fmt(contact(host).lastSeen):'')
      : channels.map(runner=>{
        const state = channelContact(runner);
        return (channelName[runner.channel] ?? runner.channel)+' · '+state.status+
          (state.lastSeen?' · '+fmt(state.lastSeen):'');
      }).join(' / ');
    const issues = (report.inventoryIssues ?? []).map(issue=>(channelName[issue.channel] ?? issue.channel)+' · '+issue.reason);
    if (report.pilotGate) issues.unshift(report.pilotGate==='paused'?'Pilot rollout paused':'Awaiting pilot verification');
    if (report.offers) issues.unshift(report.offers+' reported update offers'+(report.awaitingScan?' · awaiting a new scan':''));
    return {host,report,contactEvidence,issues};
  });
  const verified = checks.filter(row=>row.report.state==='Verified').length;
  const attention = checks.filter(row=>['Failed','Action required','Restart required'].includes(row.report.state)).length;
  const visible = checks.filter(({report})=>!rolloutFilter || (rolloutFilter==='attention' ? ['Failed','Action required','Restart required'].includes(report.state) : !['Verified','Failed','Action required','Restart required'].includes(report.state)));
  const rows = visible.map(({host,report,contactEvidence,issues})=>'<tr><td><button type="button" class="text-btn" data-action="agent-host:'+esc(host.id)+'">'+esc(host.name)+'</button></td>'+
    '<td>'+tag(report.state)+'</td><td>'+esc(contactEvidence)+'</td><td>'+esc([...issues,...(report.inventoryEvidence ?? []).filter(item=>item.received).map(item=>
      (channelName[item.channel] ?? item.channel)+' · '+(item.current?'Current inventory':'Previous inventory')+' · '+fmt(item.received))].join(' / ') || '—')+'</td>'+
    '<td>'+esc(report.error || report.reason || host.evidence || '—')+(report.nextAction?'<small>'+esc(report.nextAction)+'</small>':'')+'</td><td>'+fmt(report.verified)+'</td></tr>').join('');
  return title+operationsTabs('guide')+'<p class="scheduler-message" role="status">'+esc([notice, !demo && contactError].filter(Boolean).join(' '))+'</p>'+
    metrics([['Verified',verified,'Current agent and patch evidence','shield','green'],
      ['Needs attention',attention,'Failed, action or restart required','alert','amber'],
      ['Awaiting verification',hosts.length-verified-attention,'Planned, in progress or unknown','clock','blue']])+
    '<section class="panel space-top">'+panelTitle('Host checks','Status and evidence are derived from reports received by Patchplan.')+
    '<div class="filter-bar">'+select('rollout-filter',[['All statuses',''],['Needs attention','attention'],['Awaiting verification','awaiting']],rolloutFilter,'id="rollout-filter" aria-label="Rollout status"')+
    ['team','system'].map(k=>select(k,[['All '+k+'s',''],...values(data().hosts,k)],rolloutScope[k],'data-rollout-scope="'+k+'" aria-label="'+k+'"')).join('')+'</div>'+
    (rows?'<div class="table-wrap"><table><thead><tr><th>Host</th><th>Status</th><th>Agent contact</th><th>Patch inventory</th><th>Evidence / next check</th><th>Verified</th></tr></thead><tbody>'+rows+'</tbody></table></div>':
      emptyState('server',hosts.length?'No matching hosts':'No hosts registered',''))+'</section>'+
    '<details class="space-top"><summary>Manual rollout records</summary>'+manualRolloutRecords()+'</details>';
}

function manualRolloutRecords() {
  const d = data();
  return '<div class="form-grid space-top">'+field('Host',select('manual-host',[['Select a host',''],...d.hosts.map(h=>[h.name,h.id])],'','id="manual-host"'))+btn('Open record','manual-record','clipboard')+'</div><div class="guide-grid space-top">'+guide.map(({title,icon:glyph,note,tasks},i)=>{
      const count = tasks.filter((_,j)=>d.guide.includes(guideTaskKey(i,j))).length;
      return '<section class="panel guide-panel" id="phase-'+i+'"><div class="guide-title"><span class="metric-icon '+(count===tasks.length?'green':'blue')+'">'+icon(glyph,22)+'</span><div><h2>'+title+'</h2><p>'+note+'</p></div></div>'+
        '<div class="checklist">'+tasks.map((task,j)=>'<label><input type="checkbox" data-task="'+guideTaskKey(i,j)+'" '+(d.guide.includes(guideTaskKey(i,j))?'checked':'')+'><span>'+esc(task)+'</span></label>').join('')+'</div>'+
        '<div class="guide-foot">'+tag(count===tasks.length?'Completed':count?'Started':'Planned',count===tasks.length?'green':count?'blue':'neutral')+
        btn('Evidence','guide-note:'+i,'clipboard','subtle')+'</div>'+
        (d.guideNotes?.[i]?'<p class="guide-notes">'+esc(d.guideNotes[i])+'</p>':'')+'</section>';
    }).join('')+'</div>';
}

function historyView() {
  const list = data().history, maxPage = Math.max(1,Math.ceil(list.length/30)), page = Math.min(historyPage,maxPage), start = (page-1)*30;
  return header('Change history','Review changes to the inventory, run results, checks and settings.',btn('Refresh','reload','history')+(
    !demo && securityInfo?.role==='admin'?'<a class="button" href="/api/security/audit">Security audit (JSON)</a>':''))+
    '<div id="timeline"></div><details><summary>Original workspace records</summary><section class="panel">'+panelTitle('Change history')+
    (list.length?'<div class="table-wrap"><table><thead><tr><th>Time ('+timeZone+')</th><th>Change</th><th>Details</th></tr></thead><tbody>'+
      list.slice(start,start+30).map(item=>'<tr><td>'+fmt(item.time)+'</td><td><b>'+esc(item.title)+'</b></td><td>'+esc(item.detail)+'</td></tr>').join('')+
      '</tbody></table></div>'+pager(page,maxPage,'history-page',(start+1)+'–'+Math.min(start+30,list.length)+' of '+list.length+' changes'):
      emptyState('history','No history yet','Changes are recorded when you save information or complete checks.'))+'</section>'+
    archivedPatchRuns()+'</details>';
}

function archivedPatchRuns() {
  const d=data();
  if (!d.runs.length) return '';
  const hostNames=new Map(d.hosts.map(h=>[h.id,h.name]));
  return '<section class="panel space-top">'+panelTitle('Archived manual runs','Recorded results from the previous workspace.')+
    '<div class="archived-runs">'+d.runs.slice().reverse().map(run=>'<details><summary>'+esc(run.name)+'</summary>'+
      '<div class="table-wrap"><table><thead><tr><th>Host</th><th>Status</th><th>Installed packages</th><th>Evidence</th></tr></thead><tbody>'+
      run.targets.map(target=>{
        const item=outcome(run,target);
        return '<tr><td>'+esc(hostNames.get(target)??target)+'</td><td>'+tag(item.state)+'</td><td class="preline">'+esc(item.packages||'—')+
          '</td><td class="preline">'+esc([item.evidence,item.error].filter(Boolean).join('\n')||'—')+'</td></tr>';
      }).join('')+'</tbody></table></div></details>').join('')+'</div></section>';
}

const dialog = $('#dialog');
let onSubmit, returnFocus;
function showDialog(title, subtitle, body, submit, handler, footerStart = '') {
  if (!dialog.open) returnFocus = document.activeElement;
  onSubmit = handler;
  dialog.innerHTML = '<form id="edit-form"><header class="dialog-head"><div><h2 id="dialog-title" tabindex="-1">'+esc(title)+'</h2><p>'+esc(subtitle)+'</p></div>'+
    '<button type="button" class="icon-btn" data-action="close" aria-label="Close">'+icon('close')+'</button></header>'+
    '<div class="dialog-body">'+body+'<p class="form-error" id="form-error" role="alert"></p></div><footer>'+footerStart+'<button type="button" class="button" data-action="close">Cancel</button>'+
    (submit?'<button type="submit" class="button primary">'+esc(submit)+'</button>':'')+'</footer></form>';
  if (!dialog.open) dialog.showModal();
  else $('#dialog-title').focus();
}
const get = (form, key) => String(form.get(key)??'').trim();
const validateTime = (time,label) => {
  if (!time || Date.parse(time) > Date.now()) throw new Error(label+' must be a date and time in the past.');
};
function removeHostForm(host) {
  if (!host || busy || demo || securityInfo?.role!=='admin' || removalStatus(host)) return;
  showDialog('Delete host · '+host.name,'This cancels waiting maintenance jobs for the host and requires local agent cleanup.',
    '<p>The host remains in inventory until an administrator confirms local removal of every channel.</p>'+
    '<label class="check-inline"><input type="checkbox" name="confirmRemoval" required> I confirm removal of this host and its Patchplan agents</label>',
    'Delete host and uninstall agents',async form=>{
      busy = true;
      try {
        const response=await fetch('/api/schedule/host-removal',{method:'POST',headers:{'Content-Type':'application/json'},
        body:JSON.stringify({host:host.id,confirmed:form.has('confirmRemoval')})});
        const result=await response.json();
        if (!response.ok) throw new Error(result.message || 'Could not request host removal.');
        await load();
        return result.finished?'Host removed.':'Agent removal requested.';
      } finally { busy = false; }
    });
}

function hostRemovalForm(host) {
  const rows = hostRemovals.filter(row=>row.host===host.id && ['waiting','upgrade','sent','failed'].includes(row.state));
  const summary = '<div>'+removalStatus(host)+'</div>';
  const forceButton = securityInfo?.role==='admin'
    ? '<button type="button" class="button danger" data-action="force-removal:'+esc(host.id)+'">Force removal…</button>' : '';
  if (securityInfo?.role!=='admin' || !rows.length) {
    return showDialog(host.name,'Agent removal is pending.',summary,'',null,forceButton);
  }
  showDialog(host.name,'Confirm local agent removal',summary+
    '<p>Confirm only after checking that the selected channel’s scheduled task or timer and its Patchplan files are gone from this host.</p>'+
    field('Agent channel',select('removal-channel',rows.map(row=>[channelName[row.channel] || row.channel,row.channel]),rows[0].channel))+
    '<label class="check-inline"><input type="checkbox" name="confirmRemoval" required> I verified that this channel was removed from the host</label>',
    'Confirm local removal',async form=>{
      busy = true;
      try {
        const response=await fetch('/api/schedule/host-removal',{method:'POST',headers:{'Content-Type':'application/json'},
          body:JSON.stringify({host:host.id,channel:get(form,'removal-channel'),action:'confirm-local-removal',confirmed:form.has('confirmRemoval')})});
        const result=await response.json();
        if (!response.ok) throw new Error(result.message || 'Could not confirm local agent removal.');
        await load();
        return result.finished?'Host removed.':'Local removal confirmed for this channel.';
      } finally { busy = false; }
    },forceButton);
}


function forceRemovalForm(host) {
  if (!host || busy || demo || securityInfo?.role!=='admin') return;
  const removal = hostRemovals.find(row=>row.host===host.id);
  if (!removal) return;
  showDialog('Force removal · '+host.name,'Remove this host from Patchplan and revoke its agent credentials.',
    '<p>The host will be dropped from schedules and can be added again. Any agent still installed on the host may need local cleanup or reinstallation.</p>'+
    '<label class="check-inline"><input type="checkbox" name="confirmRemoval" required> I confirm removal without agent confirmation</label>',
    'Force removal',async form=>{
      busy = true;
      try {
        const response=await fetch('/api/schedule/host-removal',{method:'POST',headers:{'Content-Type':'application/json'},
          body:JSON.stringify({host:host.id,removalId:removal.id,action:'force-removal',confirmed:form.has('confirmRemoval')})});
        const result=await response.json();
        if (!response.ok) throw new Error(result.message || 'Could not force host removal.');
        await load();
        return 'Host removed and agent credentials revoked.';
      } finally { busy = false; }
    });
}

async function hostRead(path,id){
  const res=await fetch((demo?'/api/demo/':'/api/schedule/')+path+'?host='+encodeURIComponent(id));
  if(!res.ok)throw Error('Host information unavailable');
  return res.json();
}
async function agentLogs(host){
  showDialog(host.name,'Agent logs and latest maintenance results.','<section id="activity-log">Loading…</section>','',null);
  dialog.querySelector('footer [data-action=close]').textContent='Close';
  const panel=$('#activity-log');
  try{
    const v=await hostRead('host-activity',host.id);
    panel.innerHTML=renderActivity('events',v)+['installation','reboot'].map(k=>'<details><summary>Latest '+k+'</summary>'+renderActivity(k,v)+'</details>').join('');
  }catch(error){panel.textContent=error.message;}
}
  function renderActivity(key, data) {
    if (key==='events') {
      const events=[...data.events];
      for (const scan of data.scans) {
        if (scan.scanError && !events.some(event=>event.recorded===scan.scanErrorAt && event.channel===scan.channel && event.kind==='inventory failure')) {
          events.push({channel:scan.channel,recorded:scan.scanErrorAt,kind:'inventory failure',message:scan.scanError});
        }
      }
      events.sort((a,b)=>b.recorded-a.recorded);
      return '<p class="muted">Recent inventory and maintenance events received by Patchplan.</p>'+
        (events.length ? '<ul class="host-agent-events">'+events.map(event=>
          '<li><b>'+esc(fmt(event.recorded)+' · '+(channelName[event.channel] || event.channel)+' · '+event.kind)+
          '</b><pre class="host-activity-output">'+esc(event.message)+'</pre></li>').join('')+'</ul>' :
          '<p>No agent events recorded yet.</p>');
    }
    const job=data[key];
    if (!job) return '<p>No '+(key==='reboot'?'restart':'installation')+' result has been reported for this host.</p>';
    const report=job.report;
    const [label,tone]=jobStatus(job.state);
    return '<h3>'+esc(job.name)+'</h3><p>'+esc(channelName[job.channel] || job.channel)+' · '+tag(label,tone)+
      '</p><p class="muted">'+esc('Started '+fmt(job.started)+' · Result recorded '+fmt(job.finished))+
      '</p><pre class="host-activity-output">'+esc((report.code?report.code+'\n':'')+(report.message || 'No result details reported.'))+'</pre>'+
      (report.installed ? '<h4>Reported package changes</h4><pre class="host-activity-output">'+esc(report.installed)+'</pre>' : '')+
      (key==='installation' ? '<h4>Package manager output</h4>'+
        (report.packageOutput ? '<pre class="host-activity-output" tabindex="0">'+esc(report.packageOutput)+'</pre>' :
          '<p class="muted">No package manager output was reported for this run.</p>') : '')+
      (report.reboot ? '<p>Agent reported that a restart is required.</p>' : '');
  }


function manualRecord(h){
  const editable=demo||securityInfo?.role==='admin';
  showDialog(h.name,'Manual rollout record. Automatic checks remain independent.',
    '<div class="form-grid">'+field('Recorded rollout status',select('state',states,h.state))+
    field('Verification time',input('verified',localTime(h.verified),'type="datetime-local"'))+
    field('Verification evidence',area('evidence',h.evidence,'maxlength="2000"'),true)+
    field('Error type',select('errorType',[['None recorded',''],...errors],h.errorType))+
    field('Next action',input('next',h.next,'maxlength="200"'))+
    field('Error message',area('error',h.error,'maxlength="4000"'),true)+'</div>',
    editable?'Save record':'',async form=>{
      const patch=Object.fromEntries(['state','evidence','errorType','next','error'].map(k=>[k,get(form,k)]));
      patch.verified=get(form,'verified')===localTime(h.verified)?h.verified||'':readTime(get(form,'verified'));
      if(patch.verified||patch.state==='Verified')validateTime(patch.verified,'The verification time');
      if(patch.state==='Verified'&&!patch.evidence)throw Error('Enter verification evidence.');
      if(patch.state==='Failed'&&(!patch.errorType||!patch.error))throw Error('Enter an error type and message.');
      await commit(d=>Object.assign(d.hosts.find(x=>x.id===h.id),patch),{title:'Manual rollout record updated',detail:h.name+' · '+patch.state});
      return 'Manual record saved.';
    });
  if(!editable)for(const c of dialog.querySelectorAll('input,select,textarea'))c.disabled=true;
}
function mountHostActivityTabs(form, host) {
  const body=form.querySelector('.dialog-body');
  const inventory=document.createElement('section');
  inventory.id='host-panel-inventory';
  const formError=body.querySelector('#form-error');
  while (body.firstChild!==formError) inventory.append(body.firstChild);
  body.prepend(inventory);

  const tabs=document.createElement('nav');
  tabs.className='host-card-tabs';
  tabs.setAttribute('aria-label','Host card sections');
  body.prepend(tabs);
  const views=[['summary','Overview'],['inventory','Properties']];
  const panels=new Map([['inventory',inventory]]);
  for (const [key,label] of views) {
    if (key!=='inventory') {
      const panel=document.createElement('section');
      panel.id='host-panel-'+key;
      panel.hidden=true;
      body.insertBefore(panel,formError);
      panels.set(key,panel);
    }
    const button=document.createElement('button');
    button.type='button';
    button.className='button';
    button.dataset.hostActivityTab=key;
    button.setAttribute('aria-controls',panels.get(key).id);
    button.setAttribute('aria-pressed',String(key==='inventory'));
    button.textContent=label;
    tabs.append(button);
  }

  const id=encodeURIComponent(host.id);
  const link=(href,label)=>'<a class="button" href="'+href+'">'+label+'</a>';
  const links=(!demo||sampleHostIds.has(host.id))?[
    link('/patches?target='+id,'View patches'),
    link('/package-inventory?host='+id,'Installed packages'),
    link('/schedules?host='+id,'Schedules &amp; history'),
    link('/?host='+id+'#agents','Agent details &amp; logs'),
    demo?'':link('/operations?host='+id,'Operations'),
    host.os==='Linux'?link('/vulnerabilities?host='+id,'Vulnerabilities'):'',
  ].join(''):'';
  const canAct=!demo&&['admin','operator'].includes(securityInfo?.role);
  function overview(v){
    const report=v.report||rolloutFor(host);
    const system=v.system||{}, job=v.installation;
    const details=[['Operating system',displayedOsVersion(host)||system.os||host.os],
      ['IP address',system.ips?.join(', ')],['Site',host.site],['Environment',host.env],
      ['Host group',host.group],['Team',host.team],['System',host.system],
      ['Last boot',system.boot?fmt(system.boot):''],
      ['Uptime at report',system.boot&&v.received>=system.boot?Math.floor((v.received-system.boot)/3600000)+' h '+Math.floor((v.received-system.boot)/60000)%60+' min':''],
      ['Last installation',job?jobStatus(job.state)[0]+' · '+fmt(job.finished):'']];
    const notice=report.state==='Verified'?'':[report.error||report.reason,report.nextAction].filter(Boolean).join(' · ');
    const rows=(v.channels||[]).map(c=>{
      const status=c.registered?runnerContact([{last_seen:c.lastSeen}],data().threshold).status:'Missing agent';
      return '<tr><td>'+esc(channelName[c.id]||c.id)+'</td><td>'+tag(c.registered&&!c.lastSeen?'Awaiting first contact':status)+'</td><td>'+esc(c.status)+'<small>'+fmt(c.received)+'</small></td><td>'+esc(c.offers??'—')+'</td></tr>';
    }).join('');
    return '<div class="actions">'+(demo&&!v.report?tag('Sample host'):tag(report.state))+(v.rebootRequired&&report.state!=='Restart required'?tag('Restart required','amber'):'')+'</div>'+
      (notice?'<p class="card-notice">'+esc(notice)+'</p>':'')+
      '<dl class="card-facts">'+details.filter(([,v])=>v).map(([k,v])=>'<div><dt>'+k+'</dt><dd>'+esc(v)+'</dd></div>').join('')+'</dl>'+
      (rows?'<h3>Agent &amp; patch status</h3><div class="table-wrap"><table><thead><tr><th>Channel</th><th>Contact</th><th>Inventory</th><th>Updates</th></tr></thead><tbody>'+rows+'</tbody></table></div>':v.loading?'<p>Loading agent status…</p>':'<p>Agent details unavailable.</p>')+
      '<h3>Quick actions</h3><div class="card-links">'+links+
      (canAct&&v.channels?.some(c=>c.registered)?btn('Queue inventory scan','inventory-scan:'+host.id,'history'):'')+
      (canAct&&v.rebootRequired?link('/schedules?reboot='+id,'Restart host'):'')+'</div>';
  }
  form.addEventListener('click',event=>{
    if(!event.ctrlKey&&!event.metaKey&&event.target.closest('.card-links a'))history.replaceState({...history.state,selection:{filters,hostPage,groupBy,searchQuery,historyPage},card:host.id,scroll:window.scrollY,cardScroll:body.scrollTop},'');
  });
  let selected='inventory';
  let request=0;
  tabs.addEventListener('click',async event=>{
    const button=event.target.closest('[data-host-activity-tab]');
    if (!button) return;
    selected=button.dataset.hostActivityTab;
    const generation=++request;
    for (const control of tabs.children) {
      control.setAttribute('aria-pressed',String(control===button));
    }
    for (const [key,panel] of panels) panel.hidden=key!==selected;
    for (const control of form.querySelectorAll('footer .host-footer-actions, footer button[type="submit"]')) {
      control.hidden=selected!=='inventory';
    }
    form.querySelector('footer [data-action=close]').textContent=selected==='inventory'?'Cancel':'Close';
    if (selected==='inventory') return;
    const panel=panels.get(selected);
    panel.innerHTML=overview({loading:true});
    const result=await hostRead('host-summary',host.id).catch(()=>({}));
    if(generation===request&&panel.isConnected){
      panel.innerHTML=overview(result);
      if(history.state?.card===host.id)body.scrollTop=history.state.cardScroll||0;
    }
  });
  tabs.firstElementChild.click();
  form.addEventListener('submit',event=>{
    if (selected!=='inventory') {
      event.preventDefault();
      event.stopImmediatePropagation();
    }
  },true);
}

function hostForm(h) {
  if (h && removalStatus(h)) return hostRemovalForm(h);
  const item = h ?? {os:'Linux',state:'Planned',agent:'Unknown'};

  const reportedVersion = h ? reportedOsVersion(h) : '';
  showDialog(h?h.name:'Add host', h?'Host details and maintenance shortcuts.':'Enter host, environment and agent details.',
    '<section data-alpine-prerequisites class="agent-install-section" hidden><h3>Alpine prerequisites</h3>'+
    alpinePrerequisites()+'<p>After saving, create the Linux credential in Agent status and run the installation command as root.</p></section>'+
    '<div class="form-grid">'+
    field('Hostname',input('name',item.name,'required maxlength="200"'))+
    field('Operating system',select('os',oses,item.os))+
    field('OS version',input('osVersion',reportedVersion || item.osVersion,'maxlength="120" placeholder="For example, Alpine 3.x"'+(reportedVersion?' readonly':''))+
      (reportedVersion?'<small class="muted" data-os-version-source>Reported by the agent</small>':''))+
    field('Site',input('site',item.site,'required maxlength="100"'))+
    field('Environment',input('env',item.env,'required maxlength="100"'))+
    assignmentField('group','Host group',item.group,true)+
    assignmentField('team','Team',item.team)+assignmentField('system','System',item.system)+
    field('Note',area('note',item.note,'maxlength="2000"'),true)+'</div>',
    h?'Save changes':'Save host', async form=>{
      const record = {agent:'Unknown',report:'',verified:'',evidence:'',errorType:'',next:'',error:'',...item,id:h?.id??id()};
      for (const key of ['name','os','osVersion','site','env','group','team','system','note']) record[key]=get(form,key);
      if (reportedVersion && record.os===item.os) record.osVersion = item.osVersion ?? '';
      if (['name','site','env','group'].some(k=>!record[k])) throw new Error('Enter a hostname, site, environment and host group.');
      await commit(d=>{
        if (d.hosts.some(other=>other.id!==record.id&&keyFor(other)===keyFor(record))) throw new Error('A host with the same name, site and environment already exists.');
        if (h) d.hosts[d.hosts.findIndex(row=>row.id===h.id)] = record;
        else d.hosts.push(record);
      },{title:h?'Host updated':'Host added',detail:(h&&h.name!==record.name?h.name+' → ':'')+record.name+' · '+record.state+(record.errorType?' · '+record.errorType:'')});
      return !h && !demo && securityInfo?.role==='admin' ? {registerHost:record.id} : 'Host saved.';
    }, h?'<div class="host-footer-actions">'+hostDeleteControl(h)+'</div>':'');
  const form = $('#edit-form');
  if (h) mountHostActivityTabs(form,h);
  if(h&&!demo&&securityInfo?.role!=='admin'){
    for(const c of form.querySelectorAll('#host-panel-inventory input,#host-panel-inventory select,#host-panel-inventory textarea,button[type=submit]'))c.disabled=true;
  }
  if (reportedVersion) {
    const version = form.elements.osVersion;
    const source = form.querySelector('[data-os-version-source]');
    let manualVersion = '';
    form.elements.os.addEventListener('change',()=>{
      if (!version.readOnly) manualVersion = version.value;
      const useReport = form.elements.os.value === item.os;
      version.readOnly = useReport;
      version.value = useReport ? reportedVersion : manualVersion;
      source.hidden = !useReport;
    });
  }
  const updateAlpineHint=()=>{
    form.querySelector('[data-alpine-prerequisites]').hidden = demo ||
      !isAlpineHost(form.elements.os.value,form.elements.osVersion.value);
  };
  form.elements.os.addEventListener('change',updateAlpineHint);
  form.elements.osVersion.addEventListener('input',updateAlpineHint);
  updateAlpineHint();
}
function importForm() {
  showDialog('Import hosts','Import an inventory CSV file. Commas and semicolons are supported.',
    '<div class="form-grid">'+field('CSV file',input('file','','type="file" accept=".csv,text/csv"'),true)+
      field('Paste CSV',area('csv','','placeholder="hostname;os;site;environment;group"'),true)+'</div>'+
      '<p class="muted">Required columns are <code>hostname;os;site;environment;group</code>. Optional columns include <code>team</code>, <code>system</code>, <code>os version</code>, <code>agent status</code>, <code>last report</code>, <code>next action</code> and <code>note</code>. Use ISO 8601 with a time zone for report timestamps. Existing hosts are matched by hostname, site and environment.</p>',
    'Import',async form=>{
      const file = form.get('file');
      if (file?.size > 1800000) throw new Error('The CSV is too large. Split it into smaller files.');
      const hosts = importCsv(file?.size ? await file.text() : get(form,'csv'));
      let added = 0;
      await commit(d=>{
        const keys = new Set(d.hosts.map(keyFor));
        for (const h of hosts) {
          if (keys.has(keyFor(h))) continue;
          keys.add(keyFor(h));
          d.hosts.push(h);
          added++;
        }
        if (!added) throw new Error('All rows match existing hosts.');
      },{title:'CSV-import',get detail(){return added+' hosts added · '+(hosts.length-added)+' duplicates skipped';}});
      return added+' hosts imported. '+(hosts.length-added)+' duplicates skipped.';
    });
}
async function downloadCsv() {
  if (!demo) await Promise.all([refreshContacts(),refreshRollout()]);
  const d = data();
  const lines = [['hostname','os','site','environment','group','team','system','os version','agent status','last report','rollout status','verified at','verification evidence','error type','error message','next action','note','patchplan agent status','patchplan last contact','automatic rollout status','automatic verification time'],
    ...getHosts().map(h=>[h.name,h.os,h.site,h.env,h.group,h.team||'',h.system||'',displayedOsVersion(h),agentStatus(h,d.threshold),h.report,h.state,h.verified,h.evidence,h.errorType,h.error,nextStep(h,contact(h).status),h.note,contact(h).status,contact(h).lastSeen?new Date(contact(h).lastSeen).toISOString():'',
      demo?'':rolloutFor(h).state,!demo && rolloutFor(h).verified ? new Date(rolloutFor(h).verified).toISOString() : ''])];
  const url = URL.createObjectURL(new Blob(['\uFEFF'+lines.map(row=>row.map(csvCell).join(';')).join('\r\n')],{type:'text/csv;charset=utf-8'}));
  const link = document.createElement('a');
  link.href = url;
  link.download = demo?'patchplan-sample-hosts.csv':'patchplan-hosts.csv';
  link.click();
  setTimeout(()=>URL.revokeObjectURL(url),500);
}

function picker(items, chosen, fixed = []) {
  if (!items.length) return '<p class="muted">Add at least one host before scheduling a run.</p>';
  return '<fieldset class="picker"><legend>Hosts</legend><div class="picker-search"><input type="search" id="picker-search" placeholder="Search by host, OS, site, environment, group, team or system" aria-label="Search target hosts">'+
    '<button type="button" class="button" data-action="pick-all">Select visible</button><button type="button" class="button" data-action="pick-none">Clear visible</button></div>'+
    '<p class="muted picker-count" id="picker-count"></p><div class="picker-items">'+items.map(h=>'<label class="picker-row" data-picker="'+esc([h.name,h.os,h.site,h.env,h.group,h.team,h.system].join(' ').toLowerCase())+'">'+
      '<input type="checkbox" name="'+(fixed.includes(h.id)?'fixedTarget':'target')+'" value="'+esc(h.id)+'" '+(chosen.includes(h.id)?'checked':'')+' '+(fixed.includes(h.id)?'disabled':'')+'>'+
      '<span><b>'+esc(h.name)+'</b><small>'+esc([h.os,h.site,h.env,h.group,h.team,h.system].filter(Boolean).join(' · '))+'</small></span></label>').join('')+'</div></fieldset>';
}
function countPicked() {
  const count = $('#picker-count');
  if (count) count.textContent = dialog.querySelectorAll('.picker-row input:checked').length+' selected';
}
function thresholdForm() {
  if(!demo&&securityInfo?.serverPolicyLocked){showDialog('Agent contact threshold','Deployment-managed setting.', '<p>'+esc(data().threshold)+' hours. Change contactThreshold in the server policy and recreate Patchplan.</p>','',null);return;}
  showDialog('Agent contact threshold','An agent is marked as not reporting when its last contact exceeds this threshold.',
    field('Hours',input('hours',data().threshold,'type="number" min="1" max="8760" step="1" required')),
    'Save threshold',async form=>{
      const threshold = Number(get(form,'hours'));
      if (!Number.isInteger(threshold)||threshold<1||threshold>8760) throw new Error('Enter a whole number between 1 and 8,760 hours.');
      await commit(d=>{d.threshold=threshold;},{title:'Contact threshold updated',detail:threshold+' hours'});
      return 'Contact threshold saved.';
    });
}
function guideForm(phase) {
  showDialog(guide[phase].title,'Record evidence, decisions or missing information.',
    field('Evidence',area('notes',data().guideNotes?.[phase],'maxlength="4000"'),'full'),'Save evidence',async form=>{
      await commit(d=>{d.guideNotes??={};d.guideNotes[phase]=get(form,'notes');},{title:'Phase evidence updated',detail:guide[phase].title});
      return 'Evidence saved.';
    });
}

function updateHostResults() {
  const current = $('#host-results');
  if (!current) return;
  current.outerHTML = hostTable(getHosts());
  const link = $('.filter-end [data-action="clear-filters"]');
  const canClear = Object.values(filters).some(Boolean)||searchQuery;
  if (link&&!canClear) link.remove();
  if (!link&&canClear) $('.filter-end').insertAdjacentHTML('beforeend',btn('Clear filters','clear-filters','close','subtle'));
}
document.addEventListener('click', event => {
  const nav = event.target.closest('[data-nav]');
  if (nav && !event.ctrlKey && !event.metaKey && !event.shiftKey && !event.altKey) {
    event.preventDefault();
    if (nav.hasAttribute('data-close-dialog')) dialog.close();
    go(nav.dataset.nav);
    $('#content').focus({preventScroll:true});
    return;
  }
  const button = event.target.closest('[data-action]');
  if (!button || button.disabled) return;
  const [action,a] = button.dataset.action.split(':');
  const d = data();
  const actions = {
    'mode':()=>{
      if (busy) return;
      agentContacts=null; contactCheckedAt=0; contactError='';
      demo = !demo;
      localStorage.setItem('patchplan-mode',demo?'demo':'live');
      go('overview');
      if (!demo&&!liveReady) load();
    },
    'clear-hosts':()=>location.assign('/patches?view=hosts&status=clear'),
    'security-patches':()=>location.assign('/patches?security=1'),
    'failed-hosts':()=>location.assign('/operations?scope=Failed'),
    'restarts':()=>location.assign('/operations?tab=restart'),
    'offline':()=>location.assign('/operations?scope=Offline'),
    'overdue':()=>location.assign('/operations?tab=overdue'),
    'all-hosts':()=>go('hosts'),
    'open-patches':()=>location.assign('/patches'),
    'hosts-with-incomplete-inventory':()=>location.assign('/patches?view=hosts&status=incomplete'),
    'reload':()=>load(),
    'refresh-contacts':()=>updateContacts(),
    'refresh-rollout':()=>refreshRolloutView(),
    'refresh-dashboard':()=>refreshDashboard(),
    'clear-filters':()=>{if(view==='agents')history.replaceState(history.state,'','/#agents');filters={};searchQuery='';hostPage=1;render();},
    'agent-filter':()=>go('agents',{agent:agentViewStates[Number(a)]}),
    'host-page':()=>{hostPage=Number(a);updateHostResults();},
    'history-page':()=>{historyPage=Number(a);render();},
    'manual-record':()=>{const h=d.hosts.find(x=>x.id===$('#manual-host').value);if(h)manualRecord(h);else notify('Select a host.');},
    'agent-permissions':()=>agentPermissions(d.hosts.find(x=>x.id===a)),
    'agent-check':async()=>{
      const h=d.hosts.find(x=>x.id===a);
      const response=await fetch('/api/schedule/agent-check',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({host:a,channel:h.os==='Windows'?'windows-update':'linux'})});
      if(!response.ok)return notify('Could not request an update check.');
      await load();notify('Requested for the next eligible poll. Requires a local updater and independent approval.');
    },
    'agent-logs':()=>agentLogs(d.hosts.find(x=>x.id===a)),
    'agent-host':()=>{
      const host=d.hosts.find(item=>item.id===a);
      if (!host) return;
      go('hosts');
      hostForm(host);
    },
    'host-new':()=>hostForm(),
    'hosts-bulk':()=>bulkHostsForm(),
    'host':()=>hostForm(d.hosts.find(h=>h.id===a)),
    'inventory-scan':()=>queueInventoryScanForm(d.hosts.find(h=>h.id===a)),
    'remove-host':()=>removeHostForm(d.hosts.find(h=>h.id===a)),
    'force-removal':()=>forceRemovalForm(d.hosts.find(h=>h.id===a)),
    'import':()=>importForm(),
    'export':()=>downloadCsv(),
    'threshold':()=>thresholdForm(),
    'agent-install':()=>agentInstallationGuide(),
    'agent-token':()=>agentTokenForm(d.hosts.find(h=>h.id===a)),
    'guide-note':()=>guideForm(Number(a)),
    'close':()=>{if(!busy)dialog.close();},
    'pick-all':()=>pickVisible(true),
    'pick-none':()=>pickVisible(false)
  };
  actions[action]?.();
});
function pickVisible(checked) {
  dialog.querySelectorAll('.picker-row:not([hidden]) input:not(:disabled)').forEach(input=>{input.checked=checked;});
  countPicked();
}
document.addEventListener('input',event=>{
  const input = event.target;
  if (input.id==='host-search') {searchQuery=input.value;hostPage=1;updateHostResults();}
  if (input.id==='picker-search') {
    const query = input.value.toLowerCase().trim();
    dialog.querySelectorAll('.picker-row').forEach(row=>{row.hidden=!row.dataset.picker.includes(query);});
  }
});
document.addEventListener('change',async event=>{
  if(event.target.id==='rollout-filter'||event.target.dataset.rolloutScope){
    if(event.target.id==='rollout-filter')rolloutFilter=event.target.value;
    else rolloutScope[event.target.dataset.rolloutScope]=event.target.value;
    history.replaceState({...history.state,rolloutScope,rolloutFilter},'');render();return;
  }
  const input = event.target;
  if (input.dataset.filter) {filters[input.dataset.filter]=input.value;hostPage=1;updateHostResults();}
  if (input.id==='group-by') {groupBy=input.value;hostPage=1;updateHostResults();}
  if (input.name==='target') countPicked();
  if (input.dataset.task) {
    const task = input.dataset.task, checked = input.checked;
    const [phase,index] = task.split('-').map(Number);
    input.disabled = true;
    try {
      await commit(d=>{d.guide=checked?[...new Set([...d.guide,task])]:d.guide.filter(t=>t!==task);},
        {title:checked?'Check completed':'Check reopened',detail:guide[phase].title+' · '+guide[phase].tasks[index]});
      render();
      document.querySelector('[data-task="'+task+'"]')?.focus({preventScroll:true});
    } catch (error) {
      input.checked=!checked;
      notify(error.message);
    } finally { input.disabled=false; }
  }
});
async function agentInstallationGuide() {
  const intro = 'For an initial installation, an administrator creates a certificate-bound enrollment code in Manage token.';
  const channels = ['linux','windows-update','winget'];
  if (!dialog.open) returnFocus = document.activeElement;
  onSubmit = null;
  dialog.innerHTML = '<header class="dialog-head"><div><h2 id="dialog-title" tabindex="-1">Install agent</h2><p>'+
    esc(intro)+'</p></div><button type="button" class="icon-btn" data-action="close" aria-label="Close">'+icon('close')+
    '</button></header><div class="dialog-body">'+
    ('<p class="muted">1. Stage the signed release with the independent TUF verifier. 2. Create a five-minute code in Manage token. 3. Run the command locally. 4. Check Agent status → Permissions. Confirm the release independently on the host.</p>')+
    ('<p>Use a trusted client certificate. Automatic DNS matching is '+(securityInfo?.dnsEnrollment?'enabled.':'disabled. Enable dnsEnrollment only when your device CA enforces DNS SAN ownership.')+'</p>')+channels.map(channel=>'<section class="agent-install-section"><h3>'+esc(channelName[channel])+'</h3>'+
      enrollmentInstructions(channel)+'</section>').join('')+
    ('<p class="muted">To update manually without changing registration, run Install-Runner.ps1 -Update from the independently verified Windows package with the same channel. For WinGet system mode, add -WinGetSystem. Run Windows Update and WinGet system updates in an elevated PowerShell; run per-user WinGet as the installed Windows user. Afterward, check Last contact on this page.</p></div>')+
    '<footer><button type="button" class="button" data-action="close">Close</button></footer>';
  if (!dialog.open) dialog.showModal();
  else $('#dialog-title').focus();
}

function enrollmentInstructions(channel, alpine = false) {
  const agentOrigin = securityInfo?.agentOrigin || 'https://YOUR-AGENT-ORIGIN';
  const linux = channel==='linux';
  if (!agentOrigin.startsWith('https://')) return '<p>Configure a trusted HTTPS origin before enrolling agents.</p>';
  const account = linux?'Run on the registered Linux host.':channel==='winget'?'Run as the intended WinGet user (or use the system installation).':'Run in elevated Windows PowerShell.';
  const serverArg="'"+agentOrigin.replaceAll("'",linux?"'\"'\"'":"''")+"'";
  const command = linux
    ? (alpine?'bash ':'sudo bash ')+'install.sh --profile inventory'+(" --cert '<device certificate PEM>' --key '<private key PEM>'")+' '+serverArg
    : '.\\Install-Runner.ps1 -Channel '+channel+' -Profile Inventory -Server '+serverArg+'';
  return (linux?(alpine?alpinePrerequisites():'<details><summary>Installing on Alpine Linux?</summary>'+alpinePrerequisites()+'</details>'):'')+
    '<p class="muted">'+esc(account)+' Install the independently verified local release first. Inventory is the default. Maintenance requires a separately provisioned Guard and explicit local permissions. Paste the credential only when prompted.</p>'+
    '<pre class="preline">'+esc(command)+'</pre>'+
    (linux?'<p>For maintenance (local authorization only): stage verified release, then configure the independently verified Guard with the approved manifest. Install with the following options only if you intend to allow all updates. Add --allow-reboot separately if required.</p><pre class="preline">'+esc(command.replace('--profile inventory','--profile managed --allow-patch-all'))+'</pre>':'<p>For maintenance use the machine channel with an independently configured Guard. Add -AllowReboot only for Windows Update and only when intended.</p><pre class="preline">'+esc(command.replace('-Profile Inventory','-Profile Managed -AllowPatchAll')+(channel==='winget'?' -WinGetSystem -AcceptWinGetAgreements':''))+'</pre>')+
    (linux?'<p>Native deployment with local trust configured. Choose one route at registration. Auto uses registered packages first.</p><pre class="preline">'+esc(['--auto','--github-release','--package-repository https://pkg.example.org'].map(route=>'sudo patchplan-agent register '+route+' --server '+serverArg+(' --cert /etc/device.pem --key /etc/device.key')).join('\n'))+'</pre>':'<p>For machine deployment use the trusted WinGet manifest or a verified manual MSI. Register locally using Native.ps1 -Action Register -Server '+esc(serverArg)+' -Channel '+channel+(channel==='winget'?' -AcceptWinGetAgreements':'')+'. The local installer retains the route.</p>')+ (!linux?'<p>The installer selects a unique valid client certificate automatically. If several exist, use -CertificateThumbprint with the approved certificate. For system WinGet add -WinGetSystem -AcceptWinGetAgreements.</p>':'');
}

dialog.addEventListener('submit',async event=>{
  event.preventDefault();
  if (!onSubmit) return;
  const form = event.target, submit = form.querySelector('button[type="submit"]');
  submit.disabled = true;
  $('#form-error').textContent = '';
  try {
    const message = await onSubmit(new FormData(form));
    if (message?.token) {
      onSubmit = null;
      dialog.innerHTML = '<header class="dialog-head"><div><h2 id="dialog-title">'+(message.expires?'One-time enrollment code':'Agent token')+'</h2><p>'+
        (message.expires?'Enter this code on the matching device before '+esc(fmt(message.expires))+'.':'Save this token in the agent configuration. It is shown only once.')+'</p></div></header>'+
        '<div class="dialog-body">'+enrollmentInstructions(message.channel,message.alpine)+
        field(message.expires?'Enrollment code':'Token',input('token',message.token,'class="runner-token" readonly'))+'</div>'+
        '<footer><button type="button" class="button" data-action="close">Close</button></footer>';
      dialog.querySelector('[name="token"]').select();
      render();
    } else if (message?.registerHost) {
      render();
      agentTokenForm(data().hosts.find(h=>h.id===message.registerHost));
    } else {
      dialog.close();
      render();
      notify(message);
    }
  } catch (error) {
    $('#form-error').textContent = error.message || 'Could not save your changes.';
  } finally { submit.disabled=false; }
});
dialog.addEventListener('cancel',event=>{if(busy) event.preventDefault();});
dialog.addEventListener('close',()=>{if(history.state?.card)history.replaceState({...history.state,card:null},'');if(returnFocus?.isConnected)returnFocus.focus();else $('#content').focus({preventScroll:true});});
function restoreView(){
  view=currentRoute();
  ({filters,hostPage,groupBy,searchQuery,historyPage}=history.state?.selection||{filters:{},hostPage:1,groupBy:'',searchQuery:'',historyPage:1});
  render();
}
window.addEventListener('popstate',()=>{restoreView();load();});
window.addEventListener('pagehide',()=>history.replaceState({...history.state,selection:{filters,hostPage,groupBy,searchQuery,historyPage}},''));
restoreView();
load().then(()=>{
  const p=new URLSearchParams(location.search),h=data().hosts.find(h=>h.id===p.get('host'));
  if(view==='agents'&&p.has('host')&&!history.state?.selection){filters={host:p.get('host')};render();}
  const card=data().hosts.find(x=>x.id===history.state?.card);
  if(view==='hosts'&&(card||h)){
    if(card)window.scrollTo(0,history.state.scroll||0);
    hostForm(card||h);
  }
  if(p.has('threshold')&&securityInfo?.role==='admin')thresholdForm();
});

function assignmentField(key,label,value,required=false,bulk=false) {
  const list='choices-'+key;
  const suggestions=values(data().hosts,key).map(v=>'<option value="'+esc(v)+'"></option>').join('');
  return field(label,input(key,value,'maxlength="100" list="'+list+'"'+(required?' required':'')+
    (bulk?' placeholder="Keep existing"':''))+'<datalist id="'+list+'">'+suggestions+'</datalist>');
}

function bulkHostsForm() {
  const items = getHosts();
  if (!items.length) return notify('No matching hosts to update.');
  showDialog('Bulk edit hosts','Select hosts from the filtered results and specify the fields to change.',
    picker(items,[])+
    '<div class="form-grid">'+assignmentField('team','Team','',false,true)+assignmentField('system','System','',false,true)+
    assignmentField('group','Host group','',false,true)+assignmentField('site','Site','',false,true)+
    assignmentField('env','Environment','',false,true)+'</div>'+
    '<p class="muted">Leave fields blank to keep existing values. Changing host group, site or environment can affect dynamic schedules. Host group also controls package exceptions.</p>'+
    '<details class="space-top"><summary>Rollout and verification</summary><div class="form-grid space-top">'+field('Rollout status',select('state',[['Keep existing',''],...states],''))+
    (demo ? field('Agent status',select('agent',[['Keep existing',''],...agents],''))+
      field('Last observed agent report',input('report','','type="datetime-local"')) : '')+
    field('Verified at',input('verified','','type="datetime-local"'))+
    field('Shared verification evidence',area('evidence','','maxlength="2000"'),true)+
    field('Error type',select('errorType',[['Keep existing',''],...errors],''))+
    field('Next action',input('next','','maxlength="200"'))+
    field('Error message',area('error','','maxlength="4000"'),true)+'</div></details>',
    'Save changes',async form=>{
      const selected=new Set(form.getAll('target'));
      if (!selected.size) throw new Error('Select at least one host.');
      const fields=Object.fromEntries(['team','system','group','site','env','state','agent','evidence','errorType','next','error'].map(key=>[key,get(form,key)]).filter(([,value])=>value));
      for (const [k,label] of [['report','The agent report time'],['verified','The verification time']]) {
        const value = readTime(get(form,k));
        if (value) {validateTime(value,label);fields[k]=value;}
      }
      if (!Object.keys(fields).length) throw new Error('Enter at least one change.');
      if (fields.agent==='Reporting'&&!fields.report) throw new Error('Enter when the agent last reported.');
      if (fields.state==='Verified') {
        validateTime(fields.verified,'The verification time');
        if (!fields.evidence) throw new Error('Enter verification evidence for the selected hosts.');
      }
      if (fields.state==='Failed'&&(!fields.errorType||!fields.error)) throw new Error('Enter an error type and message.');
      await commit(d=>{
        const hosts=d.hosts.map(h=>selected.has(h.id)?{...h,...fields}:h);
        if ((fields.site || fields.env) && new Set(hosts.map(keyFor)).size!==hosts.length) {
          throw new Error('Two hosts would share a hostname, site and environment. Review the selection.');
        }
        d.hosts=hosts;
      },{title:'Hosts updated',detail:selected.size+' hosts · '+Object.keys(fields).join(', ')});
      return selected.size+' hosts updated.';
    });
  countPicked();
}

startAutoRefresh(async ()=>{
  if (demo || !liveReady || busy) return;
  const route = view;
  if (route==='overview') return refreshDashboard(true);
  if (route==='guide') return refreshRolloutView(true);
  if (route==='agents') await refreshContacts(true);
  else if (route==='hosts') await Promise.all([refreshRemovals(),refreshRollout()]);
  else return;
  if (demo || view!==route || busy || !canRefreshInBackground()) return;
  if (route==='agents') $('#content').innerHTML = agentView();
  else updateHostResults();
});
function savedKey(){return JSON.stringify(['patchplan-filters',securityInfo?.userKey,view,demo]);}
function savedList(){
  try{return new Map(JSON.parse(localStorage.getItem(savedKey())||'[]'));}catch{return new Map();}
}
function savedControls(){
  if(!securityInfo?.userKey)return '';
  return '<div class="actions"><select id="saved-view" aria-label="Saved filters"><option value="">Saved filters</option>'+
    [...savedList().keys()].map(n=>'<option>'+esc(n)+'</option>').join('')+
    '</select><button type="button" class="button" id="save-view">Save filters</button><button type="button" class="button" id="forget-view">Delete filter</button></div>';
}
document.addEventListener('change',e=>{
  if(e.target.id!=='saved-view')return;
  const set=savedList().get(e.target.value);
  if(!set)return;
  ({filters,groupBy,searchQuery}=set);
  hostPage=1;
  render();
  document.querySelector('#saved-view').value=e.target.value;
});
document.addEventListener('click',e=>{
  if(!['save-view','forget-view'].includes(e.target.id))return;
  const saved=savedList();
  if(e.target.id==='save-view'){
    const name=prompt('Name this filter')?.trim().slice(0,80);
    if(!name||saved.has(name)&&!confirm('Replace this filter?'))return;
    saved.set(name,{filters,groupBy,searchQuery});
  }else if(!saved.delete(document.querySelector('#saved-view').value))return;
  try{localStorage.setItem(savedKey(),JSON.stringify([...saved]));render();}catch{alert('Browser storage is unavailable.');}
});

function insights(detail){
  if(!detail)return '';
  const {ops,critical,patch,jobs}=detail;
  const count=fn=>ops?new Set(ops.health.filter(fn).map(h=>h.id)).size:'—';
  const recent=ops?.health.filter(h=>h.job==='failed'||h.scan==='Failed').sort((a,b)=>b.jobTime-a.jobTime).slice(0,5);
  const next=jobs?.plans.filter(p=>p.next_due&&!p.cancelled).sort((a,b)=>a.next_due-b.next_due).slice(0,5);
  return metrics([
    ['Security updates',patch?.total??'—','Reported packages','shield','amber','security-patches'],
    ['Critical vulnerabilities',critical?.total??'—','Reported Linux findings','alert','red','critical-findings'],
    ['Restart required',ops?.restart.length??'—','Hosts pending restart','history','blue','restarts'],
    ['Failed jobs or scans',count(h=>h.job==='failed'||h.scan==='Failed'),'Latest result per channel','alert','red','failed-hosts'],
    ['Agents offline',count(h=>h.contact==='Offline'),'Hosts outside contact threshold','activity','amber','offline'],
    ['Overdue patches',count(h=>h.overdue),'Hosts past deadline','clock','amber','overdue']
  ]).replace('data-action="critical-findings"','data-critical')+
  '<div class="summary-pair"><section class="panel">'+panelTitle('Upcoming maintenance')+
  (next?.map(p=>'<a class="search-hit" href="/schedules?edit='+encodeURIComponent(p.id)+'">'+esc(p.name)+' · '+fmt(p.next_due)+'</a>').join('')||(next?'No upcoming schedules':'Unavailable'))+
  '</section><section class="panel">'+panelTitle('Recent failures')+
  (recent?.map(h=>'<a class="search-hit" href="/?host='+encodeURIComponent(h.id)+'#hosts">'+esc(h.name+' · '+h.channel+' · '+(h.scan==='Failed'?'Scan failed':'Job failed'))+'</a>').join('')||(recent?'No failures in latest results':'Unavailable'))+'</section></div>';
}
async function historyTimeline(){
  const target=$('#timeline');
  const admin=!demo&&securityInfo?.role==='admin';
  const types=['All changes','Package changes','Host changes','Administrative changes',...(admin?['Security audit']:[])];
  const state=new URLSearchParams(location.search);
  let selected=types[Number(state.get('history'))]||types[0];
  target.innerHTML='<div class="actions subnav">'+types.map((label,i)=>'<button class="button" data-kind="'+i+'">'+label+'</button>').join('')+'</div><input type="search" aria-label="Search history" placeholder="Search recent events"><div class="history-results">Loading…</div>';
  const list=data().history.map(r=>[Date.parse(r.time),/host|inventory|import/i.test(r.title)?types[2]:/threshold|settings|policy/i.test(r.title)?types[3]:'Rollout',r.title,r.detail]);
  const names=new Map(data().hosts.map(h=>[h.id,h.name]));
  const warnings=[];
  async function add(path,fn){
    try{const r=await fetch(path);if(!r.ok)throw Error();fn(await r.json());}catch{warnings.push('Some records could not be loaded.');}
  }
  if(!demo)await Promise.all([
    add('/api/schedule/operations?history=1',v=>v.history.forEach(r=>list.push([r.at,types[1],names.get(r.host)||r.host,[r.channel,r.package,r.before||'—','→',r.after||'—'].join(' ')]))),
    admin&&add('/api/security/audit',v=>v.events.forEach(r=>list.push([r.at,types[4],r.actor,[r.method,r.path,r.status,r.subject].join(' ')])))
  ]);
  if(!target.isConnected)return;
  list.sort((a,b)=>b[0]-a[0]);
  const search=target.querySelector('input');
  function draw(){
    for(const b of target.querySelectorAll('[data-kind]'))b.classList.toggle('primary',types[b.dataset.kind]===selected);
    const rows=list.filter(r=>(selected===types[0]||selected===r[1]||selected===types[3]&&r[1]===types[4]&&/operations|reports|exceptions|agent-update/.test(r[3]))&&r.join(' ').toLowerCase().includes(search.value.trim().toLowerCase()));
    target.querySelector('.history-results').innerHTML='<p>'+esc(warnings.join(' '))+' '+rows.length+' recent events · Up to 200 package and 200 audit records</p><div class="table-wrap"><table><thead><tr><th>Time</th><th>Category</th><th>Event</th><th>Details</th></tr></thead><tbody>'+
      rows.map(([at,...cells])=>'<tr><td>'+fmt(at)+'</td>'+cells.map(c=>'<td>'+esc(c)+'</td>').join('')+'</tr>').join('')+'</tbody></table></div>';
  }
  target.onclick=e=>{if(e.target.dataset.kind){selected=types[e.target.dataset.kind];history.replaceState(history.state,'','/?history='+e.target.dataset.kind+'#history');draw();}};
  search.oninput=draw;draw();
}
