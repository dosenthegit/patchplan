import { timeZone } from '/workspace-timezone.js';
import { isDemoMode } from './model.js';
import { canRefreshInBackground, startAutoRefresh } from './auto-refresh.js';

const $ = selector=>document.querySelector(selector);
const escape = value=>String(value??'').replace(/[&<>"']/g,char=>({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'})[char]);
const date = new Intl.DateTimeFormat('en-GB',{dateStyle:'short',timeStyle:'short',timeZone});
const displayTime = time=>time ? date.format(time) : '—';
const statuses = {completed:'Completed',partial:'Partial results',unsupported:'Coverage unverified',failed:'Failed'};
const severityLevels = ['CRITICAL','HIGH','MEDIUM','LOW','UNKNOWN'];
const vendorSeverities = ['UNKNOWN','LOW','MEDIUM','HIGH','CRITICAL'];
const assessmentLabels = {affected:'Affected',fixed:'Fixed',not_affected:'Not affected',under_investigation:'Under investigation',
  will_not_fix:'Will not fix',fix_deferred:'Fix deferred',end_of_life:'End of life',unknown:'Not specified'};
const tag = (label,tone)=>'<span class="tag '+tone+'"><i></i>'+escape(label)+'</span>';
const table = (headers,rows)=>'<div class="table-wrap"><table><thead><tr>'+
  headers.map(header=>'<th scope="col">'+header+'</th>').join('')+'</tr></thead><tbody>'+rows+'</tbody></table></div>';
const panel = (title,html)=>'<section class="panel space-top"><div class="panel-head"><h2>'+escape(title)+'</h2></div>'+html+'</section>';
const empty = text=>'<p class="empty">'+escape(text)+'</p>';
const endpoint = isDemoMode()?'/api/demo/vulnerabilities':'/api/schedule/vulnerabilities';
let active = new URLSearchParams(location.search).get('host') ?? '';
let search = '', severity = '', sequence = 0, busy = false, snapshot;

async function request(path, payload) {
  const response = await fetch(endpoint+path,payload?{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify(payload)}:undefined);
  const data = await response.json();
  if (!response.ok) throw new Error(data.message || 'Could not load vulnerability scans.');
  return data;
}

function hostStatus(host) {
  if (host.running) return tag('Scanning','blue');
  if (host.queued) return tag('Queued','amber');
  if (!isDemoMode() && !host.available) {
    const labels={awaiting:'Awaiting agent capability report',unregistered:'No registered Linux agent',unavailable:'Trivy unavailable'};
    return tag(labels[host.capabilityStatus] || 'Trivy unavailable','neutral');
  }
  return tag('No active scan','neutral');
}
function resultStatus(host) {
  return tag(statuses[host.status] || 'Not scanned',
    host.status==='failed'?'red':['partial','unsupported'].includes(host.status)?'amber':host.status==='completed'?'green':'neutral');
}

const scopeLabels = {
  running:'Running kernel', 'other-kernel':'Other installed kernels',
  build:'Kernel build/support packages', other:'Other packages', unknown:'Kernel status unknown'
};
let scopeFilter = null;

function findings() {
  const report = snapshot.report;
  const text = search.trim().toLowerCase();
  const scope = scopeFilter ?? '';
  const matches = report.findings.filter(row=>(!scope || row.scope===scope) && (!severity || row.severity===severity) &&
    (!text || [row.id,row.package,row.title].some(value=>String(value ?? '').toLowerCase().includes(text))));
  $('#finding-rows').innerHTML = matches.length ? table(['Trivy severity','Vendor assessment','OS vendor severity','Finding','Package','Installed version','Fixed version','Scope'],matches.map(row=>{
    const params = new URLSearchParams({target:active,channel:'linux',q:row.package,advisory:'1'});
    const link = '<a class="text-btn" href="/patches?'+escape(params.toString())+'">'+escape(row.package)+'</a>';
    const assessment=row.status || 'unknown';
    const assessmentTone=assessment==='affected'?'red':['under_investigation','unknown','end_of_life'].includes(assessment)?'amber':'neutral';
    const osSeverity=Number.isInteger(row.vendorSeverity)?vendorSeverities[row.vendorSeverity]:'—';
    return '<tr><td>'+tag(row.severity,['HIGH','CRITICAL'].includes(row.severity)?'red':row.severity==='MEDIUM'?'amber':'neutral')+
      (row.severitySource?'<small>'+escape(row.severitySource)+'</small>':'')+'</td><td>'+tag(assessmentLabels[assessment] || 'Not specified',assessmentTone)+
      (row.dataSource?'<small>'+escape(row.dataSource)+'</small>':'')+'</td><td>'+escape(osSeverity)+
      (row.vendorName?'<small>'+escape(row.vendorName)+'</small>':'')+
      '</td><td><b>'+escape(row.id)+'</b><small>'+escape(row.title)+'</small></td><td>'+link+
      '</td><td>'+escape(row.installed)+'</td><td>'+escape(row.fixed || '—')+'</td><td>'+escape(scopeLabels[row.scope] || 'Unclassified')+'</td></tr>';
  }).join('')) : empty(report.findings.length?'No findings match the filters.':
    report.status==='completed'?'No findings in scanned packages.':'No verified findings are available for this scan.');
}

function render() {
  const host = snapshot.hosts.find(row=>row.id===active);
  const report = snapshot.report;
  const list = snapshot.hosts.map(row=>'<tr><td><a class="text-btn" href="?host='+encodeURIComponent(row.id)+'">'+escape(row.name)+'</a>'+
    '<small>'+escape([row.site,row.env,row.group].filter(Boolean).join(' · '))+'</small></td><td>'+hostStatus(row)+'</td><td>'+resultStatus(row)+'</td><td>'+displayTime(row.received)+
    '</td><td>'+escape(row.status==='failed' || row.status==='unsupported' && !row.total ? '—' : row.total ?? '—')+(row.uniqueCves==null?'':'<small>'+escape(row.uniqueCves)+' unique CVEs</small>')+(row.runningCVEs==null?'':'<small>'+escape(row.runningCVEs)+' unique CVEs in running kernel</small>')+'</td><td>'+displayTime(row.next)+'</td></tr>').join('');
  $('#scan-content').innerHTML = panel('Linux hosts',list ? table(['Host','Current request','Last result','Last scan','Findings','Next scheduled scan'],list) :
    empty('Add a Linux host to start scanning.'))+(host ? panel(host.name,
      '<div class="filter-bar schedule-filters"><b>Current request</b>'+
        hostStatus(host)+(snapshot.canScan ?
        (host.running?'<button type="button" class="button warning" data-trivy-action="cancel">Cancel scan</button>':
          host.queued?'<button type="button" class="button primary" data-trivy-action="retry">Retry scan</button><button type="button" class="button warning" data-trivy-action="cancel">Cancel scan</button>':
          host.status==='failed'?'<button type="button" class="button primary" data-trivy-action="retry">Retry scan</button>':
          host.available?'<button type="button" class="button primary" data-trivy-action="scan">Scan now</button>':'')+
        (host.available?(host.nextPlan?'<a class="button" href="/schedules?edit='+encodeURIComponent(host.nextPlan)+'">Manage schedule</a>':
        '<a class="button" href="/schedules?trivy='+encodeURIComponent(active)+'">Schedule scan</a>'):'') : '')+'</div>'+
      (report?'<p class="inventory-notes"><b>Last result</b> · '+escape([report.os, lastScanLabel(report), report.reason].filter(Boolean).join(' · '))+'</p>'+
        (report.container==='lxc' && report.runningKernel && report.runningKernel.endsWith('-pve') || report.runningKernel && report.runningKernel.endsWith('-pve') && report.runningKernelMatched===false?'<p class="inventory-notes">This environment uses a Proxmox host kernel that is not part of this package inventory. This scan covers packages inside the environment. Scan the Proxmox host separately to assess kernel vulnerabilities.</p>':
          report.container?'<p class="inventory-notes">This container shares its host kernel. This scan covers packages inside the container. Scan the container host separately to assess kernel vulnerabilities.</p>':
          report.runningKernel && report.runningKernelMatched===false?'<p class="notice warning">The running kernel version reported by this host does not match an installed kernel package in its inventory. Kernel findings are shown only for packages reported by this host and cannot be confirmed as running.</p>':'')+
        (report.runningKernel?'<p class="inventory-notes">Running kernel at scan: ' +escape(report.runningKernel)+'</p>':'')+
        (report.scopeCounts?'<p class="inventory-notes">'+escape(Object.entries(scopeLabels).map(([key,label])=>
          label+' '+(report.scopeCounts[key] ?? 0)).join(' · '))+' unique CVEs per category. A CVE may appear in several categories.</p>':'')+
        '<div class="filter-bar schedule-filters"><input type="search" id="finding-search" aria-label="Search findings" placeholder="Search CVE or package" value="'+escape(search)+'">'+
        '<select id="finding-severity" aria-label="Severity"><option value="">All severities</option>'+severityLevels.map(level=>
          '<option'+(severity===level?' selected':'')+'>'+level+'</option>').join('')+'</select>'+
        (report.scopeCounts?'<select id="finding-scope" aria-label="Finding scope"><option value="">All scopes</option>'+
          Object.entries(scopeLabels).map(([key,label])=>'<option value="'+key+'"'+
            (scopeFilter===key?' selected':'')+'>'+label+'</option>').join('')+'</select>':'')+
        '</div><div id="finding-rows"></div>' :
        empty('No scan report received yet.'))) : '');
  if (host && report) findings();
}

function lastScanLabel(report) {
  const total = report.status==='failed' || report.status==='unsupported' && !report.total ? 'No verified findings' :
    report.total>report.findings.length ? 'Showing '+report.findings.length+' of '+report.total+' findings' :
    report.total+(report.uniqueCves==null?' findings':' package findings');
  const unique=report.uniqueCves==null?'':report.uniqueCves+' unique CVEs · ';
  const source=report.source==='central' ? 'Central Trivy · '+(report.packages ?? 0)+' packages received' : 'Host scan';
  return (statuses[report.status] || report.status)+' · '+displayTime(report.received)+' · '+source+' · '+unique+total;
}

async function load(background = false) {
  const id = ++sequence;
  const data = await request(active?'?'+new URLSearchParams({host:active}):'');
  if (id!==sequence || background && (busy || !canRefreshInBackground())) return;
  snapshot = data;
  if ($('#message').textContent==='Scan queued for the next idle agent poll.' &&
      !data.hosts.some(host=>host.id===active && (host.queued || host.running))) $('#message').textContent='';
  render();
}

async function configure(payload) {
  if (busy) return;
  busy = true;
  const buttons = [...document.querySelectorAll('[data-trivy-action]')];
  buttons.forEach(button=>button.disabled=true);
  try {
    await request('',{host:active,...payload});
    $('#message').textContent=payload.action==='cancel'?'Scan cancelled.':payload.action==='retry'?'Scan queued again for the next idle agent poll.':'Scan queued for the next idle agent poll.';
    await load();
  } catch (error) {
    $('#message').textContent=error.message;
  } finally {
    buttons.forEach(button=>{if(button.isConnected)button.disabled=false;});
    busy=false;
  }
}

if (isDemoMode()) {
  $('.context').innerHTML='<i></i>Demo mode';
}
{
  const refresh = ()=>load().catch(error=>{$('#message').textContent=error.message;});
  $('#refresh').addEventListener('click',refresh);
  $('#scan-content').addEventListener('input',event=>{
    if (event.target.id==='finding-search') {search=event.target.value;findings();}
  });
  $('#scan-content').addEventListener('change',event=>{
    if (event.target.id==='finding-scope') {scopeFilter=event.target.value;findings();}
    if (event.target.id==='finding-severity') {severity=event.target.value;findings();}

  });
  $('#scan-content').addEventListener('click',event=>{
    const action=event.target.closest('[data-trivy-action]')?.dataset.trivyAction;
    if (action) configure({action});
  });
  refresh();
  startAutoRefresh(()=>!busy && load(true));
}
