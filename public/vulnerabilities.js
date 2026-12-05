import { timeZone } from '/workspace-timezone.js';
import { isDemoMode } from './model.js';
import { canRefreshInBackground, startAutoRefresh } from './auto-refresh.js';

const $ = selector=>document.querySelector(selector);
const escape = value=>String(value??'').replace(/[&<>"']/g,char=>({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'})[char]);
const date = new Intl.DateTimeFormat('en-GB',{dateStyle:'short',timeStyle:'short',timeZone});
const displayTime = time=>time ? date.format(time) : '—';
const statuses = {completed:'Completed',partial:'Partial results',unsupported:'Coverage unverified',failed:'Failed'};
const severityLevels = ['CRITICAL','HIGH','MEDIUM','LOW','UNKNOWN'];
const tag = (label,tone)=>'<span class="tag '+tone+'"><i></i>'+escape(label)+'</span>';
const table = (headers,rows)=>'<div class="table-wrap"><table><thead><tr>'+
  headers.map(header=>'<th scope="col">'+header+'</th>').join('')+'</tr></thead><tbody>'+rows+'</tbody></table></div>';
const panel = (title,html)=>'<section class="panel space-top"><div class="panel-head"><h2>'+escape(title)+'</h2></div>'+html+'</section>';
const empty = text=>'<p class="empty">'+escape(text)+'</p>';
const endpoint = '/api/schedule/vulnerabilities';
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
  if (!host.available) return tag('Trivy unavailable','neutral');
  return tag(statuses[host.status] || 'Not scanned',
    host.status==='failed'?'red':['partial','unsupported'].includes(host.status)?'amber':host.status==='completed'?'green':'neutral');
}

function findings() {
  const report = snapshot.report;
  const text = search.trim().toLowerCase();
  const matches = report.findings.filter(row=>(!severity || row.severity===severity) &&
    (!text || [row.id,row.package,row.title].some(value=>value.toLowerCase().includes(text))));
  $('#finding-rows').innerHTML = matches.length ? table(['Severity','Finding','Package','Installed version','Fixed version'],matches.map(row=>{
    const params = new URLSearchParams({target:active,channel:'linux',q:row.package});
    const link = '<a class="text-btn" href="/patches?'+escape(params.toString())+'">'+escape(row.package)+'</a>';
    return '<tr><td>'+tag(row.severity,['HIGH','CRITICAL'].includes(row.severity)?'red':row.severity==='MEDIUM'?'amber':'neutral')+
      '</td><td><b>'+escape(row.id)+'</b><small>'+escape(row.title)+'</small></td><td>'+link+
      '</td><td>'+escape(row.installed)+'</td><td>'+escape(row.fixed || '—')+'</td></tr>';
  }).join('')) : empty(report.findings.length?'No findings match the filters.':
    report.status==='completed'?'No OS package vulnerabilities were reported.':'No verified findings are available for this scan.');
}

function render() {
  const host = snapshot.hosts.find(row=>row.id===active);
  const report = snapshot.report;
  const list = snapshot.hosts.map(row=>'<tr><td><a class="text-btn" href="?host='+encodeURIComponent(row.id)+'">'+escape(row.name)+'</a>'+
    '<small>'+escape([row.site,row.env,row.group].filter(Boolean).join(' · '))+'</small></td><td>'+hostStatus(row)+'</td><td>'+displayTime(row.received)+
    '</td><td>'+escape(row.status==='failed' || row.status==='unsupported' && !row.total ? '—' : row.total ?? '—')+'</td><td>'+displayTime(row.next)+'</td></tr>').join('');
  $('#scan-content').innerHTML = panel('Linux hosts',list ? table(['Host','Trivy status','Last scan','Findings','Next scheduled scan'],list) :
    empty('Add a Linux host to start scanning.'))+(host ? panel(host.name,
      '<div class="filter-bar schedule-filters">'+hostStatus(host)+(snapshot.canScan && host.available ?
        '<button type="button" class="button primary" id="scan-now" '+(host.running||host.queued?'disabled':'')+'>Scan now</button>'+
        '<label>Schedule <select id="scan-interval">'+[[0,'Manual'],[24,'Daily'],[168,'Weekly']].map(([value,label])=>
          '<option value="'+value+'"'+(host.hours===value?' selected':'')+'>'+label+'</option>').join('')+'</select></label>' : '')+'</div>'+
      (!host.available?'<p class="inventory-notes">Update the Patchplan Linux agent to enable central scanning. The channel appears after the next agent poll.</p>':'')+
      (report?'<p class="inventory-notes">'+escape([report.os, lastScanLabel(report), report.reason].filter(Boolean).join(' · '))+'</p>'+
        '<div class="filter-bar schedule-filters"><input type="search" id="finding-search" aria-label="Search findings" placeholder="Search CVE or package" value="'+escape(search)+'">'+
        '<select id="finding-severity" aria-label="Severity"><option value="">All severities</option>'+severityLevels.map(level=>
          '<option'+(severity===level?' selected':'')+'>'+level+'</option>').join('')+'</select></div><div id="finding-rows"></div>' :
        empty('No scan report received yet.'))) : '');
  if (host && report) findings();
}

function lastScanLabel(report) {
  const total = report.status==='failed' || report.status==='unsupported' && !report.total ? 'No verified findings' :
    report.total>report.findings.length ? 'Showing '+report.findings.length+' of '+report.total+' findings' :
    report.total+' findings';
  const source=report.source==='central' ? 'Central Trivy · '+(report.packages ?? 0)+' packages received' : 'Host scan';
  return (statuses[report.status] || report.status)+' · '+displayTime(report.received)+' · '+source+' · '+total;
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
  const button = $('#scan-now'), select = $('#scan-interval');
  if (button) button.disabled=true;
  if (select) select.disabled=true;
  try {
    await request('',{host:active,...payload});
    $('#message').textContent=payload.action==='scan'?'Scan queued for the next idle agent poll.':'Scan schedule saved.';
    await load();
  } catch (error) {
    $('#message').textContent=error.message;
    if (select && snapshot) select.value=String(snapshot.hosts.find(host=>host.id===active)?.hours ?? 0);
  } finally {
    if (button?.isConnected) button.disabled=false;
    if (select?.isConnected) select.disabled=false;
    busy=false;
  }
}

if (isDemoMode()) {
  $('.context').innerHTML='<i></i>Demo mode';
  $('#refresh').hidden=true;
  $('#scan-content').innerHTML=panel('Trivy scans',empty('Host scans are available in the live workspace.'));
} else {
  const refresh = ()=>load().catch(error=>{$('#message').textContent=error.message;});
  $('#refresh').addEventListener('click',refresh);
  $('#scan-content').addEventListener('input',event=>{
    if (event.target.id==='finding-search') {search=event.target.value;findings();}
  });
  $('#scan-content').addEventListener('change',event=>{
    if (event.target.id==='finding-severity') {severity=event.target.value;findings();}
    if (event.target.id==='scan-interval') configure({action:'schedule',hours:Number(event.target.value)});
  });
  $('#scan-content').addEventListener('click',event=>{
    if (event.target.id==='scan-now') configure({action:'scan'});
  });
  refresh();
  startAutoRefresh(()=>!busy && load(true));
}
