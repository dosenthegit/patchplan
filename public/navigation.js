import {isDemoMode} from './model.js?v=2.0.158';

const paths = {
  grid:'M3 3h7v7H3z M14 3h7v7h-7z M3 14h7v7H3z M14 14h7v7h-7z',
  server:'M4 3h16a1 1 0 0 1 1 1v5H3V4a1 1 0 0 1 1-1z M3 9v5h18V9 M3 14v5a1 1 0 0 0 1 1h16a1 1 0 0 0 1-1v-5 M6 6h1 M6 12h1 M6 17h1 M11 6h6 M11 12h6 M11 17h6',
  activity:'M2 12h5l3-7 4 14 3-7h5',
  layers:'M12 3 2 8l10 5 10-5-10-5z M2 12l10 5 10-5 M2 16l10 5 10-5',
  alert:'M10.3 4a2 2 0 0 1 3.4 0L22 18a2 2 0 0 1-1.6 3H3.6A2 2 0 0 1 2 18L10.3 4z M12 9v4 M12 17h.01',
  clipboard:'M9 5H5v16h14V5h-4 M9 3h6v4H9z M8 12h8 M8 16h6',
  history:'M3 12a9 9 0 1 1 2.8 6.5 M3 5v7h7 M12 7v5l3 2',
  plus:'M12 5v14 M5 12h14', search:'M18 18l4 4 M20 11a9 9 0 1 1-18 0 9 9 0 0 1 18 0z',
  check:'m5 12 4 4L19 6', clock:'M12 7v5l3 2 M22 12a10 10 0 1 1-20 0 10 10 0 0 1 20 0z',
  shield:'M12 22s8-4 8-11V5l-8-3-8 3v6c0 7 8 11 8 11z M9 12l2 2 4-4',
  flask:'M9 3h6 M10 3v6L4 19a1 1 0 0 0 1 2h14a1 1 0 0 0 1-2L14 9V3 M7 15h10',
  chevron:'m9 6 6 6-6 6', down:'m6 9 6 6 6-6', close:'M6 6l12 12 M18 6 6 18',
  upload:'M4 16v4h16v-4 M12 16V4 M7 9l5-5 5 5', download:'M4 16v4h16v-4 M12 4v12 M7 11l5 5 5-5',
  filter:'M4 6h16 M7 12h10 M10 18h4', linux:'M4 5h16v14H4z M8 9l3 3-3 3 M13 15h3',
  windows:'M3 5l8-1v8H3z M13 4l8-1v9h-8z M3 14h8v8l-8-1z M13 14h8v9l-8-1z',
  menu:'M4 6h16 M4 12h16 M4 18h16', info:'M12 11v6 M12 7h.01 M22 12a10 10 0 1 1-20 0 10 10 0 0 1 20 0z',
  box:'M12 3 3 7v10l9 4 9-4V7z M3 7l9 4 9-4 M12 11v10 M7 5l10 4'
};
export const icon = (name, size = 20) => '<svg aria-hidden="true" width="'+size+'" height="'+size+'" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.7" stroke-linecap="round" stroke-linejoin="round"><path d="'+paths[name]+'"/></svg>';
const esc = value => String(value ?? '').replace(/[&<>"']/g, char => ({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[char]));
const $ = selector => document.querySelector(selector);

const sections=[
  ['Workspace',[
    ['Overview','overview','grid'],['Host inventory','hosts','server'],['Agent status','agents','activity'],
    ['Package inventory','package-inventory','box','/package-inventory']]],
  ['Patch management',[
    ['Patches','patches','layers','/patches'],['Vulnerabilities','vulnerabilities','shield','/vulnerabilities'],
    ['Scheduling','schedules','clock','/schedules']]],
  ['Monitoring',[
    ['Operations','operations','activity','/operations'],['Reports','reports','clipboard','/reports'],
    ['Change history','history','history']]],
  ['Administration',[['Agent signing','signing','shield','/signing'],['Settings','settings','filter','/settings']]]
];
const items=sections.flatMap(([,links])=>links);
export const views=new Set(['guide',...items.filter(item=>!item[3]).map(item=>item[1])]);
export function renderNavigation(view,demo,securityInfo,liveReady=true) {
  if(view==='guide')view='operations';
  const links=([label,route,glyph,path])=>'<a href="'+(path||'/#'+route)+'"'+
    (path?'':' data-nav="'+route+'"')+(route===view?' class="active" aria-current="page"':'')+'>'+
    icon(glyph,19)+label+'</a>';
  $('#sidebar').innerHTML = '<a class="brand" href="/#overview" data-nav="overview"><span class="brand-icon">'+icon('layers',24)+'</span><span><b>Patchplan</b><small>Patch management</small></span></a>'+
    '<nav>'+sections.map(([title,entries],i)=>'<div class="nav-caption'+(i?' lower':'')+'">'+title.toUpperCase()+'</div>'+entries.map(links).join('')).join('')+'</nav>'+
    '<div class="sidebar-foot"><div class="side-mode"><span class="side-mode-icon">'+icon(demo?'flask':'shield',17)+'</span><div><strong>'+ (demo?'Demo mode':securityInfo?.mode==='home'?'Home mode':'Live inventory')+'</strong><small>'+(demo?'Sample hosts':securityInfo?.version?esc('v'+securityInfo.version+' · '+securityInfo.role):'Saved workspace')+'</small></div></div>'+
    '<button type="button" class="mode-btn" data-action="mode">'+(demo?'Open live workspace':'Show sample data')+'</button></div>';
  $('#topbar').innerHTML = '<div class="crumb"><button class="icon-btn menu-toggle" data-menu-toggle aria-controls="sidebar" aria-expanded="'+document.body.classList.contains('menu-open')+'" aria-label="Menu">'+icon('menu')+'</button><span>Patchplan</span>'+icon('chevron',14)+'<b>'+items.find(([,route])=>route===view)[0]+'</b></div><div class="top-options"><button type="button" class="button" aria-label="Search workspace" data-global-search>'+icon('search',16)+'<span>Search</span></button><span class="context"><i></i>'+ (demo?'Sample data':liveReady?'Live workspace':'Loading workspace')+'</span><button type="button" class="button theme-button" data-theme-toggle>Dark mode</button></div>';
  window.patchplanTheme?.sync();
}

const page=document.body.dataset.page;
if(page){
  const demo=isDemoMode();
  renderNavigation(page,demo);
  $('#sidebar').addEventListener('click',event=>{
    if(!event.target.closest('[data-action="mode"]'))return;
    localStorage.setItem('patchplan-mode',demo?'live':'demo');
    location.assign('/');
  });
  if(!demo)fetch('/api/security').then(r=>r.ok?r.json():null).then(info=>{
    if(!info)return;
    const label=$('.side-mode strong');
    label.textContent=demo?'Demo mode':info.mode==='home'?'Home mode':'Live inventory';
    $('.side-mode small').textContent='v'+info.version+' · '+info.role;
  }).catch(()=>{});
}

import './workspace.js?v=2.0.158';
