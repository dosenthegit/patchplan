import {signingExportMetadata} from './signing-boundary.mjs';
import {tufRepository} from './tuf-repository.mjs';
import {signing} from './signing.mjs';
import {sbom} from './integrations/sbom.mjs';
import {bridge,project} from "./integration-export.mjs";
import {service} from './backup.mjs';
import { timeZone } from './timezone.mjs';
import { windowsInventory } from './windows-central.mjs';
import { scanPackageEvidence } from './trivy-central.mjs';
import { existsSync, readFileSync } from 'node:fs';
import {createServer} from 'node:http';
import { join } from 'node:path';
import { DatabaseSync } from 'node:sqlite';
import worker from './dist/server/index.js';
import { scheduler, InputError } from './schedule.mjs';
import { reports } from './reports.mjs';
import { demoApi } from './demo.mjs';
import { security, securityMode } from './security.mjs';
import { verifyContainer, loadServerPolicy } from './server-lock.mjs';

process.umask(0o077);
const boundary=verifyContainer();
const {version,agentVersion}=JSON.parse(readFileSync(new URL('./package.json',import.meta.url),'utf8'));
console.log(`Starting Patchplan v${version}.`);
const mode = securityMode(process.env.PATCHPLAN_SECURITY_MODE);
console.log(`Patchplan security mode: ${mode}.`);
const maxBodyBytes = 1_800_000;
const configuredOrigins = new Map();
for (const value of (process.env.PATCHPLAN_ORIGIN || process.env.PATCHMON_ORIGIN || '').split(',').map(value => value.trim()).filter(Boolean)) {
  const url = new URL(value);
  if (url.protocol!=='https:' || url.username || url.password || url.href !== url.origin + '/') {
    throw new Error('PATCHPLAN_ORIGIN must contain HTTPS origins without paths.');
  }
  if (configuredOrigins.has(url.host) && configuredOrigins.get(url.host) !== url.origin) {
    throw new Error('Each host and port in PATCHPLAN_ORIGIN may use only one protocol.');
  }
  configuredOrigins.set(url.host, url.origin);
}

const dataDirectory = process.env.PATCHPLAN_DATA_DIR || process.env.PATCHMON_DATA_DIR || '/data';
const currentDatabase = join(dataDirectory, 'patchplan.sqlite');
const previousDatabase = join(dataDirectory, 'patchmon.sqlite');
const databaseFile = !existsSync(currentDatabase) && existsSync(previousDatabase) ? previousDatabase : currentDatabase;
const db = new DatabaseSync(databaseFile);
db.exec('PRAGMA busy_timeout = 5000; PRAGMA journal_mode = WAL; PRAGMA trusted_schema = OFF;');
if (!db.prepare("SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = 'rollout_workspace'").get()) {
  const migration = readFileSync(new URL('./drizzle/0000_workspace.sql', import.meta.url), 'utf8');
  db.exec(migration.replace('CREATE TABLE ', 'CREATE TABLE IF NOT EXISTS '));
}

const serverPolicy=loadServerPolicy(db,process.env.PATCHPLAN_SERVER_POLICY_FILE);
const access=security(db);
if (access.enterprise && (!configuredOrigins.size || [...configuredOrigins.values()].some(origin=>!origin.startsWith('https://')))) {
  throw new Error('Enterprise mode requires explicit HTTPS origins.');
}
const agentOrigin = process.env.PATCHPLAN_AGENT_ORIGIN?.trim() || '';
if (agentOrigin && (!/^https:\/\/(?:[a-z0-9.-]+|\[[a-f0-9:]+\])(?::\d+)?$/i.test(agentOrigin) ||
    ![...configuredOrigins.values()].includes(agentOrigin))) {
  throw new Error('PATCHPLAN_AGENT_ORIGIN must match one of the PATCHPLAN_ORIGIN values.');
}

const releases=signing(db,agentVersion);
const serveTuf=tufRepository(process.env.PATCHPLAN_TUF_REPOSITORY_DIR);
const schedule = scheduler(db,Date.now,{agentRelease:agentVersion,
  signing:releases,centralTrivy:true,serverPolicy});
const trivyPending = new Set();
async function scanNextTrivy(platform) {
  if (trivyPending.has(platform)) return;
  const job = schedule.nextTrivy(platform);
  if (!job) return;
  trivyPending.add(platform);
  const started=Date.now();
  try {
    let report;
    let windows=false;
    try {
      const evidence=JSON.parse(job.payload);
      windows=evidence.platform==='windows';
      report = windows ? windowsInventory(evidence) : await scanPackageEvidence(evidence,
        process.env.PATCHPLAN_TRIVY_BINARY || '/usr/local/bin/trivy',join(dataDirectory,'trivy'));
    } catch (error) {
      console.error('Trivy evidence processing failed:',error.message);
      report={status:'failed',total:0,findings:[],source:'central',packages:0,
        platform:windows?'windows':undefined, reason:windows?'Windows application inventory could not be processed.':'Central Trivy could not process the collected package inventory.'};
    }
    report.queueWaitMs=Math.max(0,started-job.evidenceReceived);
    report.scanDurationMs=Date.now()-started;
    try { schedule.saveTrivy(job.host,job.id,report); }
    catch (error) {
      if (error.status===409) console.info('Trivy result discarded because its scan was cancelled or replaced.');
      else throw error;
    }
  } finally { trivyPending.delete(platform); }
}

const reporting = reports(db,schedule.reportInventory,process.env,Date.now,{requireTls:access.enterprise});
const tasks=service(db,dataDirectory,schedule,reporting);
const sendDueReports = () => reporting.tick().catch(error=>console.error('Reporting:',error.message));
const clock = setInterval(() => {
  sendDueReports();
  for (const platform of ['linux','windows']) {
    scanNextTrivy(platform).catch(error=>console.error('Central scan:',error.message));
  }
  try { releases.tick(); } catch(error){console.error("Release observation:",error.message)}
  try { schedule.tick(); tasks.tick(); }
  catch (error) { console.error('Scheduler:', error.message); }
}, 10_000);
clock.unref();

const env = { contactThreshold:serverPolicy.contactThreshold, isRemoving: id=>Boolean(db.prepare('SELECT 1 FROM host_removal WHERE host=?').get(id)), DB: {
  prepare(sql) {
    const statement = db.prepare(sql);
    return {
      async first() { return statement.get() ?? null; },
      bind(...values) {
        return {
          async run() { return { meta: { changes: statement.run(...values).changes } }; }
        };
      }
    };
  }
} };

function fail(res, status, message, code) {
  res.writeHead(status, { 'Content-Type': 'application/json; charset=utf-8', 'Cache-Control': 'no-store' });
  res.end(JSON.stringify({message,code}));
}


function respond(res,result,{ demo = false } = {}) {
  const headers={'Cache-Control':'no-store','X-Content-Type-Options':'nosniff'};
  if (Buffer.isBuffer(result)) {
    const filename=demo?'patchplan-demo-report.pdf':'patchplan-report.pdf';
    return res.writeHead(200,{...headers,'Content-Type':'application/pdf',
      'Content-Disposition':'attachment; filename="'+filename+'"'}).end(result);
  }
  return res.writeHead(200,{...headers,'Content-Type':'application/json; charset=utf-8'}).end(JSON.stringify(result));
}

const server = createServer({ headersTimeout:15_000, requestTimeout:45_000, maxHeaderSize:16_384 },async (req, res) => {
  try {
    if (req.url === '/healthz' && ['GET', 'HEAD'].includes(req.method)) {
      db.prepare('SELECT revision FROM rollout_workspace LIMIT 1').get();
      res.writeHead(204, { 'Cache-Control': 'no-store' }).end();
      return;
    }
    const requestHost = req.headers.host ?? '';
    if (!/^(?:[a-z0-9.-]+|\[[a-f0-9:]+\])(?::\d{1,5})?$/i.test(requestHost)) {
      return fail(res, 400, 'Invalid Host header.');
    }
    const key = requestHost.toLowerCase();
    const origin = configuredOrigins.get(key);
    if (!origin) return fail(res, 421, 'The request host does not match the configured workspace address.');
    if (!req.url?.startsWith('/') || req.url.startsWith('//') || req.url.includes('\\')) {
      return fail(res, 400, 'Invalid path.');
    }
    const url = new URL(req.url, origin);
    if (url.pathname !== req.url.split('?')[0]) return fail(res, 400, 'Invalid path.');
    if(serveTuf(req,res,url,origin))return;
    const linuxBootstrap = url.pathname==='/api/schedule/agent-bootstrap/Get-PatchplanAgent.sh';
    const isSchedule = /^\/api\/(schedule|runner)(\/|$)/.test(url.pathname);
    const isDownload = url.pathname==='/api/runner/download';
    const isGoBinaryDownload = url.pathname==='/api/runner/go-binary';
    const isGoStage = url.pathname==='/api/runner/go-stage';
    const isRunner = isDownload || isGoBinaryDownload || isGoStage || ['/api/runner/poll','/api/runner/report','/api/runner/enroll'].includes(url.pathname);
    const isReport = /^\/api\/reports(\/|$)/.test(url.pathname);
    let fingerprint='', principal, auditSubject='', certificate;
    if (isRunner) {
      if (req.method!=='POST') return fail(res,405,'Method not allowed.');
      certificate=access.agentCertificate(req.headers,origin);
      fingerprint=certificate?certificate.fingerprint256.replaceAll(':','').toLowerCase():'';
      if (isDownload || isGoBinaryDownload || isGoStage) return fail(res,410,'Install independently verified releases locally.');
      if (!origin.startsWith('https://')) return fail(res,403,'Agent runtime operations require HTTPS.','agent_https_required');
      const needsEnrollment = url.pathname.endsWith('/enroll');
      const pattern=needsEnrollment ? /^Bearer enroll-[a-f0-9]{64}$/ : /^Bearer [a-f0-9]{64}$/;
      if (!pattern.test(req.headers.authorization ?? '')) return fail(res,401,'Invalid agent credentials.');
    } else {
      principal = access.user(req.headers,origin);
      if (!['GET','HEAD'].includes(req.method)) {
        res.once('finish',()=>{
          try { access.record(principal,req.method,url.pathname,res.statusCode,auditSubject); }
          catch (error) { console.error('Audit write failed:',error.message); }
        });
      }
      access.authorize(principal,req.method,url.pathname);
    }
    if (url.pathname==='/workspace-timezone.js' && req.method==='GET') {
      return res.writeHead(200,{'Content-Type':'text/javascript; charset=utf-8','Cache-Control':'no-store',
        'X-Content-Type-Options':'nosniff'}).end('export const timeZone = '+JSON.stringify(timeZone)+';');
    }
    if (url.pathname==='/api/security' && req.method==='GET') return respond(res,{version,agentVersion,mode:access.mode,
      enterprise:access.enterprise,role:principal.role,userKey:principal.id,agentOrigin:agentOrigin || null,
      agentTrustProvider:releases.provider(),managedInstallation:true,dnsEnrollment:access.enterprise&&serverPolicy.dnsEnrollment,serverPolicyLocked:true});
    if ((linuxBootstrap || url.pathname==='/api/schedule/agent-bootstrap') && req.method==='GET') {
      if (principal.role!=='admin') return fail(res,403,'Administrator access is required.');
      return fail(res,403,"Install from an independently verified agent package. Server bootstrap is disabled.");
    }
    if (url.pathname==='/api/security/audit' && req.method==='GET') return respond(res,{events:access.history()});
    if (url.pathname.startsWith('/api/demo/')) {
      return respond(res,await demoApi(url.pathname,req.method,url.searchParams),{demo:true});
    }
    const signingPath=url.pathname==='/api/schedule/signing';
    if(signingPath && !['admin','signing'].includes(principal?.role))return fail(res,403,'Administrator access required.');
    const bodyLimit = signingPath ? 48*1024*1024 : url.pathname === '/api/runner/poll' ? 1024 * 1024 : isDownload || isGoBinaryDownload ? 1024 : isRunner ? 64 * 1024 : maxBodyBytes;
    let body;
    if ((req.method === 'POST' && (isSchedule || isReport)) || (req.method === 'PUT' && url.pathname === '/api/workspace')) {
      if ((!isRunner && req.headers.origin !== origin) || (isRunner && req.headers.origin) || !req.headers['content-type']?.startsWith('application/json')) {
        return fail(res, 403, 'Request denied.');
      }
      if (Number(req.headers['content-length']) > bodyLimit) {
        req.resume();
        return fail(res, 413, 'The workspace has reached its storage limit.');
      }
      const chunks = [];
      let size = 0;
      for await (const chunk of req.iterator({ destroyOnReturn: false })) {
        size += chunk.length;
        if (size > bodyLimit) {
          req.resume();
          return fail(res, 413, 'The workspace has reached its storage limit.');
        }
        chunks.push(chunk);
      }
      body = Buffer.concat(chunks);
    }
    if (isSchedule || isReport) {
      let payload = {};
      if (body) {
        try { payload = JSON.parse(body); } catch { return fail(res, 400, 'Invalid JSON.'); }
        if (!payload || typeof payload !== 'object' || Array.isArray(payload)) return fail(res, 400, 'Invalid JSON.');
      }
      if(signingPath){
        if(!['POST','GET'].includes(req.method))return fail(res,405,'Method not allowed.');
        const action=req.method==='GET'?'status':payload.action;
        if(!['status','export','import','verify','publish','revoke','download','approve','pause','resume','request','preview','ensure','events','review','validate','reject','pair','invite','restore','promote'].includes(action))return fail(res,400,'Unknown signing action.');
        auditSubject='signing '+action;
        if(action==='download')return fail(res,410,'Obtain agent packages from the independent release authority.');
        try{
          const result=releases.api(action,{...payload,profile:payload.profile||url.searchParams.get('profile')},principal.id,{role:principal.role,enterprise:access.enterprise,authorization:req.headers.authorization});
          auditSubject+=' '+String(result.id||payload.id||result.target||'').replace(/[^a-z0-9-]/gi,'').slice(0,64);
          return respond(res,action==='export'?signingExportMetadata(result):result);
        }catch(e){if(e instanceof SyntaxError||e instanceof TypeError)return fail(res,400,'Malformed signing envelope.');throw e}
      }
      auditSubject=[payload.host,payload.channel,payload.id ?? payload.name,
        url.pathname==='/api/schedule/host-removal' && ['confirm-local-removal','force-removal'].includes(payload.action)?payload.action:null].filter(value=>typeof value==='string')
        .map(value=>value.replace(/[\x00-\x1f\x7f]/g,'').slice(0,160)).join(' / ');
      if(url.pathname==='/api/schedule/findings'&&req.method==='GET'){
        const term=(url.searchParams.get('q')||'').trim().slice(0,100).toUpperCase();
        const severity=url.searchParams.get('severity')==='CRITICAL'?'CRITICAL':'';
        const rows=db.prepare(`WITH findings AS (
          SELECT s.host,h.value->>'name' hostname,f.value->>'id' cve,f.value->>'package' package,f.value->>'severity' severity,s.received
          FROM rollout_workspace w,json_each(w.payload,'$.hosts') h JOIN trivy_scan s ON s.host=h.value->>'id',json_each(s.result,'$.findings') f
          WHERE w.id=1 AND h.value->>'os'='Linux' AND (?='' OR f.value->>'severity'=?)
          AND (?='' OR instr(upper(f.value->>'id'),?) OR instr(upper(f.value->>'package'),?)))
          SELECT *,count(*) OVER() total FROM findings ORDER BY hostname,cve LIMIT 200`).all(severity,severity,term,term,term);
        return respond(res,{rows,total:rows[0]?.total||0});
      }
      if(url.pathname==='/api/schedule/sbom'){
        if(req.method!=='POST')return fail(res,405,'Method not allowed.');
        if(principal?.role!=='admin')return fail(res,403,'Administrator access required.');
        const params=url.searchParams;
        for(const key of params.keys()){
          if(!['host','team','system','group','site','env','os','distribution'].includes(key) ||
             !params.get(key)?.trim() || params.getAll(key).length!==1)return fail(res,400,'Invalid host filter.');
        }
        const hosts=schedule.sbomHostIds(params);
        if(!hosts.length)return fail(res,404,'No matching hosts.');
        auditSubject='Local SBOM / '+hosts.length+' hosts';
        const rows=project(db,schedule.ops,{hosts,names:true,inventory:true});
        if(rows.reduce((n,r)=>n+(r.components?.length||0),0)>50000)
          return fail(res,413,'Select a smaller host group for this export.');
        return respond(res,sbom(rows));
      }
      if(url.pathname==='/api/schedule/operations'){
        const admin=principal?.role==='admin',ops=schedule.ops;
        if(req.method==='POST'){
          if(!admin)return fail(res,403,'Administrator access required.');
          if(payload.integrationAction){auditSubject='integrations '+String(payload.integrationAction).slice(0,12);integrations.act(payload.integrationAction)}
          else if(payload.backup===true)await tasks.run();
          else ops.save(payload);
        }else if(req.method!=='GET')return fail(res,405,'Method not allowed.');
        const params=url.searchParams;
        if(params.has('overdue'))return respond(res,{rows:ops.overdue()});
        if(params.has('history'))return respond(res,{history:ops.history(params.get('host')||'',(params.get('q')||'').slice(0,160))});
        const s=ops.settings();
        return respond(res,{timeZone,version,mode:access.mode,autoUpdate:false,serverLock:{...boundary,policyLocked:true,policySHA256:serverPolicy.sha256,contactThreshold:serverPolicy.contactThreshold,dnsEnrollment:access.enterprise&&serverPolicy.dnsEnrollment},
          integrations:admin?integrations.info():undefined,smtp:admin?reporting.configured:undefined,smtpInfo:admin?reporting.smtpInfo:undefined,health:ops.health(),restart:schedule.rebootRequiredHosts(),
          policy:admin?s:{days:s.days,securityDays:s.securityDays},status:admin?tasks.status():null});
      }
      const result = isReport ? await reporting.api(url.pathname,req.method,payload,url.searchParams) :
        schedule.api(url.pathname,req.method,payload,req.headers.authorization,url.searchParams,fingerprint,origin.startsWith('https://'),principal,certificate);
      if(url.pathname==='/api/schedule/package-inventory' && req.method==='GET')result.canExport=principal?.role==='admin';
      if (url.pathname==='/api/schedule/exceptions' && req.method==='GET') result.canManage=['operator','admin'].includes(principal?.role);
      if (url.pathname==='/api/schedule/vulnerabilities' && req.method==='GET') result.canScan = principal?.role==='operator' || principal?.role==='admin';
      if (url.pathname==='/api/schedule' && req.method==='GET') result.canSchedule = principal?.role==='operator' || principal?.role==='admin';
      if (url.pathname==='/api/reports' && req.method==='GET') result.canManage = principal?.role==='admin';
      if (url.pathname==='/api/schedule/inventory' && req.method==='GET' && result.host) {
        result.canRequestScan = principal?.role==='operator' || principal?.role==='admin';
      }
      if (isRunner && url.pathname.endsWith('/enroll')) access.record({id:'device:'+fingerprint,role:'agent'},req.method,url.pathname,200,result.host+' / '+result.channel);
      if (principal && !auditSubject && typeof result?.id==='string') auditSubject=result.id;
      return respond(res,result);
    }
    const response = await worker.fetch(new Request(url, { method: req.method, headers: req.headers, body }), env);
    const headers = Object.fromEntries(response.headers);
    res.writeHead(response.status, headers).end(Buffer.from(await response.arrayBuffer()));
  } catch (error) {
    if (error instanceof InputError) return fail(res, error.status, error.message);
    console.error('HTTP request failed:', error.message);
    fail(res, 500, 'An internal error occurred.');
  }
});
const integrations=bridge(db,schedule.ops);
server.listen(3000, '0.0.0.0', () => {
  console.log('Patchplan is listening on port 3000.');
  sendDueReports();
});
for (const signal of ['SIGINT', 'SIGTERM']) {
  process.once(signal, () => { clearInterval(clock); const pending=Promise.allSettled([reporting.stop(),tasks.stop()]); server.close(async () => { try { await pending; } finally { db.close(); } }); });
}
