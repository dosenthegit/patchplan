import { randomUUID } from 'node:crypto';
import { decodePackageEvidence } from './trivy-central.mjs';
import { InputError } from './schedule.mjs';

const hour = 3600000;
const severities = ['CRITICAL','HIGH','MEDIUM','LOW','UNKNOWN'];
const outcomes = ['completed','partial','unsupported','failed'];
const vulnerabilityStatuses = ['affected','fixed','not_affected','under_investigation','will_not_fix','fix_deferred','end_of_life','unknown'];
const safe = (value, size) => typeof value==='string' ? value.trim().slice(0,size) : '';

export function vulnerabilities(db, central) {
  db.exec(`CREATE TABLE IF NOT EXISTS trivy_scan (
    host TEXT PRIMARY KEY, available INTEGER NOT NULL DEFAULT 0, last_seen INTEGER,
    interval INTEGER NOT NULL DEFAULT 0, queued INTEGER, next_due INTEGER,
    lease TEXT, expires INTEGER, received INTEGER, result TEXT
  ); CREATE TABLE IF NOT EXISTS trivy_input (
    host TEXT PRIMARY KEY REFERENCES trivy_scan(host) ON DELETE CASCADE,
    lease TEXT NOT NULL, payload TEXT NOT NULL
  )`);
  const query = sql=>db.prepare(sql);
  const get = query('SELECT * FROM trivy_scan WHERE host=?');
  const contact = query(`INSERT INTO trivy_scan(host,available,last_seen) VALUES (?,?,?)
    ON CONFLICT(host) DO UPDATE SET available=excluded.available,last_seen=excluded.last_seen`);
  const due = (row,now)=>row?.available===(central?2:1) && (!row.lease || row.expires<=now) &&
    (row.queued!=null || row.next_due!=null && row.next_due<=now);

  return {
    contact(host, available, now) { contact.run(host,available?(central?2:1):0,now); },
    ready(host, now) { return due(get.get(host),now); },
    claim(host, now, scheduled=false) {
      const row=get.get(host);
      const available=scheduled && row?.available===2 && (!row.lease || row.expires<=now);
      if (!available && !due(row,now)) return {id:null};
      query('DELETE FROM trivy_input WHERE host=?').run(host);
      const id=randomUUID();
      query('UPDATE trivy_scan SET lease=?,expires=? WHERE host=?').run(id,now+10*60000,host);
      return {id};
    },
    acceptEvidence(host, body, now) {
      const row=get.get(host);
      if (!row?.lease || row.lease!==body.id || row.expires<=now) throw new InputError('The Trivy scan request expired.',409);
      const evidence=decodePackageEvidence(body.evidence);
      query('INSERT INTO trivy_input (host,lease,payload) VALUES(?,?,?) ON CONFLICT(host) DO NOTHING')
        .run(host,body.id,JSON.stringify(evidence));
      query('UPDATE trivy_scan SET expires=? WHERE host=?').run(now+24*hour,host);
      return {accepted:true};
    },
    nextInput(now) {
      return query(`SELECT i.host,i.lease AS id,i.payload FROM trivy_input i JOIN trivy_scan s ON s.host=i.host
        JOIN schedule_runner r ON r.host=i.host AND r.channel='linux'
        WHERE s.lease=i.lease AND s.expires>? ORDER BY i.rowid LIMIT 1`).get(now);
    },
    save(host, body, now) {
      const row=get.get(host);
      if (!row?.lease || row.lease!==body.id || row.expires<=now) throw new InputError('The Trivy scan request expired.',409);
      const report=body.report;
      if (!outcomes.includes(report?.status) || !Array.isArray(report.findings) || report.findings.length>1500 ||
          !Number.isSafeInteger(report.total) || report.total<report.findings.length) throw new InputError('Invalid Trivy report.');
      const scopes=['running','other-kernel','build','other','unknown'];
      const scopeCounts=report.scopeCounts && Object.fromEntries(scopes.filter(scope=>
        Number.isSafeInteger(report.scopeCounts[scope]) && report.scopeCounts[scope]>=0 && report.scopeCounts[scope]<=report.total
      ).map(scope=>[scope,report.scopeCounts[scope]]));
      const findings=report.findings.filter(item=>item && typeof item==='object').map(item=>({
        scope:scopes.includes(item.scope)?item.scope:undefined, id:safe(item.id,96), package:safe(item.package,160),
        installed:safe(item.installed,120), fixed:safe(item.fixed,180),
        severity:severities.includes(item.severity)?item.severity:'UNKNOWN',
        severitySource:safe(item.severitySource,40),
        status:vulnerabilityStatuses.includes(item.status)?item.status:'unknown',
        dataSource:safe(item.dataSource,80),
        vendorName:safe(item.vendorName,40),
        vendorSeverity:Number.isInteger(item.vendorSeverity)&&item.vendorSeverity>=0&&item.vendorSeverity<=4?item.vendorSeverity:null,
        title:safe(item.title,240),
      })).filter(item=>item.id && item.package && item.installed);
      const uniqueCves=report.source==='central' && Number.isSafeInteger(report.uniqueCves) &&
        report.uniqueCves>=0 && report.uniqueCves<=report.total ? report.uniqueCves : undefined;
      const status = report.status==='completed' && (findings.length!==report.findings.length ||
        uniqueCves===undefined && report.total>findings.length) ? 'partial' : report.status;
      query('DELETE FROM trivy_input WHERE host=?').run(host);
      query(`UPDATE trivy_scan SET lease=NULL,expires=NULL,queued=NULL,received=?,result=?,next_due=? WHERE host=?`).run(
        now,JSON.stringify({status,findings,scopeCounts,uniqueCves,runningKernel:safe(report.runningKernel,160),container:['lxc','docker','podman','container'].includes(report.container)?report.container:'',runningKernelMatched:report.runningKernelMatched===true,total:report.total,os:safe(report.os,100),reason:safe(report.reason,200),source:report.source==='central'?'central':'host',
          packages:Number.isSafeInteger(report.packages)?report.packages:undefined}),
        row.interval ? now+row.interval*hour : null,host);
      return {accepted:true};
    },
    configure(host, body, now) {
      if (body.action==='scan') {
        query('UPDATE trivy_scan SET queued=COALESCE(queued,?) WHERE host=?').run(now,host);
      } else if (body.action==='retry') {
        const row=get.get(host);
        if (row?.lease && row.expires>now) throw new InputError('This scan is still active. Cancel it before retrying.',409);
        query('DELETE FROM trivy_input WHERE host=?').run(host);
        query('UPDATE trivy_scan SET lease=NULL,expires=NULL,queued=? WHERE host=?').run(now,host);
      } else if (body.action==='cancel') {
        query('DELETE FROM trivy_input WHERE host=?').run(host);
        query('UPDATE trivy_scan SET lease=NULL,expires=NULL,queued=NULL WHERE host=?').run(host);
        query(`UPDATE schedule_result SET state='cancelled',finished=?,reservation=NULL,report=?
          WHERE host=? AND channel='trivy' AND state IN ('waiting','running')`)
          .run(now,JSON.stringify({message:'Trivy scan cancelled by an operator.'}),host);
      } else throw new InputError('Select a supported scan action.');
      return {ok:true};
    },
    list(hosts, registered, removingHosts, now) {
      const rows = new Map(query(`SELECT host,available,last_seen,interval,queued,next_due,lease,expires,received,
        json_extract(result,'$.status') AS status,json_extract(result,'$.total') AS total,json_extract(result,'$.uniqueCves') AS uniqueCves, json_extract(result,'$.scopeCounts.running') AS runningCVEs FROM trivy_scan`).all().map(row=>[row.host,row]));
      return hosts.filter(host=>host.os==='Linux' && !removingHosts.has(host.id)).map(({id,name,site,env,group})=>{
        const row=rows.get(id);
        const lastContact=registered.get(id);
        const capabilityKnown=Boolean(row && lastContact!=null && lastContact>=row.last_seen);
        const active=capabilityKnown && row.available===(central?2:1);
        return {id,name,site,env,group,available:active, capabilityStatus:active?'ready':capabilityKnown?'unavailable':registered.has(id)?'awaiting':'unregistered',lastSeen:active?row.last_seen:null,
          status:row?.status, received:row?.received, total:row?.total, uniqueCves:row?.uniqueCves, runningCVEs:row?.runningCVEs,
          running:Boolean(row?.lease && row.expires>now), queued:row?.queued!=null, hours:row?.interval ?? 0, next:row?.next_due};
      });
    },
    detail(host) {
      const row=get.get(host);
      return row?.result ? {received:row.received,...JSON.parse(row.result)} : null;
    }
  };
}
