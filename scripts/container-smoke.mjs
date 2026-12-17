import assert from 'node:assert/strict';

const base = 'http://127.0.0.1:3000';
const unauthenticated = (path,options) => fetch(base+path,{...options,redirect:'manual',signal:AbortSignal.timeout(6000)});
const gateway={'x-patchplan-gateway':process.env.PATCHPLAN_GATEWAY_SECRET,'x-patchplan-user':'ci','x-patchplan-role':'admin'};
const fetchLocal=(path,options={})=>unauthenticated(path,{...options,headers:{...gateway,...options.headers}});
async function json(path) {
  const res = await fetchLocal(path);
  assert.equal(res.status,200,path);
  return res.json();
}

assert.equal(process.getuid(),1000,'The container must run as the unprivileged Node user');
assert.equal((await unauthenticated('/healthz')).status,204);
assert.equal((await unauthenticated('/')).status,403);
assert.equal((await unauthenticated('/api/workspace')).status,403);
assert.equal((await unauthenticated('/api/workspace',{headers:{...gateway,'x-patchplan-gateway':'invalid'}})).status,403);
assert.equal((await unauthenticated('/api/security',{headers:{'x-patchplan-gateway':gateway['x-patchplan-gateway']}})).status,401);
assert.equal((await fetchLocal('/')).status,200);
const security = await json('/api/security');
assert.equal(security.mode,'enterprise');
assert.equal(security.enterprise,true);
assert.equal(security.role,'admin');
assert.equal(security.serverPolicyLocked,true);
const initialPolicy=await json('/api/schedule/operations');
assert.equal(initialPolicy.policy.locked,true);
assert.equal(initialPolicy.serverLock.policyLocked,true);
assert.equal((await fetchLocal('/api/schedule/operations',{method:'POST',headers:{Origin:process.env.PATCHPLAN_ORIGIN,'Content-Type':'application/json'},body:JSON.stringify({...initialPolicy.policy,restrict:!initialPolicy.policy.restrict})})).status,403);
assert.deepEqual(await json('/api/schedule/rollout'),{statuses:[],rebootRequired:[]});
const bootstrap = await fetchLocal('/api/schedule/agent-bootstrap/Get-PatchplanAgent.sh');
assert.equal(bootstrap.status,403);
assert.equal((await fetchLocal('/api/schedule/agent-bootstrap?channel=linux')).status,403);
assert.equal(security.agentTrustProvider,'official');
assert.equal((await json('/api/schedule/signing')).configured,false);
for (const path of ['download','go-binary','go-stage'])assert.equal((await fetchLocal('/api/runner/'+path,{method:'POST'})).status,401);
assert.equal((await fetchLocal('/api/runner/enroll',{method:'POST'})).status,401);
// Public test certificate representing an identity verified by the isolated test gateway.
const deviceCertificate="-----BEGIN CERTIFICATE-----\nMIIBoDCCAUWgAwIBAgIUHdG2Ra8YN1MYZkEqmgAi2/dWxNswCgYIKoZIzj0EAwIw\nGDEWMBQGA1UEAwwNYS5leGFtcGxlLm9yZzAeFw0yNjEyMTYxODIzNDlaFw0zNjEy\nMTMxODIzNDlaMBgxFjAUBgNVBAMMDWEuZXhhbXBsZS5vcmcwWTATBgcqhkjOPQIB\nBggqhkjOPQMBBwNCAARNXReCa/Dqyt63ZeeX2CuoxTDKKr6RxeeO49c4leU2asVY\nGmCIk/nod6jAobcPS1UOKMva1X4Fdi0iZoMcdQXQo20wazAdBgNVHQ4EFgQUTru2\nRnn832IlCYMZVcpGmv0D9wwwHwYDVR0jBBgwFoAUTru2Rnn832IlCYMZVcpGmv0D\n9wwwDwYDVR0TAQH/BAUwAwEB/zAYBgNVHREEETAPgg1hLmV4YW1wbGUub3JnMAoG\nCCqGSM49BAMCA0kAMEYCIQCw5YzbMORtz7H/eDJ8e+oNXw2a3Q8zQkwXxDLrLBzE\n6QIhANFH51rqa6cvjnFx0pZZq/jraBANBBYGF8pfF+dvey0V\n-----END CERTIFICATE-----\n";
for (const path of ['download','go-binary','go-stage'])
  assert.equal((await fetchLocal('/api/runner/'+path,{method:'POST',headers:{'x-patchplan-client-cert':encodeURIComponent(deviceCertificate)}})).status,410);

assert.equal((await json('/api/demo/overview')).stats.total,24);
const inventory = await json('/api/demo/inventory');
assert.equal(inventory.hosts.length,24);
assert.equal((await json('/api/demo/reports')).hostCount,24);
assert.ok((await json('/api/demo/patches')).rows.some(row=>row.channel==='windows-update'));
const vulnerabilities = await fetchLocal('/vulnerabilities');
assert.equal(vulnerabilities.status,200);
const scanPage=await vulnerabilities.text();
assert.match(scanPage,/id="scan-content"/);
assert.match(scanPage,/src="\/vulnerabilities\.js(?:\?[^"]*)?"/);
assert.match(await (await fetchLocal('/vulnerabilities.js')).text(),/Schedule scan/);
assert.deepEqual((await json('/api/schedule/vulnerabilities')).hosts,[]);
assert.equal((await unauthenticated('/api/schedule/vulnerabilities')).status,403);
const sampleRuns=await json('/api/demo/schedules');
assert.ok(sampleRuns.runs.length>0);
assert.equal((await json('/api/schedule')).runs.length,0);
assert.ok((await json('/api/demo/schedules/result?id='+sampleRuns.runs[0].id)).rows.length);
assert.equal((await fetchLocal('/api/demo/schedules',{method:'POST'})).status,405);
async function checkPdf(path) {
  const pdf = await fetchLocal(path);
  assert.equal(pdf.status,200,path);
  assert.match(pdf.headers.get('content-type'),/^application\/pdf$/);
  assert.equal(Buffer.from(await pdf.arrayBuffer()).subarray(0,5).toString(),'%PDF-');
}
for (const kind of ['patch','vulnerabilities','winget','package-inventory']) {
  await checkPdf('/api/demo/reports/pdf?kind='+kind);
}
assert.equal((await fetchLocal('/api/demo/reports/pdf',{method:'POST'})).status,405);
assert.equal((await unauthenticated('/api/runner/poll',{method:'POST'})).status,403);
assert.equal((await fetchLocal('/api/workspace',{
  method:'PUT',headers:{'Content-Type':'application/json',Origin:'https://example.invalid'},body:'{}'
})).status,403);
const data={hosts:[],guide:[],runs:[],history:[],threshold:48};
const host={id:'a',name:'test',site:'QA',env:'Test',group:'Ops',os:'Linux'};
for (const duplicate of [{...host,id:'b',name:'TEST'},{...host,name:'other'}]) {
  const invalid={...data,hosts:[host,duplicate]};
  assert.equal((await fetchLocal('/api/workspace',{
    method:'PUT',headers:{'Content-Type':'application/json',Origin:process.env.PATCHPLAN_ORIGIN},body:JSON.stringify({revision:0,data:invalid})
  })).status,400);
}
assert.equal((await fetchLocal('/api/workspace',{
  method:'PUT',headers:{'Content-Type':'application/json',Origin:process.env.PATCHPLAN_ORIGIN},body:JSON.stringify({revision:0,data})
})).status,200);
assert.deepEqual((await json('/api/workspace')).data,data);
assert.equal((await fetchLocal('/api/workspace',{method:'PUT',headers:{Origin:process.env.PATCHPLAN_ORIGIN,'Content-Type':'application/json'},body:JSON.stringify({revision:1,data:{...data,threshold:99}})})).status,403);
const reportPost=(path,payload)=>fetchLocal('/api/reports'+path,{method:'POST',
  headers:{Origin:process.env.PATCHPLAN_ORIGIN,'Content-Type':'application/json'},body:JSON.stringify(payload)});
const definition={name:'Local test',days:7,recipients:['ops@example.invalid']};
const created=await reportPost('',definition);
assert.equal(created.status,200);
const {id}=await created.json();
const listing=await json('/api/reports');
assert.equal(listing.canManage,true);
const {revision}=listing.definitions.find(item=>item.id===id);
assert.equal((await reportPost('',{...definition,id,revision,recipients:['other@example.invalid']})).status,200);
assert.equal((await reportPost('/send',{id,revision})).status,409);
assert.equal((await json('/api/reports')).deliveries.length,0);
for (const kind of ['vulnerabilities','winget','package-inventory']) {
  const saved = await reportPost('',{...definition,kind});
  assert.equal(saved.status,200);
  const {id} = await saved.json();
  const report = (await json('/api/reports')).definitions.find(item=>item.id===id);
  assert.equal(report.kind,kind);
  if (kind==='winget') assert.equal(report.scope.os,'Windows');
  await checkPdf('/api/reports/pdf?id='+id);
}
console.log('Enterprise gateway, SQLite writes, demo reports and request isolation passed.');
