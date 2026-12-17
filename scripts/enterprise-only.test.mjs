import test from 'node:test';
import assert from 'node:assert/strict';
import {DatabaseSync} from 'node:sqlite';
import {security,securityMode} from '../security.mjs';
test('Only Enterprise is accepted, even when a gateway secret exists',()=>{
  assert.equal(securityMode(),'enterprise');
  for(const mode of ['home','lab','', 'unknown'])assert.throws(()=>securityMode(mode),/enterprise/);
  assert.throws(()=>security(null,{}),/gateway secret/);
});
test('Gateway proof, HTTPS, roles and verified device identities are mandatory',t=>{
  const db=new DatabaseSync(':memory:');
  t.after(()=>db.close());
  const secret='a'.repeat(64), origin='https://console.example';
  const a=security(db,{PATCHPLAN_GATEWAY_SECRET:secret});
  const h={'x-patchplan-user':'test','x-patchplan-role':'viewer'};
  assert.throws(()=>a.user(h,origin),{status:403});
  h['x-patchplan-gateway']=secret;
  assert.throws(()=>a.user(h,'http://localhost'),{status:403});
  assert.throws(()=>a.agentCertificate(h,origin),{status:401});
  assert.throws(()=>a.authorize(a.user(h,origin),'POST','/api/schedule/runner'),{status:403});
});
