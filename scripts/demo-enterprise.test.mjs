import test from 'node:test';
import assert from 'node:assert/strict';
import {demoApi} from '../demo.mjs';
test('Enterprise sample data has enrolled agents and remains read-only',async()=>{
  const read=(route,params='')=>demoApi('/api/demo/'+route,'GET',new URLSearchParams(params));
  assert.equal(read('overview').stats.total,24);
  assert.equal(read('inventory').hosts.length,24);
  assert.ok(read('patches').rows.some(r=>r.channel==='windows-update'));
  assert.ok(read('patches').rows.some(r=>r.channel==='linux'));
  assert.throws(()=>demoApi('/api/demo/overview','POST',new URLSearchParams()),{status:405});
  assert.equal((await read('reports/pdf','kind=patch')).subarray(0,5).toString(),'%PDF-');
});
