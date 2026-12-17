import test from 'node:test';
import assert from 'node:assert/strict';
import {readFileSync} from 'node:fs';
const read = file => readFileSync(new URL('../'+file,import.meta.url),'utf8');
test('Compose default image and npm root versions match the server release',()=>{
  const {version}=JSON.parse(read('package.json'));
  const lock=JSON.parse(read('package-lock.json'));
  assert.equal(lock.version,version);
  assert.equal(lock.packages[''].version,version);
  assert.equal(read('compose.yaml').match(/PATCHPLAN_IMAGE:-patchplan:([0-9.]+)-local\}/)?.[1],version);
});
test('active Linux and PowerShell agent releases match package metadata',()=>{
 const {agentVersion}=JSON.parse(read('package.json'));
 assert.match(read('agents/go/main.go'),new RegExp('version\\s*=\\s*"'+agentVersion.replaceAll('.','\\.')+'"'));
 assert.ok(read('agents/windows/Runner.ps1').includes(agentVersion));
});
