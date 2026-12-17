// Runs both at the repository root and inside the built container via stdin.
import assert from 'node:assert/strict';
import { readFileSync, accessSync, constants } from 'node:fs';
import { execFileSync } from 'node:child_process';
import { createHash } from 'node:crypto';
import { gunzipSync } from 'node:zlib';
import { agentBundle, agentRuntime, windowsAgentArtifact } from './agent-download.mjs';
import { bundle, hashes, targets } from './signing.mjs';
const {agentVersion:version}=JSON.parse(readFileSync('./package.json'));
const root='./agents/go/build/';
const digest=bytes=>createHash('sha256').update(bytes).digest('hex');
for(const [arch,machine] of [['amd64',62],['arm64',183]]){
  const path=root+'patchplan-agent-linux-'+arch;
  accessSync(path,constants.X_OK);
  const bytes=readFileSync(path);
  assert.ok(bytes.length>=64 && bytes.subarray(0,6).equals(Buffer.from([0x7f,0x45,0x4c,0x46,2,1])),path+' is not a 64-bit little-endian ELF');
  assert.equal(bytes.readUInt16LE(18),machine,path+' architecture');
  if(arch==='amd64' && process.arch==='x64')assert.equal(execFileSync(path,['--version'],{encoding:'utf8'}).trim(),'Patchplan Go agent '+version);
}
const exe=readFileSync(root+'patchplan-windows-inventory.exe');
assert.equal(exe.subarray(0,2).toString(),'MZ');
const pe=exe.readUInt32LE(0x3c);
assert.equal(exe.subarray(pe,pe+4).toString('hex'),'50450000');
assert.equal(exe.readUInt16LE(pe+4),0x8664);
const artifact=windowsAgentArtifact();
assert.equal(artifact.sha256,digest(exe));
assert.deepEqual(gunzipSync(Buffer.from(artifact.gzip,'base64')),exe);
assert.ok(JSON.stringify(artifact).length<=7500000,'Windows helper exceeds size limit');
for(const channel of ['windows-update','winget']){
  for(const entry of [agentBundle(channel,version),agentRuntime(channel,version)]){
    const runner=Buffer.from(entry.files['Runner.ps1'],'base64').toString('utf8');
    assert.ok(runner.includes("$script:inventoryHash = '"+artifact.sha256+"'"),channel+' helper binding');
    assert.ok(JSON.stringify(entry).length<=1900000,channel+' bundle exceeds size limit');
  }
}
// Exercise publication export for all architectures, including on pull requests.
for(const target of targets){
  const candidate=JSON.parse(execFileSync(process.execPath,['scripts/official-release.mjs','export',target],{encoding:'utf8',maxBuffer:32*1024*1024}));
  const manifest=JSON.parse(candidate.manifest);
  assert.equal(manifest.schema,'patchplan-release-v1');
  assert.equal(manifest.profile,'official');
  assert.equal(manifest.target,target);
  assert.equal(manifest.version,version);
  assert.equal(manifest.expires-manifest.issued,30*86400);
  assert.deepEqual(candidate.files,bundle(target,version));
  assert.deepEqual(manifest.files,hashes(candidate.files));
  assert.equal(Object.hasOwn(candidate,'signature'),false);
  console.log('PASS: unsigned release candidate '+target);
}
