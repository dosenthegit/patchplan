import test from 'node:test';
import assert from 'node:assert/strict';
import {hashes} from '../signing.mjs';
import {signingExportMetadata,reconstructSigningExport} from '../signing-boundary.mjs';
test('HTTP export exposes only hashes and an independently matching local build is required',()=>{
 const files={'fixture.ps1':Buffer.from('fixture, not executable').toString('base64')};
 const request={id:'fixture',target:'windows-amd64',profile:'org',version:'3.0.0',files:hashes(files)};
 const meta=signingExportMetadata({...request,files,request});
 assert.equal(Object.hasOwn(meta,'files'),false);
 assert.equal(JSON.stringify(meta).includes(files['fixture.ps1']),false);
 assert.deepEqual(reconstructSigningExport(meta,files,'org','3.0.0','fixture').files,files);
 for(const [m,b,p,v,id] of [[meta,{'fixture.ps1':'d3Jvbmc='},'org','3.0.0','fixture'],[meta,files,'wrong','3.0.0','fixture'],[meta,files,'org','2.0.0','fixture'],[meta,files,'org','3.0.0','wrong'],[{...meta,files},files,'org','3.0.0','fixture']])assert.throws(()=>reconstructSigningExport(m,b,p,v,id),/Independent build/);
});
