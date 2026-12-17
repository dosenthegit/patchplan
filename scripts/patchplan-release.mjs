// External CLI. Never deployed in the Patchplan image.
import {spawnSync} from 'node:child_process';
import {createHash,createPublicKey,verify} from 'node:crypto';
import {readFileSync,writeFileSync,mkdirSync} from 'node:fs';
import {resolve,join} from 'node:path';
import {fileURLToPath} from 'node:url';
import assert from 'node:assert/strict';
const root=fileURLToPath(new URL('../',import.meta.url));
const json=f=>JSON.parse(readFileSync(f,'utf8'));
const hash=b=>createHash('sha256').update(b).digest('hex');
const write=(f,b)=>writeFileSync(f,b,{flag:'wx',mode:0o600});
const [op,...args]=process.argv.slice(2);
const version=json(join(root,'package.json')).agentVersion;
const targets=['linux-amd64','linux-arm64','windows-amd64'];
function run(cmd,argv,options={}){
 const r=spawnSync(cmd,argv,{cwd:root,stdio:'inherit',...options});
 if(r.error)throw r.error;
 if(r.status!==0)throw Error(cmd+' failed');
 return r.stdout;
}
function validate(packet,key){
 const {manifest,signature,files}=packet,m=JSON.parse(manifest);
 assert.equal(JSON.stringify(m),manifest);
 assert.equal(m.schema,'patchplan-release-v1');assert.equal(m.version,version);
 assert(targets.includes(m.target)&&m.profile==='official');
 const now=Math.floor(Date.now()/1000);
 assert(Number.isSafeInteger(m.issued)&&Number.isSafeInteger(m.expires)&&m.issued<=now+300&&m.issued<m.expires&&m.expires>now&&m.expires-m.issued<=2592000);
 assert.deepEqual(Object.keys(files).sort(),Object.keys(m.files).sort());
 const layout=m.target==='windows-amd64'?['Install-Runner.ps1','Inventory.ps1','Runner.ps1','Transport.ps1','patchplan-windows-inventory.exe']:
  ['patchplan-agent-'+m.target,'install.sh','enroll.py','patchplan-agent-go.service','patchplan-agent-go.timer','patchplan-agent-go.openrc'];
 assert.deepEqual(Object.keys(files).sort(),layout.sort());
 for(const [name,encoded] of Object.entries(files)){
  assert(/^[a-zA-Z0-9][a-zA-Z0-9._-]{0,100}$/.test(name)&&!name.includes('..'));
  const b=Buffer.from(encoded,'base64');assert(b.length&&b.toString('base64')===encoded);
  assert.equal(hash(b),m.files[name]);
 }
 const pub=createPublicKey(readFileSync(key));
 assert.equal(pub.asymmetricKeyType,'ed25519');
 assert(verify(null,Buffer.from(manifest),pub,Buffer.from(signature,'base64')));
 return {Version:m.version,ManifestSHA256:hash(manifest),ReleaseKey:pub.export({type:'spki',format:'der'}).subarray(-32).toString('base64')};
}
if(op==='build'){
 const out=resolve(args[0]);mkdirSync(out,{mode:0o700});
 const image='patchplan-build:'+version;
 run('docker',['build','-t',image,'.']);
 const id=run('docker',['image','inspect','--format','{{.Id}}',image],{stdio:['ignore','pipe','inherit']}).toString().trim();
 assert(/^sha256:[a-f0-9]{64}$/.test(id));
 run('bash',['scripts/ci-verify-image.sh',id]);
 for(const target of targets){
  const b=run('docker',['run','--rm','--read-only','--network','none','--cap-drop','ALL','--security-opt','no-new-privileges',id,'node','scripts/official-release.mjs','export',target],{stdio:['ignore','pipe','inherit'],maxBuffer:50331648});
  write(join(out,target+'.candidate.json'),b);
  const [GOOS,GOARCH]=target.split('-');
  for(const component of ['guard','tuf'])run('go',['build','-trimpath','-buildvcs=false','-o',join(out,'patchplan-'+component+'-'+target+(GOOS==='windows'?'.exe':'')),'.'],{cwd:join(root,component),env:{...process.env,CGO_ENABLED:'0',GOOS,GOARCH}});
 }
 run('trivy',['image','--format','cyclonedx','--output',join(out,'image.cdx.json'),id]);
 write(join(out,'build.json'),JSON.stringify({version,id,commit:run('git',['rev-parse','HEAD'],{stdio:['ignore','pipe','inherit']}).toString().trim()}));
}else if(op==='test'){
 run('npm',['run','build']);
 run('node',['--test','scripts/*.test.mjs'],{env:{...process.env,PATCHPLAN_TIMEZONE:'Etc/UTC'}});
 for(const name of ['linux-package-managers','native-route','local-guard-policy','ci-verify-image'])run('python3',['scripts/'+name+'.test.py']);
 for(const component of ['agents/go','agents/windows/go','guard','signer','tuf'])run('go',['test','./...'],{cwd:join(root,component)});
}else if(op==='manifest'){
 const [file,dest]=args;write(dest,json(file).manifest);
}else if(op==='sign'){
 // Run on a separate signer. Pin the reviewed bytes before invoking OpenSSL.
 const [file,expected,key,dest]=args,b=readFileSync(file);
 assert.equal(hash(b),expected);assert.equal(JSON.parse(b).schema,'patchplan-release-v1');
 const signature=run('openssl',['pkeyutl','-sign','-rawin','-inkey',resolve(key),'-in',resolve(file)],{stdio:['ignore','pipe','inherit']});
 assert.equal(hash(readFileSync(file)),expected);assert.equal(signature.length,64);write(dest,signature);
}else if(op==='attach'){
 const [file,sig,key,dest]=args,c=json(file);
 const packet={manifest:c.manifest,signature:readFileSync(sig).toString('base64'),files:c.files};
 validate(packet,key);write(dest,JSON.stringify(packet));
}else if(op==='verify'||op==='publish'){
 const [file,key,pinned,dest]=args,b=readFileSync(file),p=JSON.parse(b);
 const approval=validate(p,key);assert.equal(approval.ManifestSHA256,pinned);
 if(op==='publish'){
  const dir=join(resolve(dest),version,JSON.parse(p.manifest).target);mkdirSync(dir,{recursive:true});
  write(join(dir,hash(b)+'.packet.json'),b);
 }else write(dest,JSON.stringify(approval));
}else if(op==='job'){
 const [file,dest]=args,j=json(file);
 for(const id of [j.device,j.id])assert(/^[a-f0-9]{8}(-[a-f0-9]{4}){3}-[a-f0-9]{12}$/.test(id));
 assert(['linux','windows-update','winget'].includes(j.channel));
 assert(j.action===j.channel||j.action==='reboot'&&j.channel!=='winget');
 assert(Number.isSafeInteger(j.deadline)&&j.deadline>Date.now()&&j.deadline<=Date.now()+86400000);
 for(const list of [j.packages,j.excluded])assert(Array.isArray(list)&&list.every(n=>typeof n==='string'&&/^[A-Za-z0-9][A-Za-z0-9+_.:-]{0,199}$/.test(n)));
 assert(j.packages.length<=50&&j.excluded.length<=2500);
 assert(j.action!=='reboot'||!j.packages.length&&!j.excluded.length);
 write(dest,['patchplan-job-v1',j.device,j.channel,j.id,j.action,j.deadline,j.packages.join(','),j.excluded.join(','),''].join('\n'));
}else throw Error('Use build, test, manifest, sign, attach, verify, publish or job. See docs/LOCKED.md.');
