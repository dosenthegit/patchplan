// Offline utility. Execute only from a reviewed copy of the source tree.
import {readFileSync as read,writeFileSync as write,mkdirSync} from 'node:fs';
import {createPublicKey,sign} from 'node:crypto';
import {join} from 'node:path';
process.env.PATCHPLAN_TIMEZONE ||= "Etc/UTC";
const {bundle,hashes,digest,targets,check}=await import("../signing.mjs");
const [action,input,dir,keyPath]=process.argv.slice(2);
const json=p=>JSON.parse(read(p));
const version=json(new URL('../package.json',import.meta.url)).agentVersion;
const output=v=>console.log(JSON.stringify(v));
const layout=target=>{
  const names=target==='windows-amd64'?['Install-Runner.ps1','Inventory.ps1','Runner.ps1','Transport.ps1','patchplan-windows-inventory.exe']:
    ['patchplan-agent-'+target,'install.sh','enroll.py','patchplan-agent-go.service','patchplan-agent-go.timer','patchplan-agent-go.openrc'];
  return Object.fromEntries(names.map(k=>[k,null]));
};
const allowed=name=>/^[a-zA-Z0-9][a-zA-Z0-9._-]{0,100}$/.test(name);
if(action==='attach'){
  const draft=json(input);
  const signature=read(dir);
  if(signature.length!==64)throw Error('Expected raw Ed25519 signature');
  draft.signature=signature.toString('base64');
  check(draft,json(keyPath),version,layout);
  output(draft);
}else if(action==='export'){
  if(!/^[a-zA-Z0-9_-]{1,48}$/.test(dir||''))throw Error('Provide a profile');
  output({target:input,profile:dir,version,files:bundle(input,version)});
}else if(action==='policy'){
  const key=createPublicKey(read(input));
  if(key.asymmetricKeyType!=='ed25519')throw Error('Requires Ed25519');
  output({profile:dir,mode:'audit',keys:[key.export({format:'jwk'}).x].map(x=>Buffer.from(x,'base64url').toString('base64')),deny:[]});
}else if(action==='verify'||action==='unpack'){
  const p=json(input);
  const verified=check(p,json(dir),version,layout);
  if(action==='unpack'){
    mkdirSync(keyPath,{mode:0o700});
    for(const [k,b] of Object.entries(p.files))write(join(keyPath,k),Buffer.from(b,'base64'),{flag:'wx',mode:0o600});
  }
  output(verified);
}else{
  const {target,profile,version:v,files}=json(input);
  if(!targets.includes(target)||v!==version||!allowed(profile)||JSON.stringify(Object.keys(files).sort())!==JSON.stringify(Object.keys(layout(target)).sort()))throw Error('Invalid export');
  const path=k=>join(dir,k);
  if(action==='extract'){
    mkdirSync(dir,{mode:0o700});
    for(const [k,b] of Object.entries(files))write(path(k),Buffer.from(b,'base64'),{flag:'wx',mode:0o600});
  }else if(action==='bind'){
    if(target!=='windows-amd64')throw Error('Windows only');
    const hash=digest(read(path('patchplan-windows-inventory.exe')));
    const runner=read(path('Runner.ps1'),'utf8');
    if(!/^\$script:inventoryHash = '[a-f0-9]{64}'/m.test(runner))throw Error('Missing helper binding');
    write(path('Runner.ps1'),runner.replace(/^\$script:inventoryHash = '[a-f0-9]{64}'/m,"$script:inventoryHash = '"+hash+"'"));
  }else if(action==='sign'||action==='prepare'){
    for(const k of Object.keys(files))files[k]=read(path(k)).toString('base64');
    const issued=Math.floor(Date.now()/1000);
    const manifest=JSON.stringify({schema:'patchplan-release-v1',profile,target,version,issued,expires:issued+30*86400,files:hashes(files)});
    if(action==='prepare'){
      write(keyPath,manifest,{flag:'wx',mode:0o600});
      output({manifest,files});process.exit(0);
    }
    const key=read(keyPath);
    if(createPublicKey(key).asymmetricKeyType!=='ed25519')throw Error('Expected Ed25519 key');
    output({manifest,signature:sign(null,Buffer.from(manifest),key).toString('base64'),files});
  }else throw Error('Use export, policy, verify, extract, bind or sign');
}
