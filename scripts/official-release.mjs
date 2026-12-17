// Run export inside the already-tested image, never on a host that holds the
// signing keys. The external publisher independently verifies the build and
// signs the EXACT manifest bytes. No keys are generated or read by this tool.
import { readFileSync, writeFileSync, mkdirSync } from 'node:fs';
import { join } from 'node:path';
process.env.PATCHPLAN_TIMEZONE ||= 'Etc/UTC';
const {bundle,hashes,targets,check}=await import('../signing.mjs');
const version=JSON.parse(readFileSync(new URL('../package.json',import.meta.url))).agentVersion;
const [action,...args]=process.argv.slice(2);
const readJson=path=>JSON.parse(readFileSync(path,'utf8'));
const write=(path,data)=>writeFileSync(path,data,{flag:'wx',mode:0o644});
if(action==='export'){
  const [target]=args;
  if(!targets.includes(target))throw Error('Select linux-amd64, linux-arm64 or windows-amd64');
  const files=bundle(target,version);
  const issued=Math.floor(Date.now()/1000);
  const manifest=JSON.stringify({schema:'patchplan-release-v1',profile:'official',target,version,issued,expires:issued+30*86400,files:hashes(files)});
  process.stdout.write(JSON.stringify({manifest,files}));
}else if(action==='manifest'){
  const [candidate,output]=args;
  write(output,readJson(candidate).manifest);
}else if(action==='attach'){
  const [candidate,signaturePath,publicPolicy,destination]=args;
  const draft=readJson(candidate);
  const signature=readFileSync(signaturePath);
  if(signature.length!==64)throw Error('Expected raw Ed25519 signature');
  const policy={...readJson(publicPolicy),profile:'official',provider:'official'};
  const packet={manifest:draft.manifest,signature:signature.toString('base64'),files:draft.files};
  const v=JSON.parse(packet.manifest).version;
  const data=check(packet,policy,v,()=>draft.files);
  if(data.expires-data.issued>30*86400)throw Error('Official manifest lifetime exceeds 30 days');
  mkdirSync(destination,{mode:0o755});
  write(join(destination,data.target+'.json'),JSON.stringify({manifest:packet.manifest,signature:packet.signature}));
  write(join(destination,data.target+'.packet.json'),JSON.stringify(packet));
  console.log(data.target,data.version,data.id);
}else{
  throw Error('Use export TARGET, manifest CANDIDATE OUTPUT or attach CANDIDATE SIGNATURE PUBLIC_POLICY NEW_DIRECTORY');
}
