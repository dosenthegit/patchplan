// Run from independently reviewed tooling. Never take the reference from the API.
import {readFileSync} from 'node:fs';
import {createHash} from 'node:crypto';
const [action,path,refPath,packetPath,sigPath]=process.argv.slice(2);
const json=p=>JSON.parse(readFileSync(p));
const digest=b=>createHash('sha256').update(b).digest('hex');
const hashes=files=>Object.fromEntries(Object.keys(files).sort().map(k=>[k,digest(Buffer.from(files[k],'base64'))]));
const check=ok=>{if(!ok)throw Error('Evidence mismatch')};
const exp=json(path),r=exp.request,ref=json(refPath);
const same=(a,b)=>JSON.stringify(a)===JSON.stringify(b);
check(r&&r.expires>Date.now()/1000&&r.issued<=Date.now()/1000+300&&r.expires-r.issued===3600);
check(['profile','version','target'].every(k=>r[k]===exp[k]&&r[k]===ref[k]));
check(ref.commit&&ref.imageDigest&&r.commit===ref.commit&&r.imageDigest===ref.imageDigest);
check(same(r.files,hashes(exp.files))&&same(r.files,ref.files));
if(action==='review')console.log(r.id);
else if(action==='sbom'){
  console.log(JSON.stringify({bomFormat:'CycloneDX',specVersion:'1.5',version:1,
    metadata:{component:{type:'application',name:r.target,version:r.version}},
    components:Object.entries(r.files).map(([name,content])=>({type:'file',name,hashes:[{alg:'SHA-256',content}]}))}));
}else{
  const packet=json(packetPath),m=JSON.parse(packet.manifest);
  check(m.target===r.target&&m.profile===r.profile&&m.version===r.version);
  check(same(m.files,hashes(packet.files)));
  // A separate attester must validate the timestamped Authenticode output.
  if(r.target!=='windows-amd64'||!ref.requireWindowsAttester||ref.finalFiles)check(same(m.files,ref.finalFiles||ref.files));
  if(action==='challenge')process.stdout.write(JSON.stringify({request:r,manifestId:digest(packet.manifest)}));
  else if(action==='assemble'){
    const sig=readFileSync(sigPath);check(sig.length===64);
    console.log(JSON.stringify({requestId:r.id,packet,attestation:sig.toString('base64')}));
  }else throw Error('Use review, sbom, challenge or assemble');
}
