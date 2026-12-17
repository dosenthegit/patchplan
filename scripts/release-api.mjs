// Service client. The gateway authenticates the workload and sets trusted headers.
import {readFileSync as read} from 'node:fs';
import {Agent,request} from 'node:https';
import {createHash} from 'node:crypto';
const [action,param]=process.argv.slice(2);
const env=process.env;
const json=file=>JSON.parse(read(file));
const digest=x=>createHash('sha256').update(x).digest('hex');
if(action==='audit'){
  let prev='',seq=0;
  for(const row of json(param)){
    if(row.seq!==++seq||JSON.parse(row.body).prev!==prev||digest(row.body)!==row.digest)throw Error('Broken chain');
    prev=row.digest;
  }
  if(!seq||process.argv[4]&&process.argv[4]!==prev)throw Error('Missing events or checkpoint mismatch');
  console.log(prev);process.exit(0);
}
const url=new URL(env.PATCHPLAN_URL);
if(url.protocol!=='https:'||url.href!==url.origin+'/'||!env.SIGNING_PROFILE)throw Error('Set HTTPS origin and profile');
url.pathname='/api/schedule/signing';
url.searchParams.set('profile',env.SIGNING_PROFILE);
const agent=new Agent({cert:env.CLIENT_CERT&&read(env.CLIENT_CERT),key:env.CLIENT_KEY&&read(env.CLIENT_KEY),ca:env.CLIENT_CA&&read(env.CLIENT_CA),rejectUnauthorized:true});
const headers={Origin:url.origin,'Content-Type':'application/json'};
if(env.SERVICE_TOKEN_FILE)headers.Authorization='Bearer '+read(env.SERVICE_TOKEN_FILE,'utf8').trim();
if(env.GATEWAY_JWT_FILE)headers['X-Workload-Identity']=read(env.GATEWAY_JWT_FILE,'utf8').trim();
function call(action,data={}){
  return new Promise((resolve,reject)=>{
    const req=request(url,{agent,headers,method:action==='status'?'GET':'POST'},res=>{
      if(res.statusCode!==200){res.resume();return reject(Error('Signing API HTTP '+res.statusCode))}
      const parts=[];let size=0;
      res.on('data',part=>{if((size+=part.length)>50*1024*1024)res.destroy(Error('Response limit'));else parts.push(part)});
      res.on('error',reject);res.on('end',()=>{try{resolve(JSON.parse(Buffer.concat(parts)))}catch(e){reject(e)}});
    });
    req.on('error',reject);req.setTimeout(60000,()=>req.destroy(Error('Signing API timeout')));
    req.end(action==='status'?undefined:JSON.stringify({...data,action}));
  });
}
let result;
if(action==='pair'){
  const ticket=json(param);
  if(ticket.profile!==env.SIGNING_PROFILE||ticket.expires<=Date.now())throw Error('Wrong or expired invitation');
  result=await call(action,{secret:ticket.secret});
}
else if(action==='status')result=await call(action);
else if(['request','preview','ensure'].includes(action))result=await call(action,{target:param});
else if(action==='export'){
  const metadata=await call(action,{requestId:param});
  // Reconstruct from a separately reviewed checkout, never from HTTP bytes.
  process.env.PATCHPLAN_TIMEZONE ||= 'Etc/UTC';
  const {bundle}=await import('../signing.mjs');
  const {reconstructSigningExport}=await import('../signing-boundary.mjs');
  const localVersion=json(new URL('../package.json',import.meta.url)).agentVersion;
  result=reconstructSigningExport(metadata,bundle(metadata.target,localVersion),env.SIGNING_PROFILE,localVersion,param);
}
else if(action==='verify')result=await call(action,{id:param});
else if(action==='import'||action==='validate'){
  const {requestId,packet,attestation}=json(param);
  const {id}=await call(action,{requestId,packet,attestation});
  result=action==='validate'?{id}:await call('verify',{id});
  if(result.id!==digest(packet.manifest))throw Error('Unexpected manifest');
}else throw Error('Use status, preview, request, export, import, verify or audit');
console.log(JSON.stringify(result));
