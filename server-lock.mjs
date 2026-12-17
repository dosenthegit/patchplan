// Startup checks for the Linux container. The deployment authority owns the
// image, mounts and environment. These checks are diagnostics, not attestation.
import { readFileSync, realpathSync, statSync, existsSync } from 'node:fs';
import { isAbsolute } from 'node:path';
import { defaults, validateSettings } from './operations.mjs';
import { createHash } from 'node:crypto';

const unescapeMount = value => value.replace(/\\([0-7]{3})/g,(_,n)=>String.fromCharCode(parseInt(n,8)));
const beneath = (path,root) => root==='/' || path===root || path.startsWith(root+'/');
export function parseMounts(raw) {
  return raw.trim().split('\n').map(line=>{
    const f=line.split(' ');
    return {path:unescapeMount(f[4]),ro:f[5].split(',').includes('ro')};
  });
}
export function readOnlyPath(path,mounts,{tree=false}={}) {
  const match=mounts.filter(m=>beneath(path,m.path)).sort((a,b)=>b.path.length-a.path.length);
  return !!match.length && match.filter(m=>m.path===match[0].path).every(m=>m.ro) &&
    (!tree || mounts.every(m=>!beneath(m.path,path)||m.ro));
}
export function verifyKernelBoundary(status,mounts,uid=1000) {
  const value=name=>status.match(new RegExp('^'+name+':\\s*([^\\n]+)','m'))?.[1].trim();
  if(uid!==1000 || ['CapInh','CapPrm','CapEff','CapBnd','CapAmb'].some(k=>!/^0+$/.test(value(k)||'')) ||
     value('NoNewPrivs')!=='1' || value('Seccomp')!=='2')
    throw Error('Container requires UID 1000, all capabilities dropped, no-new-privileges and seccomp filtering.');
  if(!readOnlyPath('/',mounts)||['/app','/usr','/etc','/bin','/lib','/lib64','/sbin'].some(p=>!readOnlyPath(p,mounts,{tree:p!=='/etc'})))
    throw Error('Container root and executable trees must be read-only.');
  // Docker injects writable /etc/hosts, hostname and resolv.conf; reject other
  // writable mounts below /etc, which could change loaders or trust.
  if(mounts.some(m=>beneath(m.path,'/etc')&&!m.ro&&!['/etc/hosts','/etc/hostname','/etc/resolv.conf'].includes(m.path)))
    throw Error('Unexpected writable mount in /etc.');
  const state=['/data','/tmp','/exports','/dev','/proc','/sys'];
  const runtimeFiles=['/etc/hosts','/etc/hostname','/etc/resolv.conf'];
  if(mounts.some(m=>!m.ro&&!state.some(root=>beneath(m.path,root))&&!runtimeFiles.includes(m.path)))
    throw Error('Unexpected writable container mount. Mount only designated operational state.');

}
export function verifyContainer(config=process.env) {
  if(!existsSync(new URL('./.locked-image',import.meta.url))) return {container:false};
  const mounts=parseMounts(readFileSync('/proc/self/mountinfo','utf8'));
  verifyKernelBoundary(readFileSync('/proc/self/status','utf8'),mounts,process.getuid());
  for(const path of ['/var/run/docker.sock','/run/docker.sock','/run/containerd/containerd.sock','/run/crio/crio.sock','/var/run/secrets/kubernetes.io/serviceaccount/token'])
    if(existsSync(path))throw Error('Container runtime or Kubernetes API credentials must not be mounted.');

  const check=(path,tree=false)=>{
    if(!isAbsolute(path)||!readOnlyPath(path,mounts,{tree})||!readOnlyPath(realpathSync(path),mounts,{tree}))
      throw Error('Trust or configuration path must be mounted read-only: '+path);
  };
  if((config.PATCHPLAN_DATA_DIR||config.PATCHMON_DATA_DIR||'/data')!=='/data')
    throw Error('Container state must be stored under /data.');
  // Reject symlinked data roots or nested writable application paths.
  if(realpathSync('/data')!=='/data'||(statSync('/data').uid!==1000&&statSync('/data').gid!==1000))
    throw Error('/data must be an independent volume accessible to UID/GID 1000.');
  for(const name of ['PATCHPLAN_SERVER_POLICY_FILE','PATCHPLAN_GATEWAY_SECRET_FILE',
    'PATCHPLAN_SMTP_PASSWORD_FILE','PATCHPLAN_SIGNING_POLICY_FILE','PATCHPLAN_OFFICIAL_TRUST_POLICY_FILE',
    'PATCHPLAN_PERMISSION_BASELINE_FILE','PATCHPLAN_TRIVY_CA_FILE','SSL_CERT_FILE'])
    if(config[name])check(config[name]);
  if(config.PATCHPLAN_TUF_REPOSITORY_DIR)check(config.PATCHPLAN_TUF_REPOSITORY_DIR,true);
  if(config.PATCHPLAN_OFFICIAL_TRUST_POLICY_FILE){
    const value=JSON.parse(readFileSync(config.PATCHPLAN_OFFICIAL_TRUST_POLICY_FILE,'utf8'));
    if(value.releaseDir)check(value.releaseDir,true);
  }
  if(config.PATCHPLAN_INTEGRATIONS==='true')check('/policy.json');
  if(config.PATCHPLAN_TRIVY_BINARY && config.PATCHPLAN_TRIVY_BINARY!=='/usr/local/bin/trivy')
    throw Error('The image supplies the only allowed Trivy executable.');
  return {container:true};
}
export function policyDocument(raw) {
  const input=JSON.parse(raw);
  if(!input||typeof input!=='object'||Array.isArray(input)||
    Object.keys(input).some(k=>!Object.hasOwn(defaults,k)&&k!=='contactThreshold'&&k!=='dnsEnrollment'))
    throw Error('Invalid server policy keys.');
  const {contactThreshold=48,dnsEnrollment=false,...settings}=input;
  const policy={...structuredClone(defaults),...settings};
  if(!validateSettings(policy)||!Number.isInteger(contactThreshold)||contactThreshold<1||contactThreshold>8760||typeof dnsEnrollment!=='boolean')
    throw Error('Invalid server policy values.');
  return {settings:policy,contactThreshold,dnsEnrollment,sha256:createHash('sha256').update(raw).digest('hex')};
}
export function loadServerPolicy(db,file) {
  if(file)return policyDocument(readFileSync(file,'utf8'));
  // Old custom settings must be exported by the deployment operator. Never
  // silently discard restrictions or treat a database row as security policy.
  const table=db.prepare("SELECT 1 FROM sqlite_master WHERE type='table' AND name='ops_config'").get();
  const old=table&&db.prepare('SELECT settings FROM ops_config WHERE id=1').get();
  const row=db.prepare('SELECT payload FROM rollout_workspace WHERE id=1').get();
  const legacyThreshold=row?JSON.parse(row.payload).threshold:undefined;
  if((old&&Object.keys(defaults).some(k=>JSON.stringify(JSON.parse(old.settings)[k]??defaults[k])!==JSON.stringify(defaults[k])))||
     (legacyThreshold!=null&&legacyThreshold!==48))
    throw Error('Export existing settings to a read-only PATCHPLAN_SERVER_POLICY_FILE before upgrading. See docs/SERVER-SECURITY.md.');
  return policyDocument('{}');
}
