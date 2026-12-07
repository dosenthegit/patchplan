import { randomUUID, X509Certificate } from 'node:crypto';
import { execFile } from 'node:child_process';
import { promisify } from 'node:util';
import { mkdir, mkdtemp, readFile, rm, stat, writeFile } from 'node:fs/promises';
import { join, resolve } from 'node:path';
import { gunzipSync } from 'node:zlib';
import { InputError } from './schedule.mjs';

const run = promisify(execFile);
const packageTypes = {alpine:['alpine','apk'],debian:['debian','deb'],ubuntu:['ubuntu','deb'],
  rhel:['redhat','rpm'],rocky:['rocky','rpm'],almalinux:['alma','rpm'],'opensuse-leap':['opensuse.leap','rpm']};
const property = (name,value)=>({name:'aquasecurity:trivy:'+name,value});
const field = (value,max)=>typeof value==='string' && value.length<=max && /^[A-Za-z0-9._+~:%^-]*$/.test(value);

export function decodePackageEvidence(encoded) {
  try {
    if (typeof encoded!=='string' || encoded.length>960000 || !/^[A-Za-z0-9+/]+={0,2}$/.test(encoded)) throw new Error();
    const evidence = JSON.parse(gunzipSync(Buffer.from(encoded,'base64'),{maxOutputLength:8*1024*1024}).toString('utf8'));
    if (!field(evidence.distro,40) || !field(evidence.release,40) || !field(evidence.arch,40) ||
        !Array.isArray(evidence.packages) || evidence.packages.length>20000 ||
        !['complete','partial','unsupported','failed'].includes(evidence.state)) throw new Error();
    for (const row of evidence.packages) {
      if (!Array.isArray(row) || row.length!==7 || !field(row[0],160) || !row[0] || !field(row[1],160) || !row[1] ||
          !field(row[2],40) || !row[2] || !field(row[3],160) || !field(row[4],160) ||
          !field(row[5],160) || !/^\d{0,9}$/.test(row[6])) throw new Error();
    }
    return {distro:evidence.distro,release:evidence.release,arch:evidence.arch,state:evidence.state,packages:evidence.packages};
  } catch { throw new InputError('Invalid or oversized OS package inventory.'); }
}

export function makeSbom(evidence) {
  if (!Object.hasOwn(packageTypes,evidence.distro) || !evidence.release || !evidence.arch) return null;
  const [family,type] = packageTypes[evidence.distro];
  const components = evidence.packages.map(([name,version,arch,source,sourceVersion,sourceRelease,sourceEpoch])=>{
    const epochVersion = /^(\d+):(.+)$/.exec(version);
    const qualifiers = new URLSearchParams({arch,distro:family+'-'+evidence.release});
    if (epochVersion && epochVersion[1]!=='0') qualifiers.set('epoch',epochVersion[1]);
    const packageVersion = epochVersion?.[2] ?? version;
    const purl = 'pkg:'+type+'/'+encodeURIComponent(family)+'/'+encodeURIComponent(name)+'@'+encodeURIComponent(packageVersion)+'?'+qualifiers;
    return {type:'library','bom-ref':purl,name,version,purl,
      properties:[property('PkgID',name+'@'+version),property('PkgType',family),
        ...[['SrcName',source],['SrcVersion',sourceVersion],['SrcRelease',sourceRelease],['SrcEpoch',sourceEpoch]]
          .filter(([,value])=>value).map(([key,value])=>property(key,value))]};
  });
  const rootRef=randomUUID();
  return {$schema:'http://cyclonedx.org/schema/bom-1.5.schema.json',bomFormat:'CycloneDX',specVersion:'1.5',
    serialNumber:'urn:uuid:'+randomUUID(),version:1,
    metadata:{timestamp:new Date().toISOString(),component:{type:'application',name:'Patchplan host package inventory',
      'bom-ref':rootRef,properties:[property('SchemaVersion','2')]}},
    components:[{type:'operating-system',name:family,version:evidence.release,'bom-ref':'os',
      properties:[property('Class','os-pkgs'),property('Type',family)]},...components],
    dependencies:[{ref:rootRef,dependsOn:['os']},{ref:'os',dependsOn:components.map(item=>item['bom-ref'])}]};
}

async function scannerCA(directory, publicCA, extraCA) {
  try {
    await stat(publicCA);
  } catch {
    const error = new Error();
    error.code = 'TRIVY_PUBLIC_CA';
    throw error;
  }
  if (!extraCA) return publicCA;
  try {
    const metadata = await stat(extraCA);
    if (!metadata.isFile() || metadata.size>1024*1024) throw new Error();
    const pem = await readFile(extraCA,'utf8');
    const certificates=pem.match(/-----BEGIN CERTIFICATE-----[\s\S]*?-----END CERTIFICATE-----/g) ?? [];
    if (!certificates.length || certificates.some(cert=>!new X509Certificate(cert).ca)) throw new Error();
    const bundle = join(directory,'registry-ca.pem');
    await writeFile(bundle,(await readFile(publicCA,'utf8'))+'\n'+certificates.join('\n')+'\n',{mode:0o600});
    return bundle;
  } catch {
    const error = new Error();
    error.code = 'TRIVY_EXTRA_CA';
    throw error;
  }
}

function scanFailure(error) {
  const diagnostic = String(error.stderr ?? '');
  if (error.code==='TRIVY_PUBLIC_CA') return 'The container is missing its public CA certificate bundle. Rebuild or update the Patchplan image.';
  if (error.code==='TRIVY_EXTRA_CA') return 'The configured extra Trivy CA file is unreadable or does not contain valid PEM CA certificates.';
  if (error.code==='ENOSPC' || /no space left|disk quota exceeded/i.test(diagnostic)) {
    return 'Trivy ran out of space while writing its database or temporary files.';
  }
  if (error.code==='ENOENT') return 'The Trivy executable or its required runtime files are missing from the container.';
  if (['EACCES','EROFS'].includes(error.code) || /permission denied|read-only file system/i.test(diagnostic)) {
    return 'Trivy cannot access its cache or temporary directory. Check write permissions on the Patchplan data volume.';
  }
  if (/x509|certificate verify|certificate signed by unknown/i.test(diagnostic)) {
    return 'Trivy could not verify the registry TLS certificate. If a TLS proxy is used, mount its CA and set PATCHPLAN_TRIVY_CA_FILE.';
  }
  if (/too many requests|toomanyrequests|rate.limit|\b429\b/i.test(diagnostic)) {
    return 'The Trivy vulnerability database registry rate-limited the download.';
  }
  if (error.killed || /context deadline exceeded|i\/o timeout|timed out/i.test(diagnostic)) return 'The central Trivy scan or database download timed out.';
  if (/unknown flag|flag provided but not defined|unknown command/i.test(diagnostic)) return 'The installed Trivy executable does not support a required scan option.';
  if (/db update error|failed to download|no such host|connection refused|network is unreachable|server misbehaving|connection reset|dial tcp/i.test(diagnostic)) {
    return 'Trivy could not fetch the vulnerability database. Check DNS and outbound HTTPS from the Patchplan container.';
  }
  if (/cyclonedx|sbom decode|cannot decode sbom/i.test(diagnostic)) return 'Trivy could not read the generated CycloneDX package inventory.';
  if (error instanceof SyntaxError) return 'Trivy did not return valid JSON.';
  return 'Central Trivy scan failed'+(Number.isInteger(error.code)?' (exit code '+error.code+')':'')+'. Check the scanner and database access.';
}

export async function scanPackageEvidence(evidence,binary,cacheDir,{
  publicCA=process.env.SSL_CERT_FILE || '/etc/ssl/certs/ca-certificates.crt', extraCA=process.env.PATCHPLAN_TRIVY_CA_FILE
}={}) {
  const base = {os:[evidence.distro,evidence.release,evidence.arch].filter(Boolean).join(' '),
    findings:[],total:0,packages:evidence.packages.length,source:'central'};
  const sbom = makeSbom(evidence);
  if (evidence.state==='failed' || sbom && evidence.state!=='unsupported' && !evidence.packages.length) return {...base,status:'failed',reason:'The agent could not collect the OS package database.'};
  if (!sbom || evidence.state==='unsupported') return {...base,status:'unsupported',reason:'Distribution is outside central scan coverage.'};
  cacheDir = resolve(cacheDir);
  let directory;
  try {
    await mkdir(cacheDir,{recursive:true,mode:0o700});
    directory = await mkdtemp(join(cacheDir,'work-'));
    const sslCA = await scannerCA(directory,publicCA,extraCA);
    const file = join(directory,'host.json');
    await writeFile(file,JSON.stringify(sbom),{mode:0o600});
    const {stdout,stderr} = await run(binary,['sbom','--cache-dir',cacheDir,'--scanners','vuln',
      '--pkg-types','os','--format','json','--offline-scan','--list-all-pkgs','--ignorefile','/dev/null','--no-progress','--timeout','4m',file],
      {cwd:directory,timeout:270000,maxBuffer:24*1024*1024,
        env:{PATH:'/usr/bin:/bin',HOME:directory,TMPDIR:directory,SSL_CERT_FILE:sslCA,TRIVY_DISABLE_TELEMETRY:'true'}});
    const scan = JSON.parse(stdout);
    const targets = (scan.Results ?? []).filter(row=>row.Class==='os-pkgs');
    const findings = targets.flatMap(row=>row.Vulnerabilities ?? []).filter(row=>row.VulnerabilityID && row.PkgName && row.InstalledVersion)
      .map(row=>({id:row.VulnerabilityID,package:row.PkgName,installed:row.InstalledVersion,
        fixed:row.FixedVersion,severity:row.Severity,title:row.Title}));
    const weights = ['CRITICAL','HIGH','MEDIUM','LOW','UNKNOWN'];
    const rank = severity=>weights.includes(severity)?weights.indexOf(severity):weights.length;
    findings.sort((a,b)=>rank(a.severity)-rank(b.severity));
    if (scan.Metadata?.OS?.EOSL || /unsupported (?:os|operating system)|(?:os|operating system).{0,80}(?:not supported|end.of.life)/i.test(stderr) ||
        !targets.some(row=>row.Packages?.length)) {
      return {...base,status:'unsupported',findings:findings.slice(0,300),total:findings.length,reason:'Trivy could not verify coverage for this OS release.'};
    }
    const scanned = targets.reduce((sum,target)=>sum+(target.Packages?.length ?? 0),0);
    const incomplete = evidence.state==='partial' || scanned<evidence.packages.length;
    return {...base,status:incomplete || findings.length>300?'partial':'completed',
      reason:incomplete?'Some installed packages could not be verified.':'',
      findings:findings.slice(0,300),total:findings.length};
  } catch (error) {
    return {...base,status:'failed',reason:scanFailure(error)};
  } finally {
    if (directory) await rm(directory,{force:true,recursive:true}).catch(()=>{});
  }
}
