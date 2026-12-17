// The HTTP boundary never returns executable candidate bytes. A separate
// reviewed build is required, even for an authenticated signing worker.
import {hashes} from './signing.mjs';
export function signingExportMetadata({target,version,profile,files,request}) {
  return {target,version,profile,hashes:hashes(files),request};
}
export function reconstructSigningExport(metadata,local,expectedProfile,expectedVersion,requestId){
  const {target,version,profile,hashes:expected,request}=metadata;
  if (profile!==expectedProfile||version!==expectedVersion||!request||request.id!==requestId||
    request.target!==target||request.profile!==profile||request.version!==version||
    Object.hasOwn(metadata,'files')||JSON.stringify(hashes(local))!==JSON.stringify(expected)||
    JSON.stringify(expected)!==JSON.stringify(request.files))throw Error('Independent build does not match the signing request');
  return {target,version,profile,files:local,request};
}
