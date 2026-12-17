// Public TUF metadata only. The repository is published independently.
import {constants, lstatSync, openSync, fstatSync, readSync, closeSync} from 'node:fs';
import {isAbsolute,join,resolve} from 'node:path';
const metadataName=/^(?:[1-9][0-9]{0,15}\.(?:root|targets|snapshot)\.json|timestamp\.json)$/;
const targetName=/^[a-f0-9]{64}\.(?:linux-amd64|linux-arm64|windows-amd64)\.json$/;
export function tufRepository(directory=''){
  if(directory&&!isAbsolute(directory))throw new Error('PATCHPLAN_TUF_REPOSITORY_DIR must be absolute.');
  const base=directory&&resolve(directory);
  return function serve(req,res,url,origin){
    if(!url.pathname.startsWith('/tuf/'))return false;
    const finish=(status)=>{res.writeHead(status,{'Cache-Control':'no-store','X-Content-Type-Options':'nosniff'}).end();return true;};
    if(!base||!origin.startsWith('https://')||url.search)return finish(404);
    if(!['GET','HEAD'].includes(req.method))return finish(405);
    const m=/^\/tuf\/([A-Za-z0-9_-]{1,48})\/(metadata|targets)\/([^/]+)$/.exec(url.pathname);
    if(!m||!(m[2]==='metadata'?metadataName:targetName).test(m[3]))return finish(404);
    const limit=m[2]==='metadata'?2*1024*1024:32768;
    let fd;
    try{
      // The publisher must be separate, and the mount read-only to Patchplan.
      for(const path of [base,join(base,m[1]),join(base,m[1],m[2])]){
        const info=lstatSync(path);if(!info.isDirectory()||info.isSymbolicLink())return finish(404);
      }
      fd=openSync(join(base,m[1],m[2],m[3]),constants.O_RDONLY|constants.O_NOFOLLOW|constants.O_NONBLOCK);
      const info=fstatSync(fd);
      if(!info.isFile()||info.size<1||info.size>limit)return finish(404);
      const content=Buffer.alloc(info.size);
      // readFileSync on an fd may grow unbounded for a changing file; read an exact bounded length instead.
      const count=readSync(fd,content,0,content.length,0);
      if(count!==content.length)return finish(404);
      const bytes=content;
      res.writeHead(200,{'Content-Type':'application/json','Content-Length':bytes.length,'X-Content-Type-Options':'nosniff','Cache-Control':'no-store'});
      res.end(req.method==='HEAD'?undefined:bytes);return true;
    }catch{return finish(404);}finally{if(fd!==undefined)closeSync(fd);}
  }
}
