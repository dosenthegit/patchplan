import test from 'node:test';
import assert from 'node:assert/strict';
import {mkdtempSync,mkdirSync,writeFileSync,symlinkSync,rmSync} from 'node:fs';
import {tmpdir} from 'node:os';
import {join} from 'node:path';
import {tufRepository} from '../tuf-repository.mjs';
test('TUF mirror exposes only immutable metadata and current timestamp over HTTPS',()=>{
 const dir=mkdtempSync(join(tmpdir(),'patchplan-tuf-'));
 try{
   mkdirSync(join(dir,'corp','metadata'),{recursive:true});mkdirSync(join(dir,'corp','targets'));
   writeFileSync(join(dir,'corp','metadata','1.root.json'),'{}');
   writeFileSync(join(dir,'corp','metadata','root.json'),'{}');
   writeFileSync(join(dir,'corp','metadata','timestamp.json'),'{}');
   writeFileSync(join(dir,'secret.key'),'secret');
   symlinkSync(join(dir,'secret.key'),join(dir,'corp','metadata','2.root.json'));
   const serve=tufRepository(dir);
   function call(path,method='GET',origin='https://patchplan.example'){
     const res={code:0,body:null,writeHead(code){this.code=code;return this;},end(body){this.body=body;return this;}};
     const handled=serve({method},res,new URL(path,origin),origin);return {handled,...res};
   }
   assert.equal(call('/tuf/corp/metadata/1.root.json').code,200);
   assert.equal(call('/tuf/corp/metadata/timestamp.json','HEAD').body,undefined);
   for(const name of ['root.json','2.root.json','private.key','1.root.json?x=1'])assert.equal(call('/tuf/corp/metadata/'+name).code,404);
   assert.equal(call('/tuf/corp/metadata/1.root.json','POST').code,405);
   assert.equal(call('/tuf/corp/metadata/1.root.json','GET','http://patchplan.example').code,404);
   assert.equal(call('/api/schedule/signing').handled,false);
 }finally{rmSync(dir,{recursive:true,force:true});}
});
