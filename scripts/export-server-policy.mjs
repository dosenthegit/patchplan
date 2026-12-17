// Run offline or as a separate read-only command before the upgrade.
import { DatabaseSync } from 'node:sqlite';
import { existsSync } from 'node:fs';
import { defaults } from '../operations.mjs';
const path=process.argv[2]|| (existsSync('/data/patchplan.sqlite')?'/data/patchplan.sqlite':'/data/patchmon.sqlite');
const db=new DatabaseSync(path,{readOnly:true});
const table=db.prepare("SELECT 1 FROM sqlite_master WHERE type='table' AND name='ops_config'").get();
const row=table&&db.prepare('SELECT settings FROM ops_config WHERE id=1').get();
const s=row?JSON.parse(row.settings):{};
const state=db.prepare('SELECT payload FROM rollout_workspace WHERE id=1').get();
console.log(JSON.stringify({...defaults,...Object.fromEntries(Object.keys(defaults).filter(k=>Object.hasOwn(s,k)).map(k=>[k,s[k]])),
  contactThreshold:state?JSON.parse(state.payload).threshold??48:48,dnsEnrollment:false},null,2));
db.close();
