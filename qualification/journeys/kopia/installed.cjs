'use strict';
const assert=require('node:assert/strict'),fs=require('node:fs'),path=require('node:path');
const [mode]=process.argv.slice(2);
process.env.PW_CASE_ROSTER='op-backup';
const {run}=require('./sso.cjs');
async function main(){
  if(mode==='commission'){
    assert.equal(process.env.PW_CA_FRESH,'1');return run(null,true);
  }
  assert.equal(mode,'returning');assert(!process.env.PW_CA_FRESH&&!process.env.PW_MAIL_PORT);
  const grant=JSON.parse(fs.readFileSync(path.join(process.env.PW_SITE,'grant.json'),'utf8'));
  assert.equal(grant.binding.journey,'kopia.verify-repository');
  assert.equal(grant.owner.user,'backupoperator');assert.equal(grant.outsider.user,'backupdenied');
  assert.match(grant.previous,/^[a-f0-9]{32}$/);
  await run({...grant,journey:grant.binding.journey});
}
main().catch(()=>{process.exitCode=1;});
