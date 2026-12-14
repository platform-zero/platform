'use strict';
const {randomBytes}=require('node:crypto');
const c=require('./contract.cjs');
const {need,decision,equal}=c;
const synthetic=()=>randomBytes(32).toString('hex');
const cas=(n,value)=>({data:{value},options:{cas:n}});
const stale='check-and-set parameter did not match the current version';
const missing='check-and-set parameter required for this call';

async function access(client,f,who,assigned) {
  const info=decision(await client.call('GET',c.self),200).data;
  need(info.id===client.token);
  c.checkSelf(info,f,who,assigned);
  const expected=c.capabilities(f,assigned);
  const actual=decision(await client.call('POST',c.caps,{paths:Object.keys(expected)}),200).data;
  for(const [p,rights] of Object.entries(expected)) need(equal(actual[p].sort(),rights));
}
async function denied(client,method,path,body) {
  const r=await client.call(method,path,body);
  decision(r,403,'permission denied');
}
async function isolation(client,f,who,current) {
  const p=c.paths(f.record);
  await access(client,f,who,false);
  await denied(client,'LIST',p.list);
  await denied(client,'GET',p.meta);
  await denied(client,'GET',p.data);
  await denied(client,'POST',p.data,cas(current,synthetic()));
  await denied(client,'GET',c.policy(c.member));
  await denied(client,'GET',c.group(f.group));
  await denied(client,'GET','secret/data/'+f.record);
  await denied(client,'GET','keykeeper-adjacent/data/'+f.record);
  await access(client,f,who,false); // a dead session cannot pass even the last denial
}
async function limits(client,f) {
  const p=c.paths(f.record);
  // Real, valid destructive requests only on a disposable sibling. No test
  // record is the target of a delete, destroy or a policy mutation.
  const suffix='-denial-'+randomBytes(12).toString('hex');
  await denied(client,'DELETE',p.data+suffix);
  await denied(client,'POST',p.destroy+suffix,{versions:[1]});
  await denied(client,'GET',c.policy(c.member));
  // Never overwrite a real ACL, even on an incorrectly permissive fixture.
  await denied(client,'POST',c.policy('qualification'+suffix),{policy:'path "nothing" { capabilities = ["deny"] }'});
  await denied(client,'GET',c.group(f.group));
  await denied(client,'GET','secret/data/'+f.record);
  await denied(client,'GET','keykeeper-adjacent/data/'+f.record);
}
async function read(client,f,values) {
  const p=c.paths(f.record);
  const result=async path=>decision(await client.call('GET',path),200).data;
  need(decision(await client.call('LIST',p.list),200).data.keys.includes(f.record.split('/')[1]));
  const meta=await result(p.meta);
  need(meta.current_version===values.length && Object.keys(meta.versions).length===values.length);
  c.value(await result(p.data),values.length,values.at(-1));
}
async function rejectCAS(client,f,values) {
  const p=c.paths(f.record);
  await client.reject(cas(values.length-1,synthetic()),stale);
  await client.reject({data:{value:synthetic()}},missing);
  c.value(decision(await client.call('GET',p.data),200).data,values.length,values.at(-1));
}
async function retire(client) {
  const info=decision(await client.call('GET',c.self),200).data;
  need(info.id===client.token && info.ttl>15);
  const start=performance.now();
  await client.logout();
  const reply=await client.call('GET',c.self);
  need(performance.now()-start < (info.ttl-2)*1000 && reply.status===403 && Array.isArray(reply.body.errors) &&
    reply.body.errors.some(e=>/^(invalid token|bad token|permission denied|1 error occurred:\n\t\* permission denied\n\n)$/.test(e)));
}
async function exercise(f,owner,login,mark) {
  await owner.authorize(); mark('bindings-verified');
  const values=[synthetic(),synthetic()];
  const first=await login('alice','mfa');
  await access(first,f,'alice',true); mark('alice-mfa');
  await first.save(0,values[0]); await first.reveal(1,values[0]); mark('version-1');
  await first.save(1,values[1]); await first.reveal(2,values[1]); mark('version-2');
  await rejectCAS(first,f,values); mark('cas-refused');
  await retire(first); mark('first-revoked');
  const alice=await login('alice','sso');
  need(first.token!==alice.token);
  await access(alice,f,'alice',true);
  for(const [i,v] of values.entries()) await alice.reveal(i+1,v);
  await read(alice,f,values); await owner.corroborate(values); mark('reopened');
  await limits(alice,f); mark('member-denials');
  if(f.case==='agent') {
    const agent=await login('agent','workload');
    need(agent.token!==alice.token);
    await isolation(agent,f,'agent',2); mark('unassigned-agent-denials');
    await owner.set(['alice','agent']);
    await access(agent,f,'agent',true); await access(alice,f,'alice',true);
    await read(agent,f,values); await limits(agent,f);
    for(let n=2;n<4;n++) {
      const next=synthetic(); await agent.save(n,next); values.push(next);
      await agent.reveal(n+1,next); await read(alice,f,values);
    }
    await rejectCAS(agent,f,values); await owner.corroborate(values); mark('shared-versions-3-4');
    await owner.set(['agent']); await isolation(alice,f,'alice',4); await read(agent,f,values);
    await owner.set(['alice','agent']); await access(alice,f,'alice',true); await read(alice,f,values);
    await owner.set(['alice']); await isolation(agent,f,'agent',4);
    await access(alice,f,'alice',true); await read(alice,f,values); mark('independent-removals');
    await retire(agent); mark('agent-revoked');
  } else {
    const bob=await login('bob','mfa');
    need(bob.token!==alice.token);
    await isolation(bob,f,'bob',2); mark('bob-denials');
    await owner.set([]); await isolation(alice,f,'alice',2); mark('same-token-denials');
    await owner.set(['alice']); await access(alice,f,'alice',true); await read(alice,f,values); mark('reassigned');
    await retire(bob); await bob.logoutIssuer(); mark('bob-revoked');
  }
  await owner.corroborate(values);
  await retire(alice); await alice.logoutIssuer(); mark('sessions-retired');
}
module.exports={exercise,cas,access,isolation,limits,read,rejectCAS,retire,stale,missing};
