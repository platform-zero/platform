'use strict';
// Separate, non-launchable readback for an independently fenced human restore.
// An owner must supply the ORIGINAL protected fixture and record digests, not
// recreate them by sampling the target. No operator, setup or install fallback.
const c=require('./contract.cjs');
const {inspection}=require('./observe.cjs');
const {access,read,retire}=require('./exercise.cjs');

async function verifyOriginal(oracle,target,clients,login) {
  c.keys(oracle,['fixture','versions']);
  c.keys(clients,['observer','reader']);
  const f=oracle.fixture;
  c.validate(f,f.case);
  c.need(f.case!=='agent' && oracle.versions.length===2 && new Set(oracle.versions).size===2);
  c.need(target.phase==='isolated-cold-restore' && c.uuid(target.siteId) && target.siteId!==f.siteId);
  // These are independently verified owner readbacks, not target login output.
  c.exact(target,{cluster:f.cluster,issuer:f.issuer,subjects:{alice:f.actors.alice.sub,bob:f.actors.bob.sub}});
  await inspection(f,clients,target.issuerCa).bindings();
  const p=c.paths(f.record);
  const values=[];
  for(const [i,hash] of oracle.versions.entries()) {
    const doc=c.decision(await clients.reader('GET',p.data+'?version='+(i+1)),200).data;
    const v=doc.data.value;
    c.need(typeof v==='string' && c.digest(v)===hash);
    c.value(doc,i+1,v);values.push(v);
  }
  c.value(c.decision(await clients.reader('GET',p.data),200).data,2,values[1]);
  const alice=await login('alice','mfa');
  await access(alice,f,'alice',true);
  for(const [n,v] of values.entries()) await alice.reveal(n+1,v);
  await read(alice,f,values);
  const bob=await login('bob','mfa');
  c.need(bob.token!==alice.token);
  await access(bob,f,'bob',false);
  for(const [method,path] of [['LIST',p.list],['GET',p.meta],['GET',p.data]])
    c.decision(await bob.call(method,path),403,'permission denied');
  await access(bob,f,'bob',false);
  for(const client of [bob,alice]) {await retire(client);await client.logoutIssuer();}
  return oracle;
}
module.exports={verifyOriginal};
