'use strict';
// Internal body of the existing three-boot browser gate; never writes a v2 receipt.
const {randomBytes} = require('node:crypto');
const C=require('./guest_forgejo_contract.cjs'), ui=require('./guest_forgejo_ui.cjs');
const {fresh,need}=require('./guest_multi_origin.cjs');
async function phaseBody({phase,original,pin,spend,visit}, screens=ui) {
  const install=phase==='install'; need(install ? original===null && pin===null && typeof spend==='function' :
    ['reboot','restore'].includes(phase) && spend===null);
  const r=install?C.record(randomBytes(16).toString('hex')):C.source(original,pin);
  await visit('owner',r,async (owner,g)=>{
    if(install) { await screens.create(owner,r,g,spend); r.issueId=(await screens.read(owner,r,false)).issueId; need(C.id(r.issueId)); }
    await screens.privateRepo(owner,r);
    const access=await screens.membership(owner,r,g,spend); need(['read','write'].includes(access));
    if(install) r.access=access; else need(access===r.access);
    await visit('collaborator',r,async (member,mg)=>{
      if(install) await screens.comment(member,r,mg,spend);
      const seen=await screens.read(member,r,true); need(seen.issueId===r.issueId && C.id(seen.commentId));
      if(install) r.commentId=seen.commentId;
      need(r.commentId===seen.commentId);
    });
    const seen=await screens.read(owner,r,true); need(seen.issueId===r.issueId && seen.commentId===r.commentId);
  });
  await visit('nonmember',r,p=>screens.deny(p,r)); await visit('anonymous',r,p=>screens.anonymous(p,r));
  const observed=C.digest(r); need(install || observed===pin); return {record:r,pin:observed};
}
async function forgejoPhase({browser,phase,original,pin,journalRoot,custody}) {
  need(phase==='install'?typeof journalRoot==='string':journalRoot===null);
  const journal=phase==='install'?C.installJournal(journalRoot):null;
  const spend=journal?a=>journal.spend(a):null;
  const handed=new Set(), secrets=new Set();
  async function secret(role,op) {
    const key=role+':'+op;
    need(Object.hasOwn(C.actors,role) && !handed.has(key) && (phase==='install'?['initial','replacement'].includes(op):op==='original'));
    handed.add(key); const value=await custody(role,op); need(typeof value==='string' && !secrets.has(value)); secrets.add(value); return value;
  }
  async function visit(role,r,fn) {
    const g=C.gate(phase,role,r);
    return fresh(browser,[C.origin],null,g.policy,async page=>{
      if(role!=='anonymous') await ui.signIn(page,role,phase,secret,g,spend);
      const result=await fn(page,g); g.settled(); return result;
    });
  }
  try { return await phaseBody({phase,original,pin,spend,visit}); }
  finally { journal?.close(); }
}
module.exports={forgejoPhase,phaseBody};
