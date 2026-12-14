'use strict';
// Disposable collaboration procedure. The caller owns existing resource bindings,
// distinct lane clients and independent human witnesses. There is no setup fallback.
const assert=require('node:assert/strict');
const {createHash}=require('node:crypto');
const reserve=require('./collaboration-intent.cjs');
const {documents,term}=require('../../qualification/journeys/searxng/real-results.cjs');

function findings(tag,body,before,after){
  assert.match(tag,/^[a-f0-9]{12}$/);
  const {links,counts}=documents(body,before,after);
  // Do not forward search snippets, query strings, markup or suggested commands.
  // Never fetch a result. Only list plain, witnessed Debian documentation paths.
  const sources=links.filter(link=>/^https:\/\/(?:[a-z0-9-]+\.)*debian\.org\/[a-zA-Z0-9._/-]{1,256}$/.test(link)).slice(0,5);
  assert(sources.length>=2);
  const title=`Debian references ${tag}`,path=`handbook/research-${tag}`,filename=`sources-${tag}.txt`;
  const text=sources.join('\n')+'\n';
  const digest=createHash('sha256').update(text).digest('hex');
  const content=`${sources.length} references returned for ${term}. Search only; pages not fetched.\n\n`+
    sources.map(link=>`- ${link}`).join('\n')+`\n\nSource list: ${filename} (SHA-256 ${digest})`;
  return {counts,page:{title,path,content},filename,text,digest};
}

async function research(job,clients,human,directory){
  const {card,editor,inbox,done,site,library,room,tag}=job;
  const {board,search,counts,wiki,files,matrix}=clients;
  for(const key of [card,editor,inbox,done])assert.match(key,/^[1-9]\d*$/);
  assert.notEqual(inbox,done);assert.match(tag,/^[a-f0-9]{12}$/);
  for(const key of [site,library])assert.match(key,/^[a-f0-9]{8}(?:-[a-f0-9]{4}){3}-[a-f0-9]{12}$/);
  assert.match(room,/^![^\s/?#]{1,254}$/);
  for(const key of ['article','download','card','decrypted','remove','unrelatedDenied'])assert.equal(typeof human[key],'function');
  for(const client of [board,search,counts,wiki,files,matrix])assert.equal(typeof client,'function');
  const title=`Research ${tag}`;
  async function assigned(){
    assert.equal((await board('whoami')).result.item.id,editor);
    const {item,included}= (await board('show',card)).result;
    assert.equal(item.id,card);assert.equal(item.name,title);assert.equal(item.listId,inbox);
    assert.equal(included.cardMemberships.filter(m=>m.userId===editor&&m.cardId===card).length,1);
  }
  await assigned();await human.unrelatedDenied(card);
  const before=counts(),reply=await search(term),report=findings(tag,reply.result,before,counts());
  // The controller durably reserves the job before the first external effect.
  // A pending reservation is never re-issued, even if a receipt is lost.
  await reserve(directory,'research',tag);
  const saved=(await wiki('publish',site,report.page)).result;
  assert.equal(saved.ok,true);assert.match(saved.page.id,/^[a-f0-9-]{36}$/);assert.equal(saved.page.path,report.page.path);assert.equal(saved.page.title,report.page.title);
  await human.article(saved.page.id,report.page);
  await assigned();
  const file=(await files('draft',library,report.filename,{text:report.text})).result;
  assert.equal(file.name,report.filename);assert.equal(file.size,Buffer.byteLength(report.text));
  await human.download(library,file.name,report.digest);
  const note=`Reviewed ${report.page.path} and ${file.name} (${report.digest})`;
  await assigned();
  assert.equal((await board('comment',card,note)).result.item.userId,editor);
  await assigned();
  assert.equal((await board('move',card,done,'--position','65536')).result.item.listId,done);
  await human.card(card,done,editor,note);
  const text=`Research ${tag} ready: ${report.page.path}`;
  const {event}=(await matrix('send',{room,text})).result;
  assert.match(event,/^\$[^\s/]+$/);await human.decrypted(room,event,text);
  await human.remove(card,editor);
  assert.equal((await board('whoami')).result.item.id,editor);
  assert([403,404].includes((await board('show',card)).status));
  return {counts:report.counts,digest:report.digest};
}
module.exports={findings,research};
