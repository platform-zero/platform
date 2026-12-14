'use strict';
const test=require('node:test');
const assert=require('node:assert/strict');
const fs=require('node:fs');
const review=require('./lane-review.cjs');

function fixture(t){
  const dir=fs.mkdtempSync('/tmp/p0-review-');t.after(()=>fs.rmSync(dir,{recursive:true}));
  const job={owner:'alice',repo:'test',repositoryId:27,issueId:42,head:'a'.repeat(40),issue:'1',tag:'012345abcdef',room:'!room:test.invalid'};
  const events=[],comments=[],seen=[];let removed=false;
  function lane(name){
    const denied=()=>name==='reviewer'&&removed;
    const forgejoId=name==='author'?11:12;
    return {identity:{lane:name,forgejo:name,forgejoId,matrix:`@${name}:test.invalid`},
      async issue(verb,...args){
        if(denied())return {status:404};
        if(verb==='issue')return {result:{id:42,number:1,title:`Reference check ${job.tag}`,state:'open',user:{login:'author',id:11}}};
        if(verb==='comments')return {result:comments};
        assert.equal(verb,'comment');const item={id:55,body:args.at(-1),user:{login:name,id:forgejoId}};
        comments.push(item);return {result:item};
      },
      async repo(){return denied()?{status:403}:{result:{private:true,id:27,full_name:'alice/test'}};},
      async git(){return {result:{head:job.head}};},
      async chat(verb,payload){
        if(verb==='read')return {result:{text:events[Number(payload.event.slice(1))].text}};
        const event='$'+events.length;events.push(payload);return {result:{event}};
      }};
  }
  const observer={unrelatedDenied:async()=>seen.push('denied'),comment:async()=>seen.push('comment'),
    thread:async()=>{assert.equal(events[1].event,'$0');seen.push('reply');},
    removeReviewer:async()=>{seen.push('remove');removed=true;}};
  const author=lane('author'),reviewer=lane('reviewer');
  return {run:()=>review(job,author,reviewer,observer,dir),reviewer,events,comments,seen};
}
test('reference check, attributed comment, encrypted thread protocol and removal',async t=>{
  const {run,comments,events,seen}=fixture(t);await run();
  assert.deepEqual(seen,['denied','comment','reply','remove']);assert.equal(comments.length,1);assert.equal(events.length,2);
});
test('wrong head or reused identity prevents notification',async t=>{
  const {run,reviewer,events}=fixture(t);
  reviewer.identity.matrix='@author:test.invalid';await assert.rejects(run());
  reviewer.identity.matrix='@reviewer:test.invalid';reviewer.git=async()=>({result:{head:'f'.repeat(40)}});
  await assert.rejects(run());assert.equal(events.length,0);
});
test('reused names and matching HEAD do not authorize a new repository or issue',async t=>{
  const {run,reviewer,events,comments}=fixture(t);
  const original=reviewer.repo;
  reviewer.repo=async()=>({result:{private:true,id:28,full_name:'alice/test'}});
  await assert.rejects(run());reviewer.repo=original;
  const read=reviewer.issue;
  reviewer.issue=async (...args)=>{const response=await read(...args);response.result.id=43;return response;};
  await assert.rejects(run());assert.equal(events.length,0);assert.equal(comments.length,0);
});
test('unconfirmed comment never generates a reply or a repeated write',async t=>{
  const {run,reviewer,events,comments}=fixture(t);const original=reviewer.issue;
  reviewer.issue=async (...args)=>{const result=await original(...args);if(args[0]==='comment')throw Error('uncertain');return result;};
  await assert.rejects(run(),/uncertain/);await assert.rejects(run(),{code:'EEXIST'});
  assert.equal(comments.length,1);assert.equal(events.length,1);
});
