'use strict';
const assert=require('node:assert/strict');
const reserve=require('./collaboration-intent.cjs');

// Two independently enrolled lanes compare a private Git reference, not a code approval.
// The job, actors, repository, issue and trusted peer devices are setup inputs. No issue
// body or chat text may select a command, recipient, repository or destination.
module.exports=async function review(job,author,reviewer,observer,directory){
  const {owner,repo,issue,head,room,tag,repositoryId,issueId}=job;
  for(const id of [repositoryId,issueId,author.identity.forgejoId,reviewer.identity.forgejoId])
    assert(Number.isSafeInteger(id)&&id>0);
  assert.notEqual(author.identity.forgejoId,reviewer.identity.forgejoId);
  for(const name of [owner,repo])assert.match(name,/^[a-zA-Z0-9][a-zA-Z0-9_-]{0,63}$/);
  assert.match(issue,/^[1-9]\d*$/);assert.match(head,/^[0-9a-f]{40}$/);
  assert.match(tag,/^[0-9a-f]{12}$/);assert.match(room,/^![^/?#\s]{1,254}$/);
  for(const key of ['lane','forgejo','matrix']){
    assert.equal(typeof author.identity[key],'string');assert(author.identity[key]);
    assert.equal(typeof reviewer.identity[key],'string');assert(reviewer.identity[key]);
    assert.notEqual(author.identity[key],reviewer.identity[key]);
  }
  for(const fn of ['unrelatedDenied','comment','thread','removeReviewer'])assert.equal(typeof observer[fn],'function');
  const resource=[owner,repo,issue];
  async function check(client){
    const row=(await client.issue('issue',...resource)).result;
    assert.equal(row.number,Number(issue));assert.equal(row.title,`Reference check ${tag}`);
    assert.equal(row.id,issueId);assert.equal(row.state,'open');assert.equal(row.user.login,author.identity.forgejo);
    assert.equal(row.user.id,author.identity.forgejoId);
    const project=(await client.repo('repository',owner,repo)).result;
    assert.equal(project.private,true);assert.equal(project.id,repositoryId);
    assert.equal(project.full_name,`${owner}/${repo}`);
    assert.equal((await client.git('head',owner,repo)).result.head,head);
  }
  await check(author);await check(reviewer);
  await observer.unrelatedDenied();
  await reserve(directory,'review',tag);
  const text=`Check ${owner}/${repo} #${issue} at ${head} (${tag})`;
  const request=(await author.chat('send',{room,text})).result.event;
  assert.match(request,/^\$[^/\s]+$/);
  assert.equal((await reviewer.chat('read',{room,event:request})).result.text,text);
  await check(reviewer);
  const comment=`Private HEAD matched ${head} (${tag})`;
  const posted=(await reviewer.issue('comment',...resource,comment)).result;
  assert.equal(posted.user.login,reviewer.identity.forgejo);assert.equal(posted.user.id,reviewer.identity.forgejoId);
  assert.equal(posted.body,comment);assert(Number.isSafeInteger(posted.id)&&posted.id>0);
  const rows=(await author.issue('comments',...resource)).result;
  const matching=rows.filter(c=>c.body===comment&&c.user.login===reviewer.identity.forgejo);
  assert.equal(matching.length,1);assert.equal(matching[0].id,posted.id);
  assert.equal(matching[0].user.id,reviewer.identity.forgejoId);
  await observer.comment(resource,comment,reviewer.identity);
  const reply=(await reviewer.chat('reply',{room,event:request,expected:text,text:comment})).result.event;
  assert.match(reply,/^\$[^/\s]+$/);assert.notEqual(request,reply);
  assert.equal((await author.chat('read',{room,event:reply})).result.text,comment);
  await observer.thread(room,request,reply,text,comment);
  await observer.removeReviewer();
  for(const denial of [await reviewer.issue('issue',...resource),await reviewer.repo('repository',owner,repo)]){
    assert([403,404].includes(denial.status));
  }
  await check(author);
};
