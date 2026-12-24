'use strict';
const assert=require('node:assert/strict');

// Only a single status creation on the original authenticated recipient page.
function oneReply(post, text){
  assert.match(post.id,/^[1-9][0-9]*$/);
  let used=false;
  const body={in_reply_to_id:post.id,status:text,visibility:'direct'};
  return {body:Object.freeze(body),accept(data){
    if(used)return false;
    used=true;
    return data!==null&&typeof data==='object'&&Object.keys(data).length===3&&
      Object.keys(body).every(k=>Object.hasOwn(data,k)&&body[k]===data[k]);
  }};
}
function verifyReply(data,post,marker){
  assert.match(data.id,/^[1-9][0-9]*$/);assert.notEqual(data.id,post.id);
  assert.equal(data.visibility,'direct');assert.equal(data.in_reply_to_id,post.id);
  assert.equal(data.in_reply_to_account_id,post.account.id);
  assert.equal(data.account.id,post.mentions[0].id);assert.equal(data.account.acct,post.mentions[0].acct);
  assert.deepEqual(data.mentions.map(m=>[m.id,m.acct]),[[post.account.id,post.account.acct]]);
  assert.deepEqual(data.media_attachments,[]);assert(data.content.endsWith(` ${marker}</p>`));
}
module.exports={oneReply,verifyReply};
