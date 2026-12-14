'use strict';
const assert=require('node:assert/strict');
const app=require('../../journey_core/routes.cjs').origin('forgejo');
function commentBody(page,text){
  return page.locator('.comment-body .render-content').getByText(text,{exact:true});
}
async function readComment(page,{issue,comment,author}){
  const u=new URL(issue);assert.equal(u.origin,app);assert(/\/issues\/\d+$/.test(u.pathname));
  assert.equal(page.url(),issue);
  const row=page.locator('.timeline-item.comment').filter({has:commentBody(page,comment)});
  await row.waitFor();assert.equal(await row.count(),1);
  await row.getByRole('link',{name:author,exact:true}).first().waitFor();
}
module.exports={commentBody,readComment};
