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
function runTag(returning=false){
  if(!returning&&process.env.PW_CA_FRESH!=='1')return require('node:crypto').randomBytes(6).toString('hex');
  const file=require('node:path').join(process.env.PW_SITE,'forgejo-run');
  const tag=require('node:fs').readFileSync(file,'utf8');
  assert.equal(tag.length,12);assert.match(tag,/^[0-9a-f]{12}$/);
  return tag;
}
module.exports={commentBody,readComment,runTag};
