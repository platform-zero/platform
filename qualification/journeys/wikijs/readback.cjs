'use strict';
const assert=require('node:assert/strict');
const wiki=require('../../journey_core/routes.cjs').origin('wiki');
const content=(p,text)=>p.locator('.page-contents').getByText(text,{exact:true}).first();
function pageAddress(href,slug){
  const u=new URL(href);
  assert.equal(u.origin,wiki);assert(!u.username&&!u.password);
  assert(/^handbook\/field-[a-f0-9]{12}$/.test(slug));
  assert([`/${slug}`,`/en/${slug}`].includes(u.pathname));
  return u;
}
async function readRevision(page,{href,slug,text}){
  const url=pageAddress(href,slug);
  assert(typeof text==='string'&&text.length);
  await page.goto(url.href);
  await content(page,text).waitFor();
  pageAddress(page.url(),slug);
}
async function verifyAuthors(page,authors){
  assert.equal(new Set(authors).size,2);
  await page.getByRole('button',{name:/^history$|^page history$/i}).click();
  for(const author of authors)await page.getByText(author,{exact:true}).filter({visible:true}).first().waitFor();
}
module.exports={content,pageAddress,readRevision,verifyAuthors};
