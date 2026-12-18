'use strict';
const assert=require('node:assert/strict');
const origin=require('../../journey_core/routes.cjs').origin('websearch');
// Only the disposable local corpus is exercised. Never follow a result or
// infer populated results from an empty index.
async function submit(page,term){
  assert.equal(new URL(page.url()).origin,origin);
  assert(/^[a-z0-9]{1,64}$/.test(term));
  const field=page.locator('form input[name=q]:visible');await field.fill(term);
  const next=page.waitForResponse(r=>new URL(r.url()).origin===origin&&new URL(r.url()).pathname==='/search'&&r.request().method()==='POST'&&r.request().isNavigationRequest());
  await field.press('Enter');return next;
}
async function resultLinks(page,term){
  await page.waitForLoadState('domcontentloaded');assert.equal(await page.locator('input[name=q]:visible').inputValue(),term);
  return page.locator('article.result h3 a');
}
async function readSearch(page,term,expected){
  assert(Array.isArray(expected));
  const reply=await submit(page,term);assert.equal(reply.status(),200);
  const hits=await resultLinks(page,term);
  if(expected.length)await hits.first().waitFor();
  else{
    await page.getByText(/no results|we didn.t find any results/i).first().waitFor();
    assert.equal(await hits.count(),0);
  }
  const rows=await hits.evaluateAll(as=>as.map(a=>[a.textContent.trim(),a.getAttribute('href')]).sort((a,b)=>a[0].localeCompare(b[0])));
  assert.deepEqual(rows,expected);return rows;
}
module.exports={readSearch};
