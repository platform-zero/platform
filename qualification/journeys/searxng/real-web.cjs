'use strict';
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const {launch} = require('../../journey_core/browser.cjs');
const review = require('../../journey_core/review.cjs');
const {origin, session, deniedQuery} = require('./access.cjs');
const {tabs, term, checkConfig, useful, jsonResults, showcaseRequest, showcaseResults} = require('./real-results.cjs');
const counts = () => JSON.parse(fs.readFileSync(path.join(process.env.PW_SITE, 'search-counts.json'), 'utf8'));
const viewport = {width:1920, height:1080};
let stage = 'start';

async function nativeJson(page, query) {
  // Browser fetch, not a second client with copied cookies or bypassed site trust.
  return page.evaluate(async fields => {
    const path = fields ? '/search' : '/config';
    const r = await fetch(path, {redirect:'error', credentials:'same-origin', cache:'no-store',
      ...(fields ? {method:'POST', body:new URLSearchParams({...fields, format:'json'})} : {})});
    if (r.status !== 200 || r.url !== location.origin + path ||
        !/^application\/json(?:;|$)/i.test(r.headers.get('content-type') || '')) throw Error('native JSON refused');
    return r.json();
  }, query);
}

async function rendered(page, before, after) {
  assert.equal(page.url(), origin + '/search');
  assert.equal(await page.locator('form input[name=q]:visible').inputValue(), term);
  const articles = page.locator('article.result:visible');
  await articles.first().locator('h3 a').waitFor({state:'visible'});
  const rows = await articles.evaluateAll(items => items.map(item => {
    const link = item.querySelector('h3 a');
    return {title:link?.innerText, url:link?.getAttribute('href'),
      content:item.querySelector('p.content:not(.empty_element)')?.innerText,
      engines:[...item.querySelectorAll('.engines span')].map(span => span.textContent.trim())};
  }));
  return useful(rows, before, after);
}

async function run() {
  assert.equal(process.env.PW_JOURNEY_SITE, 'scoped-arpa');
  assert.equal(process.env.PW_REVIEW_KIND, 'web');
  const browser = await launch(origin);
  try {
    stage = 'reader first sign-in';
    const reader = await session(browser, 'reader', viewport);
    const {profile,before,after,html}=await formSearch(reader);
    await checkRemaining(browser,reader,{profile,before,after,html});
  } finally { await browser.close(); }
}

async function formSearch(reader) {
    stage = 'engine profile';
    const profile = checkConfig(await nativeJson(reader, null));
    stage = 'form search';
    const field = reader.locator('form input[name=q]:visible');
    await field.fill(term);
    const before = counts();
    const [response] = await Promise.all([
      reader.waitForResponse(r => r.url() === origin + '/search' && r.request().isNavigationRequest() &&
        r.request().frame() === reader.mainFrame() && r.request().method() === 'POST'),
      field.press('Enter')
    ]);
    assert.equal(response.status(), 200);
    assert.match(response.headers()['content-type'], /^text\/html\b/i);
    assert.equal(new URLSearchParams(response.request().postData()).get('q'), term);
    await reader.waitForLoadState('domcontentloaded');
    const after = counts();
    const html = await rendered(reader, before, after);
    stage = 'search tabs';
    const controls = await reader.locator('#categories [name^="category_"]').evaluateAll(
      nodes => nodes.map(n => n.name.slice('category_'.length)));
    assert.deepEqual(controls.sort(), Object.keys(tabs).sort());
    return {profile,before,after,html};
}

async function checkRemaining(browser,reader,{profile,before,after,html}) {
    stage = 'authenticated JSON';
    const baseline = counts();
    const body = await nativeJson(reader, {q:term});
    const json = jsonResults(body, baseline, counts());
    const showcase = {}, unavailable = [];
    for (const tab of new Set(process.argv.slice(2))) {
      const fields = showcaseRequest(tab);
      stage = 'showcase: ' + tab;
      const start = counts();
      const response = await nativeJson(reader, fields);
      const end = counts();
      // One empty category must not conceal the rest of a broad demonstration.
      // Never count a partial showcase as passing or collect its screenshot.
      try { showcase[tab] = showcaseResults(tab, response, start, end); }
      catch { unavailable.push(tab); }
    }
    stage = 'unsupported export';
    const csv = await reader.evaluate(async q => (await fetch('/search', {method:'POST', redirect:'error',
      body:new URLSearchParams({q,format:'csv'})})).status, term);
    assert([400,403].includes(csv));
    stage = 'excluded first sign-in';
    const visitor = await session(browser, 'outsider');
    stage = 'excluded search';
    await deniedQuery(visitor, term);
    if (unavailable.length) {
      stage = 'incomplete showcase';
      console.error(JSON.stringify({showcase, unavailable}));
      throw Error('incomplete showcase');
    }
    await reviewResults(reader,{before,after});
    console.log(JSON.stringify({journey:'searxng-real-search',profile,html,json,showcase,csv,excluded:403}));
}

async function reviewResults(reader,{before,after}) {
    stage = 'results review';
    await reader.bringToFront();
    await review(reader, origin, async () => {
      await reader.evaluate(async () => {await document.fonts.ready; window.scrollTo(0,0);});
      await rendered(reader, before, after);
      await reader.locator('article.result:visible h3 a').first().evaluate(a => {
        const rect = a.getBoundingClientRect();
        if (rect.top < 0 || rect.bottom > innerHeight) throw Error('results outside viewport');
      });
    });
    assert(fs.existsSync(path.join(process.env.PW_SITE,'review.png')));
}
module.exports={formSearch,reviewResults,counts,viewport};
if(require.main===module)run().catch(() => {console.error('SearXNG real search failed:',stage); process.exitCode=1;});
