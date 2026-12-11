'use strict';
const assert = require('node:assert/strict');
const {launch} = require('../seafile/browser.cjs');
const {login, deniedNavigation} = require('../prometheus/gateway.cjs');

const origin = 'https://prometheus.p0.home.arpa';
const job = 'node-exporter', instance = 'node-exporter:9100';
const endpoint = `http://${instance}/metrics`; // Shown in Targets; never fetched by the driver.
const name = 'node_exporter_build_info';
const expr = `${name}{job="${job}",instance="${instance}"}[1m]`;
// An upgraded image must match a separately pinned upstream build, not whichever build responds.
const defaults=['1.12.1','6044da783597cc3b57aef7580ddcdcff58a4ee99'];
const expected=process.argv.slice(2);
assert(expected.length===0 || (expected.length===2 && /^\d+\.\d+\.\d+$/.test(expected[0]) && /^[0-9a-f]{40}$/.test(expected[1])));
const [version, revision] = expected.length ? expected : defaults;
let stage = 'launch';

function apiResponse(path, param, value) {
  return response => {
    const u = new URL(response.url());
    return u.origin === origin && u.pathname === '/api/v1/'+path && u.searchParams.get(param) === value;
  };
}

async function findTarget(p) {
  await p.getByPlaceholder('Select scrape pool').click();
  const [response] = await Promise.all([
    p.waitForResponse(apiResponse('targets','scrapePool',job)),
    p.getByRole('option',{name:job,exact:true}).click(),
  ]);
  assert.equal(response.status(),200);
  const {status,data} = await response.json();
  assert.equal(status,'success'); assert.equal(data.activeTargets.length,1);
  const [target] = data.activeTargets;
  assert.equal(target.scrapePool,job); assert.equal(target.labels.instance,instance);
  assert.equal(target.labels.job,job); assert.equal(target.scrapeUrl,endpoint);
  assert.equal(target.health,'up'); assert.equal(target.lastError,'');
  const row = p.getByRole('row').filter({has:p.getByRole('link',{name:endpoint,exact:true})});
  await row.getByText(/^up$/i).waitFor();
}

async function execute(p) {
  const [response] = await Promise.all([
    p.waitForResponse(apiResponse('query','query',expr)),
    p.getByRole('button',{name:'Execute',exact:true}).click(),
  ]);
  assert.equal(response.status(),200);
  const at = Number(new URL(response.url()).searchParams.get('time'));
  const {status,data} = await response.json();
  assert.equal(status,'success'); assert.equal(data.resultType,'matrix'); assert.equal(data.result.length,1);
  const [{metric,values}] = data.result;
  for (const [key,value] of Object.entries({__name__:name,job,instance,version,revision})) assert.equal(metric[key],value);
  assert(values.length > 0);
  let latest = -Infinity;
  for (const [t,v] of values) {
    assert(Number.isFinite(t) && t > latest && t > at-60 && t <= at);
    assert.equal(v,'1'); latest=t;
  }
  const row = p.getByRole('row').filter({hasText:name});
  const cells = row.getByRole('cell');
  // Wait for the new render, not the previous table still visible during fetch.
  await cells.nth(1).getByText(`@ ${latest}`,{exact:true}).waitFor();
  const series = await cells.nth(0).innerText();
  for (const [key,val] of Object.entries({job,instance,version,revision})) assert(series.includes(`${key}="${val}"`));
  const shown = (await cells.nth(1).innerText()).split('\n').map(s=>s.trim()).filter(Boolean);
  assert.deepEqual(shown,values.map(([t,v])=>`${v} @ ${t}`));
  return {at, latest, metric, url:response.url()};
}

async function run() {
  const browser = await launch(origin);
  try {
    stage='sign in at Targets'; const p=await login(browser,origin+'/targets','owner');
    stage='find active endpoint'; await findTarget(p);
    stage='read exporter build'; await p.goto(origin+'/query');
    await p.getByRole('tab',{name:'Table',exact:true}).click();
    await p.locator('.cm-content[contenteditable=true]').fill(expr);
    const first=await execute(p);
    // A range selector returns the original sample timestamps. A later evaluation
    // timestamp, or two points already in the first table, is not a new scrape.
    stage='observe a new scrape'; let next;
    const deadline=Date.now()+45000;
    do {
      await p.waitForTimeout(3000); next=await execute(p);
      assert.deepEqual(next.metric,first.metric);
      if (next.latest > first.at) break;
    } while (Date.now() < deadline);
    assert(next.latest > first.latest && next.latest > first.at, 'no scrape after first observation');
    stage='signed-in non-operator denied'; const other=await login(browser,origin+'/query','outsider',true);
    await deniedNavigation(other,next.url);
    console.log(JSON.stringify({journey:'node-exporter-build-and-freshness',instance,version,revision,
      firstScrape:first.latest,firstEvaluation:first.at,newScrape:next.latest,excluded:403}));
  } finally { await browser.close(); }
}
run().catch(e=>{
  console.error('node-exporter failed:',stage,e.name,String(e.stack).match(/(?:web|gateway|browser)\.cjs:\d+/)?.[0]||'');
  process.exitCode=1;
});
