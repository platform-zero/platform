#!/usr/bin/env node
'use strict';
const assert = require('node:assert/strict');
const {createInterface} = require('node:readline');
const {launch, credential} = require('../seafile/browser.cjs');
const {login, deniedNavigation} = require('../prometheus/gateway.cjs');
const {accountPage, logout, operatorProfile} = require('./web.cjs');
const app = 'https://prometheus.p0.home.arpa';
const auth = 'https://auth.p0.home.arpa';
const gateway = 'https://keycloak-auth.p0.home.arpa';
const entry = app + '/query';
const query = app + '/api/v1/query?' + new URLSearchParams({query:'process_start_time_seconds{job="prometheus",instance="prometheus:9090"}'});

async function context(browser) {
  const c = await browser.newContext({serviceWorkers:'block'});
  await c.route('**/*', r => [app,auth,gateway].includes(new URL(r.request().url()).origin) ? r.continue() : r.abort());
  return c;
}
async function sample(page) {
  const r = await page.goto(query);
  assert.equal(r.status(),200);
  const body = await r.json();
  assert.equal(body.status,'success');
  assert.equal(body.data.resultType,'vector');
  assert.equal(body.data.result.length,1);
  const series = body.data.result[0];
  assert.deepEqual(series.metric,{__name__:'process_start_time_seconds',job:'prometheus',instance:'prometheus:9090'});
  assert(Number.isFinite(+series.value[1]) && +series.value[1]>0);
  return +series.value[1];
}
async function run() {
  const browser = await launch(app);
  const input = createInterface({input:process.stdin});
  try {
    const id = credential('owner','issuer'), state = {}, profile = operatorProfile('identity',id);
    const c = await context(browser);
    const first = await accountPage(c,id,state,true,profile);
    const p = await c.newPage();
    assert(!(await c.cookies(app)).some(cookie => cookie.name === '_p0v3_edge'));
    await p.goto(entry);
    await p.getByRole('button',{name:'Execute',exact:true}).waitFor();
    assert((await c.cookies(app)).some(cookie => cookie.name === '_p0v3_edge'));
    const started = await sample(p);
    console.log('MEM-BROWSER baseline');
    for await (const request of input) {
      if (request === 'QUERY') {
        assert.equal(await sample(p),started);
        console.log('MEM-BROWSER same-session');
      } else if (request === 'FINISH') {
        await logout(first.page);
        await c.close();
        const fresh = await context(browser);
        const second = await accountPage(fresh,id,state,false,profile);
        assert.equal(second.subject,first.subject);
        const again = await fresh.newPage();
        await again.goto(entry);
        await again.getByRole('button',{name:'Execute',exact:true}).waitFor();
        assert.equal(await sample(again),started);
        const outsider = await login(browser,entry,'outsider',true);
        await deniedNavigation(outsider,query);
        console.log('MEM-BROWSER fresh-sso');
        return;
      } else throw Error('invalid memory browser command');
    }
    throw Error('memory browser command stream closed');
  } finally { input.close(); process.stdin.destroy(); await browser.close(); }
}
run().catch(() => { console.error('Scoped memory browser check failed.'); process.exitCode=1; });
