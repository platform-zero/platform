'use strict';
// Test-only driver contract. The synthetic image does not implement or run this service.
const {randomUUID} = require('node:crypto');
const {launch} = require('../../journey_core/browser.cjs');
const {login, deniedNavigation} = require('../../journey_core/gateway.cjs');
const {origin} = require('../../journey_core/routes.cjs');

async function run() {
  const site = origin('app-daybook');
  const browser = await launch(site);
  try {
    const page = await login(browser, site + '/', 'owner');
    const note = randomUUID();
    await page.getByLabel('Entry').fill(note);
    await page.getByRole('button', {name: 'Save'}).click();
    await page.getByRole('status').getByText('Saved', {exact: true}).waitFor();
    const fresh = await page.context().newPage();
    await fresh.goto(site + '/entries');
    await fresh.getByText(note, {exact: true}).waitFor();
    const denied = await login(browser, site + '/', 'outsider', true);
    await deniedNavigation(denied, site + '/entries');
    console.log(JSON.stringify({journey: 'reopen-entry', reopened: true, excluded: 403}));
  } finally { await browser.close(); }
}
if (require.main === module) run().catch(() => { process.exitCode = 1; });
