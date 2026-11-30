'use strict';
// Content half of the guest case. The lifecycle must supply *separately* admitted
// browser contexts; this module neither provisions a site nor accepts credentials.
const { createHash } = require('node:crypto');
const origin = 'https://wiki.p0.home.arpa';
const title = 'Shift handover procedure';
const phrase = 'amber clipboard'; // DB search indexes title and short description, not page body.
const description = 'Retrieve the amber clipboard before starting a shift.';
const original = 'Sign the shift log before returning the clipboard.';
const amended = 'Sign and date the shift log before returning the clipboard.';
const path = 'handbook/shift-log';
const live = `${origin}/en/${path}`;
const edit = `${origin}/e/en/${path}`;
const history = `${origin}/h/en/${path}`;
const stop = id => { throw new Error(id); };
const check = (value, id) => { if (!value) stop(id); };
const hash = value => createHash('sha256').update(value).digest('hex');
async function entry(page) {
  const response = await page.goto(origin + '/');
  check(response?.status() === 200 && [origin + '/', origin + '/en/home'].includes(page.url()), 'home-unavailable');
  return searchableHome(page);
}
async function searchableHome(page) {
  const welcome = page.locator('.onboarding a[href="/e/en/home"]');
  const search = page.getByRole('textbox', {name:'Search...', exact:true});
  await search.or(welcome).first().waitFor();
  if (await welcome.isVisible()) stop('home-not-created');
  return search;
}
async function pageBody(page, text) {
  await page.waitForURL(live);
  await page.locator('.headline').filter({hasText: /^Shift handover procedure$/}).waitFor();
  const body = page.locator('.contents');
  await body.waitFor();
  check((await body.innerText()).trim() === text, 'wrong-page-body');
}
const homeTitle = 'Member handbook', homeText = 'Welcome to the member handbook.';
async function home(page, beforeWrite, observe=()=>{}) {
  if (beforeWrite) {
    const create = page.locator('.onboarding a[href="/e/en/home"]');
    await create.click(); await page.waitForURL(origin+'/e/en/home');
    await page.getByText('Visual Editor', {exact:true}).click();
    await page.getByLabel('Title',{exact:true}).fill(homeTitle);
    await page.getByLabel('Short Description',{exact:true}).fill('Member information');
    check(await page.getByLabel('Path',{exact:true}).inputValue()==='home','wrong-home-path');
    await page.getByRole('button',{name:'OK',exact:true}).click();
    await page.locator('.editor-ckeditor [contenteditable="true"]').fill(homeText);
    // The stock CKEditor updates the store with a 300 ms debounce.
    await page.waitForTimeout(500);
    await beforeWrite('home');
    await page.getByRole('button',{name:'Create',exact:true}).click();
    await page.waitForURL(origin+'/en/home');
    await entry(page);
  } else {
    // Inspect the document actually committed after the callback. A reload
    // could mask a missing, forbidden or stale landing page on recovery.
    check([origin+'/',origin+'/en/home'].includes(page.url()),'home-unavailable');
    observe('await-home-search'); await searchableHome(page);
  }
  observe('await-home-title');
  await page.locator('.headline').filter({hasText:/^Member handbook$/}).waitFor();
  observe('await-home-body');
  const body=page.locator('.contents'); await body.waitFor();
  check((await body.innerText()).trim()===homeText && await body.locator('a').count()===0,'wrong-neutral-home');
  observe('neutral-home-read');
}
async function publish(page, beforeWrite) {
  // Admit the public starting point before making a content write. Never make
  // the homepage here; an empty welcome screen isn't a searchable handbook.
  await entry(page);
  const resp = await page.goto(live);
  check(page.url() === live && resp?.status() === 404, 'procedure-already-exists-or-forbidden');
  await page.locator(`a[href="/e/en/${path}"]`).click();
  await page.waitForURL(edit);
  await page.getByText('Visual Editor', {exact:true}).click();
  await page.getByLabel('Title', {exact:true}).fill(title);
  await page.getByLabel('Short Description', {exact:true}).fill(description);
  check(await page.getByLabel('Path', {exact:true}).inputValue() === path, 'unexpected-publish-path');
  await page.getByRole('button', {name:'OK', exact:true}).click();
  await page.locator('.editor-ckeditor [contenteditable="true"]').fill(original);
  await page.waitForTimeout(500);
  await beforeWrite('publish');
  await page.getByRole('button', {name:'Create', exact:true}).click();
  await pageBody(page, original);
}
// Only public entry and a query go into discovery. No URL/title/slug selector,
// programmatic form submission, injected search result, or direct result goto.
async function discover(page, query) {
  const box = await entry(page);
  await box.fill(query);
  const rows = page.locator('.search-results-items .v-list-item');
  await rows.first().waitFor();
  check(await rows.count() === 1, 'ambiguous-search');
  await rows.click();
}
async function action(page, label) {
  await page.getByRole('button', {name:'Page Actions', exact:true}).click();
  await page.locator('.v-menu__content.menuable__content__active').getByText(label, {exact:true}).click();
}
async function improve(page, beforeWrite) {
  await discover(page, phrase);
  await pageBody(page, original);
  await action(page, 'Edit');
  await page.waitForURL(edit);
  const box = page.locator('.editor-ckeditor [contenteditable="true"]');
  await box.waitFor();
  check((await box.innerText()).trim() === original, 'not-original-revision');
  await box.fill(amended);
  // As for Create, let the native CKEditor change:data debounce reach its store.
  await page.waitForTimeout(500);
  await beforeWrite('improve');
  await page.getByRole('button', {name:'Save', exact:true}).click();
  await page.getByRole('button', {name:'Saved', exact:true}).waitFor();
  await page.getByRole('button', {name:'Close', exact:true}).click();
  await pageBody(page, amended);
}
function historyPin(trail, pageId, liveAuthor, liveDate, writer, editor, liveAuthorId) {
  // In 2.5.317 the live revision is not a pageHistory row: it is identified
  // by (page id, updatedAt); pageHistory contains the single superseded row.
  check(Number.isSafeInteger(pageId) && pageId > 0 && writer !== editor && liveAuthor === editor &&
    trail?.total === 1 && trail.trail?.length === 1, 'wrong-revision-count-or-author');
  const row = trail.trail[0];
  check(Number.isSafeInteger(liveAuthorId) && liveAuthorId > 0 && Number.isSafeInteger(row.authorId) && row.authorId > 0 && row.authorId !== liveAuthorId &&
    row.authorName === writer && row.actionType === 'initial' && Number.isSafeInteger(row.versionId) && row.versionId > 0 &&
    Number.isFinite(Date.parse(row.versionDate)) && Date.parse(row.versionDate) < Date.parse(liveDate), 'wrong-original-revision');
  return hash(JSON.stringify([pageId, row.versionId, row.versionDate, row.authorId, writer, liveDate, liveAuthorId, editor, path, title, description, amended]));
}
async function readHistory(page, writer, editor) {
  await discover(page, phrase);
  await pageBody(page, amended);
  // Passive observation of the stock history component's own GraphQL response.
  // No test-issued GraphQL request or content seed. Strip all but a digest.
  const [doc, response] = await Promise.all([page.waitForResponse(r => r.url() === history && r.status() === 200 && r.request().isNavigationRequest()), page.waitForResponse(async r => {
    if (r.url() !== origin + '/graphql' || r.status() !== 200 || r.request().method() !== 'POST') return false;
    const body = r.request().postDataJSON();
    return [].concat(body).some(op => typeof op?.query === 'string' && /\bhistory\s*\(\s*id\s*:/.test(op.query));
  }), action(page, 'History')]);
  await page.waitForURL(history);
  await page.getByText(`Created by ${writer}`, {exact:true}).waitFor();
  await page.getByText(`Last Edited by ${editor}`, {exact:true}).waitFor();
  const docs = [].concat(await response.json()).filter(op => op.data?.pages?.history);
  check(docs.length === 1 && !docs[0].errors, 'missing-history');
  // Read the server-rendered attributes on this navigation (Vue replaces its
  // mount node). Use an inert template; no script execution or subrequests.
  const [id, author, date, authorId] = await page.evaluate(({html, path, title, description}) => {
    const tpl = document.createElement('template'); tpl.innerHTML = html;
    const nodes = tpl.content.querySelectorAll('#root > history');
    if (nodes.length !== 1 || nodes[0].getAttribute('path') !== path || nodes[0].getAttribute('title') !== title ||
        nodes[0].getAttribute('description') !== description || nodes[0].getAttribute(':is-published') !== 'true') return [];
    return [Number(nodes[0].getAttribute(':page-id')), nodes[0].getAttribute('author-name'), nodes[0].getAttribute('updated-at'), Number(nodes[0].getAttribute(':author-id'))];
  }, {html: await doc.text(), path, title, description});
  return historyPin(docs[0].data.pages.history, id, author, date, writer, editor, authorId);
}
function noDisclosure(text) {
  check(typeof text === 'string','protected-content-disclosed');
  // The stock Vuetify login renders an <i> with this literal Material Design
  // icon class even on an empty site. Exempt only that class token, not icon
  // text, metadata, other attributes or any of the protected page fragments.
  const inspected=text.replace(/(<i\b[^<>]*?\sclass=")([^"<>]*)"/gi, (_,prefix,classes)=>
    prefix+classes.split(/\s+/).filter(c=>c!=='mdi-clipboard-account').join(' ')+'"');
  check(![title, phrase, description, original, amended, 'clipboard', 'shift log', 'handover'].some(s => inspected.toLowerCase().includes(s.toLowerCase())), 'protected-content-disclosed');
}
async function denied(page, observe=()=>{}) {
  // The signed-in nonmember caller must separately verify Wiki.js admission
  // denial. These are guest-visible app surfaces, NOT tests inside a wiki session.
  observe('check-discovery');
  const root = await page.goto(origin + '/');
  check(root?.status() === 200 && page.url() === origin + '/login', 'discovery-not-denied');
  await page.getByText('Member sign-in', {exact:true}).waitFor();
  observe('check-discovery-body');
  noDisclosure(await root.text()); noDisclosure(await page.content());
  observe('check-known');
  const doc = await page.goto(live);
  check(doc?.status() === 403 && page.url() === live, 'known-page-not-denied');
  observe('check-known-body');
  noDisclosure(await doc.text()); noDisclosure(await page.content());
}
module.exports = {entry, home, publish, improve, discover, readHistory, historyPin, denied, noDisclosure};
