'use strict';
// Host browser phase for the existing v2 isolated transport. No CLI, DNS,
// browser downloads, native predecessor, admin, RSS or alternate origin.
const {randomBytes} = require('node:crypto');
const {need, fresh, nativeSubmit} = require('./guest_multi_origin.cjs');
const {origin, people, custody, gate, id, pin, phaseOK, hash, message, statusRecord, sameRecord} = require('./guest_mastodon_contract.cjs');
// 64 x 64 solid blue PNG. No file chooser path or user-controlled upload bytes.
const PNG = Buffer.from('iVBORw0KGgoAAAANSUhEUgAAAEAAAABACAIAAAAlC+aJAAAAeklEQVR4nO3PUQkAIBTAwBfDmEYzoiH8OITBAtxm7fN1wwUNaEEDWtCAFjSgBQ1oQQNa0IAWNKAFDWhBA1rQgBY0oAUNaEEDWtCAFjSgBQ1oQQNa0IAWNKAFDWhBA1rQgBY0oAUNaEEDWtCAFjSgBQ1oQQNa0IAWPHYBQd6BHgUtTCIAAAAASUVORK5CYII=', 'base64');
const signIn = origin + '/auth/sign_in';
const urlFor = r => `${origin}/@${people.poster}/${r.statusId}`;
const apiFor = (r, method, path) => r.request().method() === method && r.url() === origin + path;

async function viewer(page, role) {
  const state = page.locator('script#initial-state'); await state.waitFor({state:'attached'});
  const a = await state.evaluate(el => {
    const s = JSON.parse(el.textContent), me = s.meta?.me, a = s.accounts?.[me];
    return a && {me, id:a.id, acct:a.acct, bot:a.bot}; // Never export the session/token.
  });
  need(a && id(a.id) && a.id === a.me && a.acct === people[role] && a.bot === false);
  return a.id;
}
async function login(page, role, password, g) {
  const email = role === 'poster' ? 'labowner@p0.invalid' : people[role] + '@localhost.invalid';
  need(typeof password === 'string' && /^[a-f0-9]{64}$/.test(password));
  const doc = await page.goto(signIn); need(doc?.url() === signIn && doc.status() === 200 && page.url() === signIn);
  await nativeSubmit(page, 'form[action="/auth/sign_in"]', signIn, url => url === signIn,
    {'user[email]':email,'user[password]':password}, () => g.arm('login'));
  g.requireSent();
  return viewer(page, role);
}
async function submitAndRead(page, path, click, statuses) {
  const [reply] = await Promise.all([page.waitForResponse(r => apiFor(r,'POST',path), {timeout:30000}), click()]);
  need(statuses.includes(reply.status())); return reply.json();
}
async function compose(page, posterId, label, g) {
  let form = page.locator('.compose-form:visible');
  if (!await form.count()) await page.locator('a[href="/publish"]:visible').first().click();
  await form.waitFor({state:'visible'});
  await form.locator('.privacy-dropdown button:visible').click();
  await page.locator('.privacy-dropdown__option:visible').filter({hasText:/Specific people|Private(?:ly)? mention/i}).click();
  await form.locator('textarea:visible').fill(message(label));
  const upload = form.locator('input[type=file]'); need(await upload.count() === 1);
  g.arm('upload');
  const media = await submitAndRead(page,'/api/v2/media',() => upload.setInputFiles({name:'tide.png',mimeType:'image/png',buffer:PNG}),[200,202]);
  g.requireSent(); need(id(media.id));
  const publish = form.getByRole('button',{name:/^(?:(?:Post|Publish|Send)(?: privately)?|Privately mention)!?$/i});
  // No API submission; the per-hop guard also checks the actual direct audience,
  // unique mention, attachment and body before the stock button's request leaves.
  g.arm('publish',{label,mediaId:media.id});
  const ack = await submitAndRead(page,'/api/v1/statuses',() => publish.click(),[200]);
  g.requireSent(); const r = statusRecord(ack,label);
  need(r.posterId === posterId && r.mediaId === media.id); return r;
}

async function mediaDigest(page, original) {
  const digest = await page.evaluate(async url => {
    const response = await fetch(url,{credentials:'same-origin',redirect:'error',cache:'no-store'});
    if (!response.ok || response.url !== url || !response.headers.get('content-type')?.startsWith('image/')) return null;
    const reader = response.body.getReader(), parts = []; let size = 0;
    for (;;) { const {value,done} = await reader.read(); if (done) break;
      size += value.length; if (size > 256*1024) { await reader.cancel(); return null; } parts.push(value); }
    const blob = new Blob(parts), img = await createImageBitmap(blob);
    if (img.width !== 64 || img.height !== 64) return null;
    const canvas = new OffscreenCanvas(64,64), ctx = canvas.getContext('2d'); ctx.drawImage(img,0,0); img.close();
    const px = ctx.getImageData(0,0,64,64).data;
    for(let i=0;i<px.length;i+=4) if (Math.abs(px[i]-24)>2 || Math.abs(px[i+1]-112)>2 || Math.abs(px[i+2]-176)>2 || px[i+3]!==255) return null;
    const bytes = await crypto.subtle.digest('SHA-256',await blob.arrayBuffer());
    return Array.from(new Uint8Array(bytes),x=>x.toString(16).padStart(2,'0')).join('');
  },original.mediaURL);
  need(pin(digest)); return digest;
}
async function readView(page, role, me, original) {
  need(id(me) && Object.hasOwn(people,role) && me === original[role+'Id']);
  if (role === 'recipient') {
    // An addressed status must actually reach the recipient's conversations UI,
    // not just resolve for someone who already has the permalink.
    const [list, doc] = await Promise.all([page.waitForResponse(r => {
      const u = new URL(r.url()); return r.request().method() === 'GET' && u.origin === origin && u.pathname === '/api/v1/conversations';
    }),page.goto(origin+'/conversations')]);
    need(doc?.status() === 200 && list.status() === 200);
    const rows = await list.json(); need(Array.isArray(rows) && rows.length <= 80);
    const matches = rows.filter(r => r.last_status?.id === original.statusId); need(matches.length === 1);
    sameRecord(original,statusRecord(matches[0].last_status, original.label));
    await page.locator('.conversation:visible').filter({hasText:original.label}).waitFor({state:'visible'});
    need(page.url() === origin+'/conversations' && await viewer(page,role) === me);
  }
  const target = urlFor(original), endpoint = '/api/v1/statuses/'+original.statusId;
  const api = [];
  const watch = r => { if (apiFor(r,'GET',endpoint)) api.push(r); };
  page.on('response',watch);
  try {
    const doc = await page.goto(target); need(doc?.url() === target && page.url() === target);
    need(await viewer(page,role) === me);
    const detail = page.locator('.detailed-status');
    if (role === 'outsider') {
      need([200,403,404].includes(doc.status()));
      await page.getByText(/^(?:Not found|Forbidden|This (?:post|status) (?:is unavailable|does not exist)|The page you are looking for isn't here)[.!]?$/i).waitFor({state:'visible'});
      need((doc.status() !== 200 || api.length > 0) && api.every(r=>[403,404].includes(r.status())) &&
        await detail.count() === 0 && !(await page.locator('body').innerText()).includes(original.label) && page.url() === target);
      // Do not try a known media URL as the outsider. Check that this signed-in
      // status view does not disclose the original image/thumbnail or its link.
      need(!await page.locator('img,source,a[href]').evaluateAll((nodes, urls) => nodes.some(n =>
        [n.src,n.currentSrc,n.href].some(u => urls.includes(u))), [original.previewURL,original.mediaURL]));
      return {viewerId:me, statusId:original.statusId, denied:doc.status() === 200 ? api[0].status() : doc.status()};
    }
    need(doc.status() === 200);
    const content = detail.locator('.status__content:visible'); await content.waitFor({state:'visible'});
    need((await content.innerText()).replace(/\s+/g,' ').trim() === message(original.label));
    await content.locator(`a[href="/@${people.recipient}"],a[href="${origin}/@${people.recipient}"]`).waitFor({state:'visible'});
    await detail.locator(`a[href="/@${people.poster}"],a[href="${origin}/@${people.poster}"]`).first().waitFor({state:'visible'});
    // Prefer the response emitted by this stock status view. A server-hydrated
    // view must carry the same native status, not just the same sidebar text.
    let s;
    if (api.length) { need(api.every(r => r.status() === 200)); s = await api[0].json(); }
    else s = await page.locator('script#initial-state').evaluate((el,k) => JSON.parse(el.textContent).statuses?.[k], original.statusId);
    sameRecord(original,statusRecord(s,original.label));
    const picture = detail.locator(`img[src="${original.previewURL}"],img[src="${original.mediaURL}"]`).first();
    await picture.waitFor({state:'visible'}); need(await picture.evaluate(async im => { await im.decode(); return im.naturalWidth > 0; }));
    const mediaSha256 = await mediaDigest(page,original); need(page.url() === target);
    return {viewerId:me,statusId:s.id,visibility:s.visibility,mediaId:s.media_attachments[0].id,mediaSha256};
  } finally { page.removeListener('response',watch); }
}

async function mastodonPhase({browser,phase,root,originalPin,password}) {
  need(phaseOK(phase) && (phase === 'install' ? originalPin === null : pin(originalPin)));
  const store = custody(root);
  try {
    const first = phase === 'install'; let original = first ? null : store.original(originalPin);
    // Bounded protected handoff from the v2 transport, never logged. Check
    // all three distinct original slots before any recovery login submission.
    const secrets = {}, slotPins = {}, views = {};
    for (const role of Object.keys(people)) {
      secrets[role] = await password(role);
      need(typeof secrets[role] === 'string' && /^[a-f0-9]{64}$/.test(secrets[role]));
      slotPins[role] = hash(secrets[role]);
      if (!first) need(original.slotPins[role] === slotPins[role]);
    }
    need(new Set(Object.values(slotPins)).size === 3);
    if (!first) need(['outsiderId','posterId','recipientId','statusId','mediaId'].every(k => id(original[k])) &&
      original.visibility === 'direct' && pin(original.mediaSha256) && original.uploadSha256 === hash(PNG) &&
      new Set([original.posterId,original.recipientId,original.outsiderId]).size === 3);
    for (const role of ['poster','recipient','outsider']) {
      const g = gate(phase,role,store);
      await fresh(browser,[origin],origin,g.policy,async page => {
        const me = await login(page,role,secrets[role],g);
        if (role === 'poster' && first) original = await compose(page,me,'Harbor tide reading '+randomBytes(12).toString('hex'),g);
        if (role === 'outsider' && first) { need(me !== original.posterId && me !== original.recipientId); original.outsiderId = me; }
        need(original[role+'Id'] === me);
        views[role] = await readView(page,role,me,original);
        if (first && role === 'poster') original.mediaSha256 = views.poster.mediaSha256;
        if (role !== 'outsider') need(original.mediaSha256 === views[role].mediaSha256);
      });
    }
    return {originalPin:first ? store.commit({...original,uploadSha256:hash(PNG),slotPins}) : originalPin, views};
  } finally { store.close(); }
}
module.exports = {mastodonPhase, compose, readView};
