'use strict';
// Internal appliance phase body; not the historical A12 adapter, a qualification
// receipt producer, or a bootstrap API. The only live entry is runScopedJellyfin.
const fs = require('node:fs');
const path = require('node:path');
const ui = require('./guest_jellyfin_ui.cjs');
const {fresh} = require('./guest_multi_origin.cjs');
const {need,sha,pin,id,APP} = ui;
const ROLES = ['allowed','restricted','anonymous'];
const IDS = ['serverId','libraryId','itemId','allowedId','restrictedId'];
const PINS = ['siteSha256','releaseSha256','imageSha256','installCommissionSha256','audioSha256'];

// Independent native enforcement is a prerequisite. The selected v12.4 pin
// has a contrary native result in the repository. There is intentionally NO
// caller switch, supplied allowlist, site URL or operator credential override.
const reviewedNativeImages = new Set();
function admitLive(n) {
    if (!reviewedNativeImages.has(n?.imageSha256)) throw Error('native-authorization-uncommissioned');
}
function sourceCommitment(n) {
    const keys = [...PINS,...IDS,'audioBytes'].sort();
    need(Object.keys(n).length === keys.length && keys.every(k => Object.hasOwn(n,k)) && PINS.every(k => pin(n[k])) &&
        IDS.every(k => id(n[k])) && new Set(IDS.map(k => n[k])).size === IDS.length &&
        Number.isSafeInteger(n.audioBytes) && n.audioBytes >= 264600 && n.audioBytes <= 270000);
    return sha(JSON.stringify(['jellyfin-browser-fixture-v1', ...keys.map(k => n[k])]));
}
// Projection from the independently verified, current-boot native receipt,
// NOT a value that a caller or browser can sign by setting success booleans.
// The transport must verify its provenance and hash before calling the lane.
function nativeReadback(phase,n,original,r) {
    need(r?.phase === phase && r.fixturePin === original && pin(r.receiptSha256));
    for (const role of ROLES) {
        const row = r[role];
        need(row?.itemId === n.itemId && row.actorId === (role === 'anonymous' ? null : n[role+'Id']));
        if (role === 'allowed') need([200,206].includes(row.status) && row.mediaBytes === n.audioBytes && row.sha256 === n.audioSha256);
        else need((role === 'restricted' ? [403,404] : [401,403,404]).includes(row.status) && row.mediaBytes === 0);
    }
}
function favoriteIntent(directory,fixturePin) {
    // Caller creates this NEW private per-site directory. Exclusive publication
    // BEFORE the click; an uncertain acknowledgment can never authorize retry.
    need(pin(fixturePin) && path.isAbsolute(directory) && fs.realpathSync(directory) === directory);
    const {O_NOFOLLOW,O_DIRECTORY,O_RDONLY,O_WRONLY,O_CREAT,O_EXCL} = fs.constants;
    const dir = fs.openSync(directory,O_DIRECTORY|O_NOFOLLOW|O_RDONLY);
    try {
        const st = fs.fstatSync(dir);
        need(st.uid === process.getuid() && (st.mode & 0o7777) === 0o700);
        const fd = fs.openSync(`/proc/self/fd/${dir}/favorite.intent`,O_NOFOLLOW|O_CREAT|O_EXCL|O_WRONLY,0o600);
        try { fs.writeFileSync(fd,`jellyfin-browser-install-v1\n${fixturePin}\nfavorite\n`); fs.fsyncSync(fd); }
        finally { fs.closeSync(fd); }
        fs.fsyncSync(dir);
    } finally { fs.closeSync(dir); }
}
// Kept separate so the entire actor/phase sequence can be tested in-process
// without launching Chromium. `withPage` is a transport boundary, not proof.
async function phaseBody({phase,native:n,readback,sourcePin,withPage,password,journal}) {
    const original = sourceCommitment(n), first = phase === 'install';
    need(first ? sourcePin === null && typeof journal === 'function' :
        ['reboot','restore'].includes(phase) && sourcePin === original && journal === null);
    nativeReadback(phase,n,original,readback);
    const seen = new Set(), stockWeb = {}, adapterPlaybackDecision = {}; let locator;
    for (const role of ROLES) {
        const g = ui.gate(role,n,phase);
        let completed = false;
        await withPage(role,g,async page => {
            const ctx = page.context();
            need(!completed && !seen.has(ctx) && ctx.pages().length === 1 && ctx.pages()[0] === page &&
                (await ctx.cookies()).length === 0 && page.url() === 'about:blank');
            seen.add(ctx);
            const token = role === 'anonymous' ? null : await ui.enter(page,role,n,password,g);
            if (role !== 'anonymous') await ui.self(page,role,n,token);
            if (role === 'allowed') {
                locator = await ui.originalItem(page,n);
                await ui.favoriteWitness(page,n,g,first ? () => journal(original) : null);
            } else stockWeb[role] = await ui.deniedView(page,role,n,locator);
            // Separate categories in the evidence packet: an adapter request
            // cannot populate stockWeb, and neither replaces nativeReadback.
            adapterPlaybackDecision[role] = await ui.adapterDecision(page,role,n,token,g);
            if (role === 'allowed') {
                await ui.play(page,n,g);
                stockWeb.allowed = 'original-wav-progress';
            }
            if (role !== 'anonymous') await ui.self(page,role,n,token);
            need(!g.login && !g.favorite && !g.start);
            completed = true;
        });
        need(completed);
    }
    need(seen.size === ROLES.length && stockWeb.allowed === 'original-wav-progress' &&
        stockWeb.restricted === 'known-item-denial-visible' && stockWeb.anonymous === 'known-item-sign-in-visible' &&
        adapterPlaybackDecision.allowed === 200 && [403,404].includes(adapterPlaybackDecision.restricted) &&
        [401,403,404].includes(adapterPlaybackDecision.anonymous));
    return {sourcePin:original, nativeReadbackSha256:readback.receiptSha256, stockWeb, adapterPlaybackDecision};
}
async function runScopedJellyfin({browser,phase,native,readback,sourcePin,password,journalDirectory}) {
    admitLive(native); // before custody, disk, browser, authentication or any request
    try {
        const first = phase === 'install';
        need(first ? typeof journalDirectory === 'string' : journalDirectory === null);
        return await phaseBody({phase,native,readback,sourcePin,password,
            journal:first ? fixturePin => favoriteIntent(journalDirectory,fixturePin) : null,
            withPage:(_role,g,body) => fresh(browser,[APP],APP,g.policy,body)});
    } catch { throw Error('jellyfin-browser-phase-refused'); } // never propagate a URL, JSON, or Playwright exception
}
module.exports = {runScopedJellyfin,sourceCommitment,favoriteIntent,phaseBody};
