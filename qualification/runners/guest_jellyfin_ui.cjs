'use strict';
// Stock Jellyfin Web over the selected APP route. Nothing in this module starts
// a browser, chooses a target, configures a server or creates users or media.
const {createHash} = require('node:crypto');
const APP = 'https://jellyfin.p0.home.arpa';
const INDEX = APP + '/web/index.html';
const TITLE = 'Platform Zero private tone';
const LOGIN = '/Users/AuthenticateByName';
const names = Object.freeze({allowed:'tone-listener', restricted:'tone-restricted'});
const need = ok => { if (!ok) throw Error('jellyfin-ui-refused'); };
const sha = bytes => createHash('sha256').update(bytes).digest('hex');
const id = x => typeof x === 'string' && /^[0-9a-f]{32}$/.test(x) && x.length === 32;
const pin = x => typeof x === 'string' && /^[0-9a-f]{64}$/.test(x) && x.length === 64;
function knownDetail(raw,n) {
    // Accept ONLY the stock link observed after the authorized UI selection.
    // No copied media URL, access token, play-session, owner query or arbitrary
    // fragment can cross to another page. Accept both stock hash router forms.
    const queries = [`id=${n.itemId}&serverId=${n.serverId}`, `serverId=${n.serverId}&id=${n.itemId}`];
    need(['#!/details?', '#/details?'].some(prefix => queries.some(q => raw === INDEX+prefix+q)));
    return raw;
}
const playback = n => `/Items/${n.itemId}/PlaybackInfo`;
// Supplementary adapter-issued playback decision, NOT a stock Web user action.
const START = JSON.stringify({IsPlayback:true, StartTimeTicks:0, AutoOpenLiveStream:false,
    EnableDirectPlay:true, EnableDirectStream:false, EnableTranscoding:false});
function audio(u,n) {
    return u.origin === APP && !u.username && !u.password && !u.hash &&
        [`/audio/${n.itemId}/stream`, `/audio/${n.itemId}/stream.wav`].includes(u.pathname.toLowerCase());
}
function favorite(path,n) {
    return [`/users/${n.allowedId}/favoriteitems/${n.itemId}`, `/userfavoriteitems/${n.itemId}`].includes(path.toLowerCase());
}
function gate(role,n,phase) {
    need(['install','reboot','restore'].includes(phase) && (Object.hasOwn(names,role) || role === 'anonymous'));
    const allowed = role === 'allowed';
    const g = {login:false, favorite:false, start:false, player:false};
    g.policy = (u,method,type,main,body) => {
        if (!main || u.origin !== APP || u.username || u.password || u.hash) return false;
        const p = u.pathname, path = p.toLowerCase();
        if (method === 'GET') {
            if (type === 'Document') return !u.search && ['/', '/web/', '/web/index.html'].includes(p);
            if (audio(u,n)) return allowed && g.player;
            if (type === 'Media') return false;
            if (path === playback(n).toLowerCase()) return allowed && g.player;
            if (path === '/users/me') return role !== 'anonymous' && !u.search;
            if (path.startsWith('/web/') || ['/favicon.ico','/system/info/public','/users/public',
                '/branding/configuration','/branding/css','/quickconnect/enabled'].includes(path)) return true;
            // Ordinary app reads for one isolated library, not a blanket GET
            // allowance: even GET /Startup/User is a first-wizard mutation.
            return role !== 'anonymous' && (/^\/(items|userviews|useritems|artists|genres|displaypreferences)(\/|$)/.test(path) &&
                !/\/(download|file|playbackinfo)(\/|$)/.test(path) ||
                path === '/system/info' || path === '/users/' + n[role+'Id'] ||
                path.startsWith('/users/' + n[role+'Id'] + '/items'));
        }
        if (method !== 'POST' || type === 'Document') return false;
        if (p === playback(n) && !u.search && body === START && g.start) { g.start = false; return true; }
        if (role === 'anonymous') return false;
        if (path === LOGIN.toLowerCase() && !u.search && g.login) {
            const credentials = JSON.parse(body);
            if (credentials.Username !== names[role]) return false;
            g.login = false; return true;
        }
        if (phase === 'install' && allowed && g.favorite && favorite(p,n) && !u.search) { g.favorite = false; return true; }
        // These are the stock player's transient session operations, NOT
        // authorization to edit metadata, policy, libraries, users or favorites.
        if (path === '/sessions/capabilities/full') return true;
        if (!allowed || !g.player) return false;
        if (path === playback(n).toLowerCase()) return true;
        return ['/sessions/playing','/sessions/playing/progress','/sessions/playing/stopped'].includes(path) &&
            JSON.parse(body)?.ItemId === n.itemId;
    };
    return g;
}
function checkUser(user,role,n) {
    const policy = user?.Policy;
    need(user?.Id === n[role+'Id'] && user.Name === names[role] && policy?.IsAdministrator === false &&
        policy.IsDisabled === false && policy.EnableMediaPlayback === (role === 'allowed') &&
        policy.EnableAllFolders === false && Array.isArray(policy.EnabledFolders) &&
        (role === 'allowed' ? policy.EnabledFolders.length === 1 && policy.EnabledFolders[0] === n.libraryId :
            policy.EnabledFolders.length === 0));
}
async function loginForm(page) {
    // Stock web may start on user tiles. Choose manual login, never a tile
    // with cached identity. Locate the actual password form before submitting.
    const password = page.locator('form:visible input[type="password"]:visible');
    const manual = page.getByRole('button',{name:/^Manual Login$/i});
    await password.or(manual).first().waitFor();
    if (!await password.isVisible()) await manual.click();
    await password.waitFor();
    need(page.url().split('#')[0] === INDEX && await password.count() === 1);
    return page.locator('form:visible').filter({has:page.locator('input[type="password"]:visible')});
}
async function emptySignIn(page) {
    const form = await loginForm(page);
    const name = form.locator('input[type="text"]:visible');
    const pw = form.locator('input[type="password"]:visible');
    const submit = form.locator('button[type="submit"]:visible,input[type="submit"]:visible');
    need(await name.count() === 1 && await name.inputValue() === '' && await pw.inputValue() === '' && await submit.count() === 1);
    return {name,pw,submit};
}
async function enter(page,role,n,custody,g) {
    need(Object.hasOwn(names,role));
    const landing = await page.goto(INDEX,{waitUntil:'domcontentloaded'});
    need(landing?.status() === 200 && landing.url() === INDEX);
    const {name,pw,submit} = await emptySignIn(page);
    const secret = await custody(role);
    need(pin(secret));
    await name.fill(names[role]); await pw.fill(secret);
    g.login = true;
    const [login] = await Promise.all([page.waitForResponse(r => r.url().toLowerCase() === (APP+LOGIN).toLowerCase() &&
        r.request().method() === 'POST'), submit.click()]);
    need(!g.login && login.status() === 200 && !login.request().redirectedFrom());
    const auth = await login.json();
    checkUser(auth.User,role,n);
    need(auth.ServerId === n.serverId && id(auth.AccessToken));
    await pw.waitFor({state:'hidden'});
    return auth.AccessToken; // private, only this fresh context, never in a locator, file or result
}
// Adapter-issued requests in the browser origin. Neither the session self-read
// nor a playback decision below is a stock Web UI observation. Neither proves
// native protection of media bytes. Do not request media bytes in a denied role.
async function inspect({operation,item,token,origin,start}) {
    if (location.origin !== origin || !['self','playback'].includes(operation)) throw Error('origin-or-operation');
    const path = operation === 'self' ? '/Users/Me' : '/Items/' + item + '/PlaybackInfo';
    const headers = token ? {'X-Emby-Token':token} : {};
    const init = {credentials:'omit',redirect:'error',cache:'no-store',headers};
    if (operation === 'playback') {
        headers['Content-Type'] = 'application/json'; init.method = 'POST'; init.body = start;
    }
    const r = await fetch(path,init);
    if (r.url !== origin+path || r.redirected || !r.body) throw Error('unexpected-response');
    const mime = (r.headers.get('content-type') || '').split(';',1)[0].trim().toLowerCase();
    const limit = r.status === 200 ? 131072 : 4096;
    const reader = r.body.getReader(); let length = 0; const parts = [];
    for (;;) {
        const {done,value} = await reader.read(); if (done) break;
        if ((length += value.length) > limit) { await reader.cancel(); throw Error('response-limit'); }
        parts.push(value);
    }
    const raw = new Uint8Array(length); let at = 0;
    for (const part of parts) { raw.set(part,at); at += part.length; }
    if (r.status === 200) {
        if (mime !== 'application/json') throw Error('expected-json');
        const data = JSON.parse(new TextDecoder().decode(raw));
        if (operation === 'self') {
            const {IsAdministrator,IsDisabled,EnableMediaPlayback,EnableAllFolders,EnabledFolders} = data.Policy;
            return {status:r.status,user:{Id:data.Id,Name:data.Name,Policy:{IsAdministrator,IsDisabled,
                EnableMediaPlayback,EnableAllFolders,EnabledFolders}}};
        }
        return {status:r.status,original:data.ErrorCode == null && data.MediaSources?.length === 1 &&
            data.MediaSources[0].Id === item && data.MediaSources[0].Container?.toLowerCase() === 'wav'};
    }
    // A denial status wrapping playable material, a descriptor, an HTML login
    // page or a redirect is NOT a playback refusal. Admit empty or typed errors.
    let clean = length === 0 && ['', 'text/plain','application/problem+json','application/json'].includes(mime);
    if (length > 0 && ['application/json','application/problem+json'].includes(mime)) {
        const error = JSON.parse(new TextDecoder('utf-8',{fatal:true}).decode(raw));
        clean = error !== null && typeof error === 'object' && error.status === r.status &&
            Object.keys(error).every(k => ['type','title','status','traceId'].includes(k)) &&
            [error.type,error.title,error.traceId].every(v => v === undefined || (typeof v === 'string' && v.length < 256)) &&
            !JSON.stringify(error).toLowerCase().includes(item);
    }
    return {status:r.status,clean};
}
async function self(page,role,n,token) {
    const r = await page.evaluate(inspect,{operation:'self',origin:APP,item:n.itemId,token});
    need(r.status === 200); checkUser(r.user,role,n);
}
async function adapterDecision(page,role,n,token,g) {
    need(role === 'anonymous' ? token === null : Object.hasOwn(names,role) && id(token));
    g.start = true;
    const r = await page.evaluate(inspect,{operation:'playback',origin:APP,item:n.itemId,token,start:START});
    need(!g.start);
    if (role === 'allowed') need(r.status === 200 && r.original === true);
    else need(r.clean === true && (role === 'restricted' ? [403,404] : [401,403,404]).includes(r.status));
    return r.status;
}
async function deniedView(page,role,n,locator) {
    const link = knownDetail(locator,n);
    need(role === 'restricted' || role === 'anonymous');
    // Evidence from the stock Web document after a *known item* navigation,
    // not from an adapter fetch. Prefer a false stop to guessing that an empty
    // shell, missing tile, or hidden button is the app's denial message.
    const refusal = page.getByText(/^(?:Access denied|Not found|Unauthorized|No access)[.!]?$/i).filter({visible:true});
    if (role === 'restricted') need(await refusal.count() === 0); // not stale from sign-in
    else need(page.url() === 'about:blank'); // first destination, no pre-opened login page
    await page.goto(link,{waitUntil:'domcontentloaded'});
    if (role === 'restricted') {
        await refusal.waitFor({state:'visible'});
        need(await refusal.count() === 1 && page.url() === link && await page.locator('input[type="password"]:visible').count() === 0);
    } else {
        await emptySignIn(page); // visible stock sign-in form; never fill or submit
        need(page.url().split('#')[0] === INDEX);
    }
    need(await page.getByText(TITLE,{exact:true}).filter({visible:true}).count() === 0 &&
        await page.getByRole('button',{name:/^(Play|Play Now)$/i}).count() === 0);
    return role === 'restricted' ? 'known-item-denial-visible' : 'known-item-sign-in-visible';
}
async function originalItem(page,n) {
    const tone = page.getByText(TITLE,{exact:true}).filter({visible:true});
    if (!await tone.count()) {
        await page.getByRole('button',{name:/^Search$/i}).click();
        const search = page.getByRole('searchbox').or(page.getByRole('textbox',{name:/^Search$/i}));
        await search.fill(TITLE);
    }
    await tone.click();
    await page.waitForURL(url => {
        try { knownDetail(url.href,n); return true; } catch { return false; }
    });
    await tone.waitFor();
    return knownDetail(page.url(),n);
}
async function favorited(button) {
    return button.evaluate(el => {
        const states = [];
        for (const attr of ['aria-pressed','data-isfavorite']) {
            const flag = el.getAttribute(attr);
            if (flag === 'false' || flag === 'true') states.push(flag === 'true');
        }
        for (const attr of ['aria-label','title']) {
            const label = el.getAttribute(attr) || '';
            if (/^add to favorites$/i.test(label)) states.push(false);
            if (/^remove from favorites$/i.test(label)) states.push(true);
        }
        if (!states.length || new Set(states).size !== 1) throw Error('unknown-favorite-state');
        return states[0];
    });
}
async function favoriteWitness(page,n,g,beforeWrite) {
    const button = page.getByRole('button',{name:/favorite/i});
    await button.waitFor();
    if (beforeWrite) {
        need(await favorited(button) === false);
        await beforeWrite(); // exclusive file AND directory fsync must finish before arming
        g.favorite = true;
        const [saved] = await Promise.all([page.waitForResponse(r => favorite(new URL(r.url()).pathname,n) &&
            r.request().method() === 'POST'), button.click()]);
        need(!g.favorite && new URL(saved.url()).origin === APP && !saved.request().redirectedFrom() && [200,204].includes(saved.status()));
        await page.reload({waitUntil:'domcontentloaded'}); await button.waitFor();
    }
    knownDetail(page.url(),n);
    need(await favorited(button) === true);
}
function checkMedia(response,n) {
    const headers = response.headers(), bytes = n.audioBytes;
    need(audio(new URL(response.url()),n) && !response.request().redirectedFrom() && response.request().method() === 'GET' &&
        !response.fromServiceWorker() && ['audio/wav','audio/x-wav','audio/wave','audio/vnd.wave'].includes(
            (headers['content-type'] || '').split(';')[0].trim().toLowerCase()) && headers['content-length'] === String(bytes) &&
        ((response.status() === 200 && headers['content-range'] == null) ||
         (response.status() === 206 && headers['content-range'] === `bytes 0-${bytes-1}/${bytes}`)));
}
function checkBytes(bytes,n) {
    need(bytes.length === n.audioBytes && bytes.subarray(0,4).toString('ascii') === 'RIFF' &&
        bytes.subarray(8,12).toString('ascii') === 'WAVE' && sha(bytes) === n.audioSha256);
}
async function play(page,n,g) {
    const button = page.getByRole('button',{name:/^(Play|Play Now)$/i});
    await button.waitFor();
    g.player = true;
    const [response] = await Promise.all([page.waitForResponse(r => audio(new URL(r.url()),n) &&
        r.request().resourceType() === 'media'), button.click()]);
    checkMedia(response,n);
    // Do NOT issue another request for a copy of the audio. This is the stock
    // player's own response, tied to the actual advancing HTMLMediaElement.
    const playing = ({src,after}) => {
        const players = [...document.querySelectorAll('audio,video')].filter(el => !el.paused && !el.error &&
            el.currentSrc === src && el.readyState >= 2 && Math.abs(el.duration - 3) <= 0.1 && el.currentTime > after);
        return players.length === 1 ? players[0].currentTime : false;
    };
    const src = response.url();
    const t = await (await page.waitForFunction(playing,{src,after:0})).jsonValue();
    await page.waitForFunction(playing,{src,after:t+0.15});
    checkBytes(await response.body(),n);
}
module.exports = {APP,INDEX,TITLE,names,need,id,pin,sha,knownDetail,playback,START,gate,checkUser,enter,
    inspect,self,adapterDecision,deniedView,originalItem,favoriteWitness,checkMedia,checkBytes,play};
