'use strict';
// CPU-only synthetic controls. No Chromium, socket, release artifact, server,
// host credential, recorded response or qualification receipt is used here.
const {test} = require('node:test');
const assert = require('node:assert/strict');
const {randomBytes} = require('node:crypto');
const {runInNewContext} = require('node:vm');
const fs = require('node:fs');
const path = require('node:path');
const ui = require('./guest_jellyfin_ui.cjs');
const phase = require('./guest_jellyfin_phase.cjs');
const hex = size => randomBytes(size).toString('hex');
const itemLink = n => ui.INDEX + '#/details?id='+n.itemId+'&serverId='+n.serverId;
const root = path.resolve(__dirname,'../..');
const json = f => JSON.parse(fs.readFileSync(path.join(root,f),'utf8'));

function fixture() {
    const wav = Buffer.alloc(44 + 3*44100*2);
    wav.write('RIFF'); wav.writeUInt32LE(wav.length-8,4); wav.write('WAVEfmt ',8);
    wav.writeUInt32LE(16,16); wav.writeUInt16LE(1,20); wav.writeUInt16LE(1,22);
    wav.writeUInt32LE(44100,24); wav.writeUInt32LE(88200,28); wav.writeUInt16LE(2,32);
    wav.writeUInt16LE(16,34); wav.write('data',36); wav.writeUInt32LE(wav.length-44,40);
    const n = {siteSha256:hex(32),releaseSha256:hex(32),imageSha256:hex(32),installCommissionSha256:hex(32),
        serverId:hex(16),libraryId:hex(16),itemId:hex(16),allowedId:hex(16),restrictedId:hex(16),
        audioSha256:ui.sha(wav),audioBytes:wav.length};
    return {n,wav,favorite:false,writes:[],entries:[],playbacks:[],views:[]};
}
function user(role,n) {
    return {Id:n[role+'Id'],Name:ui.names[role],Policy:{IsAdministrator:false,IsDisabled:false,
        EnableMediaPlayback:role === 'allowed', EnableAllFolders:false, EnabledFolders:role === 'allowed' ? [n.libraryId] : []}};
}
function response(url,method,status,headers={},options={}) {
    return {url:()=>url,status:()=>status,headers:()=>headers,fromServiceWorker:()=>false,
        request:()=>({method:()=>method,redirectedFrom:()=>null,resourceType:()=>options.media?'media':'xhr'}),
        json:()=>options.json,body:()=>options.body};
}

// Each fake page starts unauthenticated. The fake server keeps a separate
// session key per actual login. A missing/foreign key cannot produce the
// authenticated refusal; the anonymous user cannot submit a login at all.
function actors(state,opts={}) {
    const {n,wav} = state, secrets = {allowed:hex(32),restricted:hex(32)};
    return {password(role) { assert.ok(Object.hasOwn(secrets,role)); return secrets[role]; },
        async withPage(role,g,action) {
            state.entries.push(role);
            let url = 'about:blank', name = '', password = '', session = null, time = 0;
            let mediaURL, ctx, visitedKnown=false; const waits = [];
            function ok(path,method='GET',type='Fetch',body) {
                assert.ok(g.policy(new URL(path,ui.APP),method,type,true,body),'request-policy');
            }
            function deliver(r) {
                const which = waits.findIndex(w => w.predicate(r)); assert.ok(which >= 0,'unexpected-reply');
                waits.splice(which,1)[0].resolve(r);
            }
            function login() {
                const path = '/Users/AuthenticateByName';
                ok(path,'POST','XHR',JSON.stringify({Username:name,Pw:password}));
                assert.equal(name,ui.names[role]); assert.equal(password,secrets[role]); session = hex(16);
                deliver(response(ui.APP+path,'POST',200,{}, {json:{AccessToken:session,ServerId:n.serverId,
                    User:opts.privileged ? {...user(role,n),Policy:{...user(role,n).Policy,IsAdministrator:true}} : user(role,n)}}));
                url = ui.INDEX+'#!/home';
            }
            function visible(kind) {
                if (kind==='denial') return role==='restricted' && !!session && (visitedKnown || opts.stale) && !opts.noMessage;
                if (kind==='title' || kind==='play') return role==='allowed' && !!session || visitedKnown && opts.exposed===kind;
                if (kind==='favorite') return role==='allowed' && !!session;
                return url!=='about:blank' && (!session && !(visitedKnown && opts.blankAnonymous) ||
                    visitedKnown && role==='restricted' && opts.loginOnRestriction);
            }
            function select(kind) {
                return {count:async()=>visible(kind)?1:0, first(){return this;}, or(){return this;}, filter(){return this;},
                    locator:s=>select(s), waitFor:async({state='visible'}={})=>assert.equal(!!visible(kind),state!=='hidden','stock-view'),
                    isVisible:async()=>!!visible(kind), inputValue:async()=>opts.prefilled && role==='anonymous'?'x':'',
                    fill:async value=>{ if (kind.includes('password')) password=value; else name=value; },
                    evaluate:async func=>func({getAttribute:a=>a==='aria-pressed'?String(state.favorite):null}),
                    async click() {
                        if (kind.includes('submit')) return login();
                        if (kind === 'title') { state.views.push(role); url=itemLink(n); return; }
                        if (kind === 'favorite') {
                            const path = '/UserFavoriteItems/'+n.itemId;
                            ok(path,'POST'); assert.ok(session && role === 'allowed');
                            state.writes.push('favorite'); state.favorite = true;
                            if (opts.lostAck) throw Error('uncertain-write');
                            deliver(response(ui.APP+path,'POST',204)); return;
                        }
                        assert.equal(kind,'play'); assert.ok(session && role === 'allowed');
                        mediaURL = ui.APP+'/Audio/'+n.itemId+'/stream.wav'; ok(mediaURL,'GET','Media');
                        const size = wav.length;
                        deliver(response(mediaURL,'GET',206,{'content-type':'audio/wav','content-length':String(size),
                            'content-range':`bytes 0-${size-1}/${size}`},{media:true,body:opts.wrongBytes?Buffer.alloc(size):wav}));
                    }};
            }
            const page = {url:()=>url,context:()=>ctx,locator:s=>select(s),reload:async()=>{},
                getByRole:(_role,{name})=>select(String(name).includes('favorite')?'favorite':String(name).includes('Play')?'play':'manual'),
                getByText(label) {
                    if (label instanceof RegExp && label.test('Access denied')) return select('denial');
                    assert.equal(label,ui.TITLE); return select('title');
                },
                async goto(next) {
                    const u = new URL(next); const hash = u.hash; u.hash = ''; ok(u.href,'GET','Document');
                    assert.ok(!hash || next === itemLink(n));
                    if (hash) { visitedKnown=true; state.views.push(role); }
                    url = hash && role==='anonymous' ? ui.INDEX+'#!/login' :
                        hash && opts.wrongView ? ui.INDEX+'#!/home' : next;
                    return response(u.href,'GET',200);
                }, waitForURL:async pred=>assert.ok(pred(new URL(url))),
                waitForResponse:predicate=>new Promise(resolve=>waits.push({predicate,resolve})),
                async waitForFunction(fn,arg) {
                    // Run the actual predicate against a single modeled player.
                    const value = runInNewContext('('+fn+')(arg)',{arg,document:{querySelectorAll:()=>[{
                        paused:!!opts.paused,error:null,readyState:4,currentSrc:mediaURL,duration:3,
                        currentTime:opts.stalled?0.1:(time+=0.2)}]}});
                    assert.ok(value,'no-player-progress'); return {jsonValue:async()=>value};
                },
                async evaluate(fn,arg) {
                    // Run the actual evaluated browser code, including its bounded
                    // response reader. The only fetch is this in-memory function.
                    return runInNewContext('('+fn+')(arg)',{arg,TextDecoder,location:{origin:ui.APP},
                        fetch:async(p,init)=>{
                            ok(p,init.method||'GET','Fetch',init.body);
                            assert.equal(init.redirect,'error'); assert.equal(init.credentials,'omit');
                            const key = init.headers['X-Emby-Token'];
                            if (role==='anonymous') assert.equal(key,undefined); else assert.ok(session && key===session);
                            let data, status=200, mime='application/json';
                            if (p === '/Users/Me') {
                                assert.ok(session); data = JSON.stringify(user(role,n));
                            } else {
                                assert.equal(p,ui.playback(n)); assert.equal(init.method,'POST'); assert.equal(init.body,ui.START);
                                state.playbacks.push(role);
                                if (role==='allowed' || (role==='restricted' && opts.forbiddenSuccess))
                                    data = JSON.stringify({MediaSources:[{Id:opts.otherSource?hex(16):n.itemId,Container:'wav'}]});
                                else {
                                    status = role==='anonymous' ? 401 : opts.logout ? 401 : opts.unavailable ? 503 : 403;
                                    mime = opts.leak ? 'audio/wav' : '';
                                    data = opts.leak ? wav : '';
                                }
                            }
                            const r = new Response(data,{status,headers:{'content-type':mime}});
                            Object.defineProperty(r,'url',{value:ui.APP+p}); return r;
                        }});
                }};
            ctx = {pages:()=>[page], cookies:async()=>opts.dirty?[{}]:[]};
            await action(page); assert.equal(waits.length,0);
        }};
}
function readback(n,p) {
    return {phase:p, fixturePin:phase.sourceCommitment(n), receiptSha256:hex(32),
        allowed:{actorId:n.allowedId,itemId:n.itemId,status:200,mediaBytes:n.audioBytes,sha256:n.audioSha256},
        restricted:{actorId:n.restrictedId,itemId:n.itemId,status:403,mediaBytes:0},
        anonymous:{actorId:null,itemId:n.itemId,status:401,mediaBytes:0}};
}
async function run(state,phaseName,sourcePin=null,opts={}) {
    return phase.phaseBody({phase:phaseName,native:state.n,readback:readback(state.n,phaseName),sourcePin,...actors(state,opts),
        journal:phaseName==='install' ? async pin=>{assert.equal(pin,phase.sourceCommitment(state.n));state.writes.push('intent');} : null});
}

test('selection: native APP route, generated three-second tone, restore excludes generator, current release not admitted', async()=>{
    assert.ok(json('release/p0-canonical-full.json').fragments.includes('v3/jellyfin/r1'));
    const manifest=json('graph/resources/fragments/v3/canonical/r10/manifest.yaml');
    const mod=manifest.integratedReference.modules.find(m=>m.id==='jellyfin');
    assert.deepEqual(mod.privateRoutes.map(r=>[r.host,r.policy,r.process,r.network,r.port]),
        [['jellyfin.datamancy.net','APP','jellyfin','media-web',8096]]);
    assert.equal(ui.APP,'https://'+mod.privateRoutes[0].host.replace('datamancy.net','p0.home.arpa'));
    const fragment=fs.readFileSync(path.join(root,'graph/resources/fragments/v3/jellyfin/r1/fragment.yaml'),'utf8');
    assert.match(fragment,/sine=frequency=440:duration=3 -metadata 'title=Platform Zero private tone'/);
    assert.match(fragment,/restore:\n  processes: \[jellyfin\]/);
    const selected=json('release/downloaded-candidate-inventory.json').images.find(i=>i.product==='jellyfin');
    assert.equal(selected.reference,'docker.io/jellyfin/jellyfin:12.4');
    for (const imageSha256 of [selected.selectedManifestDigest.slice(7),hex(32),null]) {
        await assert.rejects(phase.runScopedJellyfin({native:{imageSha256},password:()=>assert.fail(),browser:null}),
            /native-authorization-uncommissioned/);
    }
});
test('same-file playback and distinct restricted/anonymous start decisions on INSTALL, reboot and restore',async()=>{
    const f=fixture(), first=await run(f,'install');
    assert.deepEqual(first.stockWeb,{allowed:'original-wav-progress',restricted:'known-item-denial-visible',
        anonymous:'known-item-sign-in-visible'});
    assert.deepEqual(first.adapterPlaybackDecision,{allowed:200,restricted:403,anonymous:401});
    for (const later of ['reboot','restore']) {
        const result=await run(f,later,first.sourcePin);
        assert.notEqual(result.nativeReadbackSha256,first.nativeReadbackSha256);
        assert.deepEqual({...result,nativeReadbackSha256:first.nativeReadbackSha256},first);
    }
    const roles = Array(3).fill(['allowed','restricted','anonymous']).flat();
    assert.deepEqual(f.entries,roles); assert.deepEqual(f.views,roles); assert.deepEqual(f.playbacks,roles);
    assert.deepEqual(f.writes,['intent','favorite']);
});
test('native denials cannot replace stock Web states after known-link navigation',async()=>{
    for (const [role,opts] of [['restricted',{noMessage:true}],['restricted',{stale:true}],['restricted',{wrongView:true}],
        ['restricted',{loginOnRestriction:true}],['restricted',{exposed:'title'}],['restricted',{exposed:'play'}],
        ['anonymous',{blankAnonymous:true}],['anonymous',{prefilled:true}]]) {
        const f=fixture(); await assert.rejects(run(f,'install',null,opts));
        assert.equal(f.entries.at(-1),role);
        assert.ok(!f.playbacks.includes(role)); // never substitute an adapter-issued decision for this missing UI
    }
});
test('readback fences changed actor, item, bytes, native source, site and release before login',async()=>{
    const f=fixture(); const {sourcePin}=await run(f,'install');
    for (const key of Object.keys(f.n)) {
        const saved=f.n[key]; f.n[key]=typeof saved==='number'?saved+1:hex(saved.length/2);
        await assert.rejects(run(f,'restore',sourcePin)); f.n[key]=saved;
    }
    await assert.rejects(run(f,'reboot',null)); await assert.rejects(run(f,'install',sourcePin));
    f.n.allowedId=f.n.restrictedId; await assert.rejects(run(f,'install'));
    assert.equal(f.entries.length,3); assert.deepEqual(f.writes,['intent','favorite']);
});
test('requires same-phase native byte-level refusals for the exact authenticated actor and a separately anonymous actor',async()=>{
    const f=fixture(), n=f.n; let entered=false;
    for (const mutate of [r=>{r.phase='install';},r=>{r.fixturePin=hex(32);},r=>{r.allowed.sha256=hex(32);},
        r=>{r.restricted.actorId=null;},r=>{r.restricted.status=401;},r=>{r.anonymous.actorId=n.restrictedId;},
        r=>{r.anonymous.status=200;},r=>{r.restricted.itemId=hex(16);},r=>{r.anonymous.mediaBytes=1;}]) {
        const r=readback(n,'restore'); mutate(r);
        await assert.rejects(phase.phaseBody({phase:'restore',native:n,readback:r,sourcePin:phase.sourceCommitment(n),
            withPage:()=>{entered=true;},journal:null}));
    }
    assert.equal(entered,false);
});
test('dirty context, admin, substitute source, stationary player, changed bytes and wrong denials cannot pass',async()=>{
    for (const option of ['dirty','privileged','otherSource','paused','stalled','wrongBytes','forbiddenSuccess','logout','unavailable','leak'])
        await assert.rejects(run(fixture(),'install',null,{[option]:true}),undefined,option);
    const f=fixture(); const {sourcePin}=await run(f,'install'); f.favorite=false;
    await assert.rejects(run(f,'restore',sourcePin)); assert.deepEqual(f.writes,['intent','favorite']);
});
test('one-shot INSTALL intent survives uncertain response; no bootstrap, media request by denied actors or recovery edits',async()=>{
    const f=fixture(), n=f.n;
    const dir=fs.mkdtempSync(path.join(root,'.jellyfin-control-'));
    try {
        await assert.rejects(phase.phaseBody({phase:'install',native:n,readback:readback(n,'install'),sourcePin:null,...actors(f,{lostAck:true}),
            journal:pin=>phase.favoriteIntent(dir,pin)}),/uncertain-write/);
        assert.deepEqual(fs.readdirSync(dir),['favorite.intent']);
        assert.equal(fs.statSync(path.join(dir,'favorite.intent')).mode&0o777,0o600);
        assert.throws(()=>phase.favoriteIntent(dir,phase.sourceCommitment(n)));
        for (const later of ['reboot','restore']) await assert.rejects(phase.phaseBody({phase:later,native:n,
            sourcePin:phase.sourceCommitment(n),journal:()=>assert.fail(),withPage:()=>assert.fail()}));
    } finally { fs.rmSync(dir,{recursive:true,force:true}); }
    const fav='/UserFavoriteItems/'+n.itemId, stream='/Audio/'+n.itemId+'/stream.wav';
    for (const role of ['allowed','restricted','anonymous']) for (const p of ['install','reboot','restore']) {
        const g=ui.gate(role,n,p), call=(path,method,body)=>g.policy(new URL(path,ui.APP),method,'Fetch',true,body);
        g.favorite=true; const canWrite=role==='allowed' && p==='install';
        assert.equal(call(fav,'POST'),canWrite); assert.equal(call(fav,'POST'),false);
        assert.equal(call(fav,'DELETE'),false); assert.equal(call('/Startup/User','GET'),false);
        assert.equal(call('/Library/VirtualFolders','POST'),false); assert.equal(call('/Users/New','POST'),false);
        assert.equal(call('https://other.invalid/web/index.html','GET'),false);
        g.player=true; assert.equal(call(stream,'GET'),role==='allowed');
        g.player=false; g.start=true;
        assert.equal(call(ui.playback(n)+'?userId=other','POST',ui.START),false);
        assert.equal(call(ui.playback(n),'POST','{}'),false);
        assert.equal(call(ui.playback(n),'POST',ui.START),true); assert.equal(call(ui.playback(n),'POST',ui.START),false);
    }
});
test('metadata text or successful status alone is never same-file player evidence',()=>{
    const {n}=fixture(), actual=ui.APP+'/Audio/'+n.itemId+'/stream.wav';
    for (const raw of [actual,itemLink(n)+'&token=x',itemLink(n).replace(n.itemId,n.restrictedId),
        itemLink(n).replace('https:','http:'),itemLink(n).replace('jellyfin.','other.')]) assert.throws(()=>ui.knownDetail(raw,n));
    for (const [url,type,status,range] of [[itemLink(n),'audio/wav',200,null],[actual,'text/html',200,null],
        [actual,'audio/wav',206,'bytes 0-9/10'],[actual,'audio/wav',403,null],
        [actual.replace(n.itemId,hex(16)),'audio/wav',200,null]]) {
        assert.throws(()=>ui.checkMedia(response(url,'GET',status,{'content-type':type,'content-length':String(n.audioBytes),
            ...(range ? {'content-range':range}:{})}),n));
    }
});
