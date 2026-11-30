// Real Playwright + synthetic pages, never appliance receipts. Run through
// run-wikijs-content.sh; all requests must be fulfilled locally or refused.
'use strict';
const assert = require('node:assert/strict');
const {test, before, after} = require('node:test');
const fs = require('node:fs');
const {launch} = require('../../qualification/runners/guest_multi_origin.cjs');
const ui = require('../../qualification/runners/guest_wikijs_content.cjs');
const {signIn, authorization, returned} = require('../../qualification/runners/guest_wikijs_login.cjs');
const {installJournal} = require('../../qualification/runners/guest_wikijs_journal.cjs');
const [modulePath, binary] = process.argv.slice(2);
const origin = 'https://wiki.p0.home.arpa', slug = 'handbook/shift-log';
const live = '/en/' + slug, edit = '/e/en/' + slug, history = '/h/en/' + slug;
let browser, server;
const handlers = new Map();
before(async () => {
  const links = JSON.parse(require('node:child_process').execFileSync('/usr/bin/ip', ['-j','link','show']));
  assert.deepEqual(links.map(link => link.ifname), ['lo']);
  server = require('node:https').createServer({key: fs.readFileSync('/tmp/tls.key'), cert: fs.readFileSync('/tmp/tls.pem')}, async (req,res) => {
    const serve = handlers.get(req.headers['x-test-context']);
    if (!['wiki.p0.home.arpa','auth.p0.home.arpa'].includes(req.headers.host) || req.socket.servername !== req.headers.host || !serve) {res.writeHead(403).end(); return;}
    try { await serve(req,res); } catch { res.destroy(); }
  });
  await new Promise((ok,fail) => server.once('error',fail).listen(443,'127.0.0.1',ok));
  browser = await launch(modulePath, binary, [origin, 'https://auth.p0.home.arpa']);
});
after(async () => { await browser?.close(); await new Promise(ok => server ? server.close(ok) : ok()); });
const b = (name, js) => `<button onclick="${js}">${name}</button>`;
const goto = p => `location.assign('${p}')`;
const first = '2026-01-01T10:00:00.000Z', second = '2026-01-02T10:00:00.000Z';
function fixture(opts={}) {
  const db = {writes:[], contexts:[], audit:[]};
  async function actor(user) {
    const id = require('node:crypto').randomUUID();
    const ctx = await browser.newContext({ignoreHTTPSErrors:false, serviceWorkers:'block', extraHTTPHeaders:{'x-test-context':id}, viewport:{width:1440,height:900}});
    db.contexts.push(ctx); const page = await ctx.newPage(); page.setDefaultTimeout(3500);
    const guest = user === 'guest' || user === 'visitor';
    handlers.set(id, async (r,res) => {
      const u = new URL(r.url,origin);
      if (u.origin !== origin) return res.writeHead(403).end();
      const p = u.pathname; let status = 200, html;
      if (p === '/graphql') {
        if (guest) return res.writeHead(403).end();
        return res.writeHead(200,{'Content-Type':'application/json'}).end(JSON.stringify([{data:{pages:{history:{total:1,trail:[{authorName:'writer',authorId:10,versionId:3,versionDate:first,actionType:'initial'}]}}}}]));
      }
      if (p === '/fixture-save' && r.method === 'POST' && !guest) {
        let body = ''; for await (const bytes of r) {body += bytes; assert.ok(body.length < 2048);}
        db.writes.push(user); if(u.search==='?home') db.home=JSON.parse(body); else Object.assign(db, JSON.parse(body)); return res.writeHead(204).end();
      }
      if (p === '/favicon.ico') return res.writeHead(404).end();
      db.audit.push([user,p]);
      if (p === '/' && guest) return res.writeHead(302,{Location:'/login'}).end();
      if (p === '/login' && guest) html = '<button>Member sign-in</button>';
      else if (p === live && guest) {status=opts.badStatus ? 200 : 403; html = opts.leak || 'Unauthorized';}
      else if (p === '/' && opts.emptyHome && !db.home) html = '<div class="onboarding"><a href="/e/en/home">Create Home Page</a></div>';
      else if (p === '/' || p==='/en/home') html = (db.home ? `<div class="headline">${db.home.title}</div><div class="contents">${db.home.text}</div>`:'') + `<label>Search...<input oninput="if(this.value==='amber clipboard')document.querySelector('section').hidden=false"></label><section hidden class="search-results-items">` +
        (db.title ? `<button class="v-list-item" onclick="${goto(live)}">${db.title}</button>`.repeat(opts.ambiguous ? 2 : 1) : '') + '</section>';
      else if (p === live && !db.title) {status=404; html=`<a href="${edit}">Create</a>`;}
      else if (p === live) html = `<div class="headline">${db.title}</div><div class="contents">${db.text}</div>` + b('Page Actions','document.querySelector("nav").hidden=false'.replaceAll('"',"'")) +
        `<nav hidden class="v-menu__content menuable__content__active">${b('Edit',goto(edit))}${b('History',goto(history))}</nav>`;
      else if ((p === edit || p === '/e/en/home') && !guest) {
        const home=p==='/e/en/home'; const changed = !!db.title;
        const save = `fetch('/fixture-save${home?'?home':''}',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({title:t.value,description:d.value,text:area.innerText})}).then(()=>${changed ? "this.innerText='Saved'" : goto(home?'/en/home':live)})`;
        html = b('Visual Editor','props.hidden=false') + `<div id="props" hidden><label>Title<input id="t" value="${db.title || ''}"></label>` +
          `<label>Short Description<input id="d" value="${db.description || ''}"></label><label>Path<input value="${home?'home':slug}"></label>${b('OK','props.hidden=true')}</div>` +
          `<div class="editor-ckeditor"><div id="area" contenteditable="true">${db.text || ''}</div></div>` + b(changed?'Save':'Create', save) + b('Close',goto(live));
      } else if (p === history) html = `<div id="root"><history path="${slug}" title="${db.title}" description="${db.description}" :is-published="true" :page-id="7" author-name="editor" :author-id="11" updated-at="${second}"></history></div>` +
        `<div>Created by writer</div><div>Last Edited by editor</div><script>fetch('/graphql',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify([{query:'query($id:Int!){pages{history(id:$id){total}}}'}])})</script>`;
      else return res.writeHead(404).end();
      res.writeHead(status,{'Content-Type':'text/html; charset=utf-8'}).end('<!doctype html>'+html);
    });
    return page;
  }
  return {db,actor, close:()=>Promise.all(db.contexts.map(ctx=>ctx.close()))};
}
test('publish, unlinked phrase search, one improvement and original history in fresh contexts', async () => {
  const f = fixture(); const dir = fs.mkdtempSync('/tmp/wiki-intent-');
  try {
    const journal = installJournal(dir,'install');
    await ui.publish(await f.actor('writer'), journal);
    await ui.improve(await f.actor('editor'), journal);
    const pin = await ui.readHistory(await f.actor('writer'), 'writer','editor');
    assert.match(pin,/^[a-f0-9]{64}$/);
    assert.equal(await ui.readHistory(await f.actor('editor'), 'writer','editor'), pin);
    assert.deepEqual(f.db.writes,['writer','editor']); assert.deepEqual(fs.readdirSync(dir).sort(), ['improve.intent','publish.intent']);
    assert.deepEqual(f.db.audit.filter(([user])=>user==='editor').slice(0,2),[['editor','/'],['editor',live]]);
    await ui.denied(await f.actor('visitor')); await ui.denied(await f.actor('guest'));
    assert.throws(()=>journal('publish')); assert.throws(()=>installJournal(dir,'restore')); assert.throws(()=>journal('delete'));
  } finally { await f.close(); fs.rmSync(dir,{recursive:true,force:true}); }
});
test('missing home is a stop before publish, not a substitute page seed', async () => {
  const f=fixture({emptyHome:true}); try {
    await assert.rejects(ui.publish(await f.actor('writer'), ()=>assert.fail()), /home-not-created/);
    assert.deepEqual(f.db.writes, []); assert.deepEqual(f.db.audit,[['writer','/']]);
  } finally { await f.close(); }
});
test('home gets one separate install intent, neutral text and read-only readback', async () => {
  const f=fixture({emptyHome:true}); const dir=fs.mkdtempSync('/tmp/wiki-home-'); try {
    const a=await f.actor('writer'); await a.goto(origin+'/'); await ui.home(a,installJournal(dir,'install'));
    const reader=await f.actor('reader');await reader.goto(origin+'/');await ui.home(reader,null);
    assert.equal(f.db.audit.filter(([user])=>user==='reader').length,1);assert.deepEqual(f.db.writes,['writer']);assert.deepEqual(fs.readdirSync(dir),['home.intent']);
  } finally {await f.close();fs.rmSync(dir,{recursive:true,force:true});}
});
test('ambiguous discovery never navigates to a guessed result', async () => {
  const f=fixture({ambiguous:true}); f.db.title='a'; try {
    await assert.rejects(ui.discover(await f.actor('editor'), 'amber clipboard'), /ambiguous-search/);
    assert.deepEqual(f.db.audit,[['editor','/']]);
  } finally { await f.close(); }
});
test('denial requires status and absence of protected text, including nonvisible metadata', async () => {
  for (const opts of [{badStatus:true}, {leak:'<meta name="description" content="Retrieve the amber clipboard before starting a shift.">'}]) {
    const f=fixture(opts); try { await assert.rejects(ui.denied(await f.actor('guest')), /known-page-not-denied|protected-content-disclosed/); } finally { await f.close(); }
  }
});
test('stock login icon is not page data; clipboard fragments elsewhere still refuse',()=>{
  const icon='<i aria-hidden="true" class="v-icon mdi mdi-clipboard-account theme--light"></i>';
  ui.noDisclosure(icon);
  for(const leak of ['clipboard', 'amber clipboard', '<meta content="mdi-clipboard-account">',
    '<i title="clipboard" class="mdi-clipboard-account"></i>', '<i class="mdi-clipboard-account clipboard"></i>'])
    assert.throws(()=>ui.noDisclosure(icon+leak),/protected-content-disclosed/);
});
const issuer='https://auth.p0.home.arpa/realms/p0v3', cb=origin+'/login/keycloak/callback';
const authorize = issuer+'/protocol/openid-connect/auth?'+new URLSearchParams({client_id:'wikijs', redirect_uri:cb, response_type:'code',scope:'openid',code_challenge_method:'S256',code_challenge:'a'.repeat(43),state:'syntheticState'});
test('authorization/callback reject downgrade, wrong client, duplicate code and wrong state', () => {
  assert.equal(authorization(authorize),'syntheticState');
  for(const url of [authorize.replace('S256','plain'),authorize.replace('client_id=wikijs','client_id=other'),authorize+'&state=second',authorize.replace('https:','http:')]) assert.throws(()=>authorization(url));
  const back=cb+'?state=syntheticState&code=fake'; returned(back,'syntheticState');
  for(const url of [back+'&code=fake',back+'&iss=https://other.invalid',back.replace('/login/','/other/')]) assert.throws(()=>returned(url,'syntheticState'));
  assert.throws(()=>returned(back,'other'));
});
test('one-time install and fresh recovery sign-ins distinguish OTP, callback, cookie, home and denial (synthetic)', async () => {
  let original;
  for(const [role,phase,mode='normal'] of [['member-a','install'],['member-a','reboot'],['member-a','restore'],['nonmember','install'],
    ['member-a','restore','wrong-action'],['member-a','reboot','rejected'],['member-a','restore','no-jwt'],['member-a','reboot','wrong-home']]) {
    const login=role==='member-a'?'wikieditora':'wikivisitor';
    const id=require('node:crypto').randomUUID(), intents=[], observed=[]; let signed=false, stage=0, enrollPosts=0;
    const first=phase==='install', isMember=role!=='nonmember', mail=login+'@p0.home.arpa';
    const replacement='a'.repeat(64), seed='ABCDEFGHIJKLMNOP';
    const pass=first?'f'.repeat(64):original.password;
    let page, recoveryPosts=0, codes=0, landings=0, callbackSeen, awaitForm, headersBeforeCommit=false;
    const callbackHeaders=new Promise(ok=>{callbackSeen=()=>ok(true);});
    const waitingForForm=new Promise(ok=>{awaitForm=()=>ok(true);});
    const within=p=>Promise.race([p,new Promise(ok=>setTimeout(()=>ok(false),3000))]);
    const ctx=await browser.newContext({ignoreHTTPSErrors:false,extraHTTPHeaders:{'x-test-context':id}});
    const required=x=>issuer+'/login-actions/required-action?client_id=wikijs&execution='+x;
    const authn=issuer+'/login-actions/authenticate?client_id=wikijs';
    const link=issuer+'/login-actions/action-token?client_id=wikijs&key=synthetic';
    const back=cb+'?state=syntheticState&code=synthetic';
    const prompt=`<h1>Email verification</h1><p class="instruction">An email has been sent to your address ${mail}</p>`;
    const form=(id,action,names)=>`<form id="${id}" method="post" action="${action}">${names.map(n=>`<input name="${n}">`).join('')}<button type="submit">Continue</button></form>`;
    handlers.set(id,async(req,res)=>{
      const at='https://'+req.headers.host+req.url;
      const go=url=>res.writeHead(302,{Location:url}).end();
      const html=s=>res.writeHead(200,{'Content-Type':'text/html; charset=utf-8'}).end(s);
      if(at===origin+'/') {
        if(!signed || !isMember)return go(origin+'/login');
        landings++;
        // Callback headers arrive while the final main document cannot yet
        // commit. A header event alone must not admit a session or a home.
        if(!first && !await within(callbackHeaders))return res.writeHead(504).end();
        return html(first?'Welcome':`<label>Search...<input></label><div class="headline">Member handbook</div><div class="contents">${mode==='wrong-home'?'Changed':'Welcome to the member handbook.'}</div>`);
      }
      if(at===origin+'/login') return html(`<a href="/login/keycloak">Member sign-in</a>`);
      if(at===origin+'/login/keycloak') return go(authorize);
      if(at===authorize) return html(form('kc-form-login',authn,['username','password']));
      if(at===issuer+'/fixture-form-ready' && req.method==='GET')return res.writeHead(await within(waitingForForm)?204:504).end();
      if(req.method==='POST') {
        let body=''; for await (const bytes of req) body+=bytes; const q=new URLSearchParams(body);
        if(at===authn && stage===0 && q.get('username')===login && q.get('password')===pass) {
          stage++;
          if(first)return go(required('UPDATE_PASSWORD'));
          // The response document becomes a native OTP form later, with a
          // different history URL. Do not mint a short-lived code in advance.
          const target=mode==='wrong-action'?origin+'/login':authn+'&execution=otp';
          return html(`<div hidden id="later">${form('kc-otp-login-form',target,['otp'])}</div><script>fetch('${issuer}/fixture-form-ready').then(r=>{if(r.ok){history.replaceState(null,'',${JSON.stringify(authn+'&otp=yes')});later.hidden=false}})</script>`);
        }
        if(at===required('UPDATE_PASSWORD') && stage===1 && q.get('password-new')===replacement && q.get('password-confirm')===replacement) {stage++; return go(required('CONFIGURE_TOTP'));}
        if(at===required('CONFIGURE_TOTP')) {
          enrollPosts++;
          if(stage===2 && q.get('totp')==='123456') {
            stage++;
            if(!isMember) return go(required('VERIFY_EMAIL'));
            // Same POST, rendered challenge, delayed browser-history update; no second request.
            return html(prompt+`<script>setTimeout(()=>history.replaceState(null,'',${JSON.stringify(required('VERIFY_EMAIL'))}),120)</script>`);
          }
        }
        if(at===authn+'&execution=otp' && !first && stage===1) {
          recoveryPosts++;
          if(q.get('otp')!=='123456' || mode==='rejected') return html('Sign in required');
          signed=true;
          // Headers and form click finish BEFORE the scripted callback GET.
          return html(`<script>setTimeout(()=>location.assign(${JSON.stringify(back)}),80)</script>`);
        }
      }
      if(req.method==='GET') {
        if(at===required('UPDATE_PASSWORD') && stage===1) return html(form('kc-passwd-update-form',at,['password-new','password-confirm']));
        if(at===required('CONFIGURE_TOTP') && stage===2) return html(form('kc-totp-settings-form',at,['totp'])+`<a id="mode-manual" href="${at}&mode=manual">manual</a>`);
        if(at===required('CONFIGURE_TOTP')+'&mode=manual' && stage===2) return html(form('kc-totp-settings-form',required('CONFIGURE_TOTP'),['totp'])+`<p id="kc-totp-secret-key">${seed}</p>`);
        if(at===required('VERIFY_EMAIL') && stage===3) return html(prompt);
        if(at===link && stage===3 && intents.includes(role+'-redeem')) {stage++; signed=true; return go(back);}
        if(at===back && signed && isMember) {if(mode!=='no-jwt')res.setHeader('Set-Cookie','jwt=synthetic; Secure; Path=/'); return go(origin+'/');}
        if(at===back && signed && !isMember) return res.writeHead(403,{'Content-Type':'text/html'}).end('<span>Handbook membership required</span>');
        if(at===origin+live && signed && !isMember) return res.writeHead(403,{'Content-Type':'text/html'}).end('Unauthorized');
      }
      return res.writeHead(403).end();
    });
    const custody={observe:(r,label)=>{assert.equal(r,role);observed.push(label);if(label==='await-original-otp-form')awaitForm();if(label==='callback-302'){headersBeforeCommit=page.url()!==origin+'/';callbackSeen();}},password:r=>{assert.equal(r,role);return pass;},replacement:()=>replacement,enrollTotp:(r,s)=>{assert.equal(s,seed);return '123456';},
      verificationLink:()=>link,originalTotp:async()=>{codes++;assert.ok(!first && original.seed===seed);assert.ok(await page.locator('#kc-otp-login-form input[name=otp]').isVisible());assert.equal(page.url(),authn+'&otp=yes');return '123456';}};
    try {
      page=await ctx.newPage();page.setDefaultTimeout(3500);page.setDefaultNavigationTimeout(3500);
      const attempt=signIn(page,role,phase,custody,first?action=>intents.push(action):null);
      if(['wrong-action','rejected','no-jwt'].includes(mode)) {
        await assert.rejects(attempt);assert.ok(!observed.includes('member-session'));
        assert.equal(observed.at(-1),{'wrong-action':'await-original-otp-action',rejected:'original-otp-return-2xx','no-jwt':'return-committed'}[mode]);
      } else {
        assert.equal(await attempt,isMember?'wiki-member-session':'wiki-admission-denied');
        if (!isMember) await ui.denied(page);
        if(first && isMember) original={password:replacement,seed};
        if(!first){
          const read=ui.home(page,null,label=>observed.push(label));
          if(mode==='wrong-home')await assert.rejects(read,/wrong-neutral-home/);else await read;
          assert.ok(headersBeforeCommit);assert.equal(landings,1); // no reload or substitution
        }
        assert.deepEqual(observed,[...(first?['otp-before-submit',isMember?'otp-return-2xx':'otp-return-3xx','await-verify-location','await-verify-heading','await-verify-recipient']:
          ['await-original-otp-form','await-original-otp-action','original-otp-form-ready','original-otp-routed','original-otp-return-2xx']),
          ...(isMember?['callback-302','home-response','return-committed','member-session']:['callback-403','return-committed','admission-no-session','admission-message']),
          ...(first?[]:['await-home-search','await-home-title','await-home-body',...(mode==='wrong-home'?[]:['neutral-home-read'])])]);
      }
      assert.deepEqual(intents,first?[role+'-first-use',role+'-redeem']:[]);
      assert.equal(enrollPosts,first?1:0);assert.equal(recoveryPosts,first || mode==='wrong-action'?0:1);assert.equal(codes,recoveryPosts);
    } finally {await ctx.close();handlers.delete(id);}
  }
});
test('phase refuses missing original oracle, reused browser context or restore write journal', async () => {
  const {wikiPhase} = require('../../qualification/runners/guest_wikijs_phase.cjs');
  for (const args of [{phase:'restore'}, {phase:'restore',originalPin:'f'.repeat(64),journal:()=>{}}, {phase:'install',originalPin:'f'.repeat(64),journal:()=>{}}]) {
    await assert.rejects(wikiPhase(args), /wiki-phase-inputs/);
  }
  const f=fixture(); try {
    const page=await f.actor('writer'); await page.context().addCookies([{name:'already',value:'used',url:origin}]);
    await assert.rejects(wikiPhase({phase:'install',withPage:(_role,fn)=>fn(page), journal:()=>{}}),/not-a-fresh-actor/);
    assert.deepEqual(f.db.audit,[]);
  } finally {await f.close();}
});
test('history requires the original writer, a different editor, and an older revision', () => {
  const row={authorName:'writer',authorId:10,versionId:3,versionDate:first,actionType:'initial'};
  for (const change of [{authorName:'editor'}, {authorId:11}, {versionId:0}, {versionDate:second}, {actionType:'edit'}]) {
    assert.throws(()=>ui.historyPin({total:1,trail:[{...row,...change}]},7,'editor',second,'writer','editor',11));
  }
});
