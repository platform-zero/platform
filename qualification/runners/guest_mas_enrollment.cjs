'use strict';
// Only inside the existing case-owned fresh(), pinned private HTTPS/IMAPS and actor
// custody boundary. No dispatcher. This INSTALL operation is non-retryable; later
// phases may read the original account record but must never call this to recover it.
const {parsed, one, nativeSubmit} = require('./guest_multi_origin.cjs');
const masAccount = require('./guest_mas_account.cjs');
const origin = 'https://matrix-auth.p0.home.arpa', auth = 'https://auth.p0.home.arpa';
const issuer = auth+'/realms/p0v3';
const need = ok => { if (!ok) throw Error('MAS first-use refused'); };
function action(raw, type, execution) {
  const u = parsed(raw);
  return u.origin+u.pathname === issuer+'/login-actions/'+type && one(u.searchParams,'client_id','matrix-mas') &&
    (!execution || one(u.searchParams,'execution',execution));
}
// custody is held by the admitted caller, not data from the page. Storage for
// replacement/seed is exclusive before their submission, mail is already armed for
// just this actor/sub and the fixed matrix-mas client (no resend or other mailbox).
async function firstUse(page, phase, role, roster, custody, journalDir, policyPin, clientEntry, elementGate = null) {
  need(phase === 'install' && ['member-a','member-b','nonmember'].includes(role));
  const actor = roster[role]; // immutable output of guest_mas_fixture.actors, not a form-provided user
  need(masAccount.validLogin(actor.login) && actor.email === actor.login+'@p0.home.arpa' &&
    (await page.context().cookies()).length === 0);
  const claim = masAccount.reserveEnrollment(journalDir, phase, role, policyPin);
  const authNav = page.waitForRequest(r=>r.isNavigationRequest() && r.frame() === page.mainFrame() &&
    r.method() === 'GET' && r.url().split('?')[0] === issuer+'/protocol/openid-connect/auth');
  const [request] = await Promise.all([authNav,(async()=>{
    if (clientEntry && role !== 'nonmember') await clientEntry();
    else await page.goto(origin+'/account/');
    if (new URL(page.url()).origin === origin) await page.getByRole('link',{name:'Private Keycloak',exact:true}).click();
  })()]);
  const state = masAccount.upstreamState(request.url());
  if (elementGate) need(elementGate.state() === state);
  let armed = null;
  const forms = async route => {
    const r = route.request();
    if (r.method()==='GET') return route.fallback();
    if (r.method()!=='POST' || r.url()!==armed || !r.isNavigationRequest() || r.frame()!==page.mainFrame()) return route.abort();
    armed=null; return route.fallback();
  };
  await page.route(auth+'/**',forms);
  async function submit(selector, type, execution, values) {
    const doc = parsed(page.url());
    need(doc.origin === auth && (doc.href === request.url() || action(doc.href,type,execution)));
    await nativeSubmit(page, selector, doc.href, url=>action(url,type,execution), values, url=>{
      need(!armed); armed=url;
      if (elementGate) elementGate.arm(url,values,doc.href);
      else custody.armForm?.(url);
    });
    need(!armed);
  }
  try {
    const temporary = await custody.initial(role);
    need(/^[a-f0-9]{64}$/.test(temporary));
    await submit('#kc-form-login','authenticate',null,{username:actor.login,password:temporary});
    const done = new Set();
    for (let step=0;step<2;step++) {
      const form = page.locator('#kc-passwd-update-form:visible, #kc-totp-settings-form:visible');
      await form.waitFor(); const id = await form.getAttribute('id'); need(!done.has(id)); done.add(id);
      if (id === 'kc-passwd-update-form') {
        claim('update-password');
        const next = await custody.replacement(role);
        need(/^[a-f0-9]{64}$/.test(next) && next !== temporary);
        await submit('#'+id,'required-action','UPDATE_PASSWORD',{'password-new':next,'password-confirm':next});
      } else {
        need(id === 'kc-totp-settings-form' && action(page.url(),'required-action','CONFIGURE_TOTP'));
        const manual = page.locator('a#mode-manual');
        const to = new URL(await manual.getAttribute('href'),page.url());
        need(action(to.href,'required-action','CONFIGURE_TOTP') && one(to.searchParams,'mode','manual'));
        await manual.click(); need(page.url()===to.href);
        const seed = (await page.locator('#kc-totp-secret-key').innerText()).replace(/\s/g,'').toUpperCase();
        need(/^[A-Z2-7]{16,128}$/.test(seed));
        claim('configure-totp');
        const otp = await custody.enrollSha256(role,seed); need(/^\d{6}$/.test(otp));
        await submit('#'+id,'required-action','CONFIGURE_TOTP',{totp:otp});
      }
    }
    await page.waitForURL(u=>action(u.href,'required-action','VERIFY_EMAIL'));
    await page.getByRole('heading',{name:'Email verification',exact:true}).waitFor();
    await page.locator('p.instruction').filter({hasText:'has been sent to your address '+actor.email}).waitFor();
    claim('redeem-mail');
    const link = await custody.originalVerificationLink(role);
    need(action(link,'action-token') && new URL(link).searchParams.getAll('key').length === 1);
    if (elementGate) elementGate.mail(link);
    await masAccount.observeReturn(page,state,()=>page.goto(link,{waitUntil:'domcontentloaded'}),link);
    if (!elementGate && role === 'nonmember') return await masAccount.denialPage(page);
    if (clientEntry) return; // Caller finishes the originating stock chat PKCE redirect, then reads MAS.
    // No generic Continue/Allow click, terms acceptance or second authorization. An
    // unexpected confirmation or other account stops the case rather than guessing.
    await page.waitForURL(u=>u.origin === origin && u.pathname.startsWith('/account/'));
    await page.getByText('@'+actor.login+':matrix.p0.home.arpa',{exact:true}).waitFor({state:'visible'});
  } finally { await page.unroute(auth+'/**',forms); }
}
const elementRoster = Object.freeze({'member-a':'chalkcreator','member-b':'chalkmember','nonmember':'chalkvisitor'});
async function elementFirstUse(page, role, roster, custody, journalDir, policyPin, gate) {
  // Element enrolls all three in MAS. A later stock chat login has to prove
  // the actual Matrix identity and room denial; this is never that evidence.
  try {
    need(Object.hasOwn(elementRoster,role) && Object.keys(roster).length === 3 &&
         Object.entries(elementRoster).every(([r,login])=>roster[r]?.login===login &&
           roster[r]?.email===login+'@p0.home.arpa') &&
         ['arm','mail','state'].every(k=>typeof gate?.[k]==='function'));
    return await firstUse(page,'install',role,roster,custody,journalDir,policyPin,undefined,gate);
  } catch (_) { throw Error('Element issuer enrollment incomplete; no replay'); }
}
module.exports = {action, elementFirstUse, firstUse: async (...args) => {
  // Playwright exceptions may contain protected action URLs or form values.
  try { need(args.length<=7); return await firstUse(...args); } catch (_) { throw Error('MAS first-use incomplete; no replay'); }
}};
