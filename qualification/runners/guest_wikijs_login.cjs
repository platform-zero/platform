'use strict';
// Stock sign-in half of the case. Called only inside an externally isolated,
// TLS-admitted two-origin context. The parent owns credentials, IMAPS and the
// durable installer journal; none of those go in a request URL or evidence.
const {nativeSubmit, parsed, one} = require('./guest_multi_origin.cjs');
const wiki = 'https://wiki.p0.home.arpa', auth = 'https://auth.p0.home.arpa';
const realm = '/realms/p0v3', issuer = auth + realm;
const callback = wiki + '/login/keycloak/callback';
const roster = Object.freeze({'member-a':'wikieditora','member-b':'wikieditorb',nonmember:'wikivisitor'});
function need(ok) { if (!ok) throw Error('wiki-sign-in-refused'); }
function bounded(q,k) { return q.getAll(k).length === 1 && /^[A-Za-z0-9._~-]{1,4096}$/.test(q.get(k)); }
function authorization(raw) {
  const u = parsed(raw), q = u.searchParams;
  need(u.origin + u.pathname === issuer + '/protocol/openid-connect/auth' && one(q,'client_id','wikijs') &&
    one(q,'redirect_uri',callback) && one(q,'response_type','code') && one(q,'scope','openid') &&
    one(q,'code_challenge_method','S256') && q.getAll('code_challenge').length === 1 && /^[A-Za-z0-9_-]{43}$/.test(q.get('code_challenge')) &&
    bounded(q,'state') && [...q.keys()].every(k => ['client_id','redirect_uri','response_type','scope','code_challenge','code_challenge_method','state'].includes(k)));
  return q.get('state');
}
function returned(raw,state) {
  const u=parsed(raw), q=u.searchParams;
  need(u.origin + u.pathname === callback && typeof state==='string' && state && one(q,'state',state) && bounded(q,'code') &&
    (!q.has('iss') || one(q,'iss',issuer)) && (!q.has('session_state') || bounded(q,'session_state')) &&
    [...q.keys()].every(k=>['state','code','iss','session_state'].includes(k)));
}
function actionURL(raw, type, execution) {
  const u=parsed(raw); return u.origin + u.pathname === issuer + '/login-actions/' + type &&
    one(u.searchParams,'client_id','wikijs') && (!execution || one(u.searchParams,'execution',execution));
}
async function signIn(page, role, phase, custody, journal) {
  need(Object.hasOwn(roster,role) && ['install','reboot','restore'].includes(phase));
  const user=roster[role], mail=user+'@p0.home.arpa', first=phase==='install';
  need(!first || typeof journal === 'function');
  need((await page.context().cookies()).length === 0);
  const start=await page.goto(wiki+'/');
  need(start?.status()===200 && page.url()===wiki+'/login');
  await page.getByText('Member sign-in',{exact:true}).click();
  const form=page.locator('#kc-form-login'); await form.waitFor();
  const state=authorization(page.url());
  // Arm one exact form action at a time. Route *all* frame form POSTs and
  // intercept them before a secret leaves the browser; forbid unsolicited POSTs.
  let armed=null, originalAction=null;
  const observe=label=>custody.observe?.(role,label);
  const nav=(r,method)=>r.request().isNavigationRequest() && r.request().frame()===page.mainFrame() && r.request().method()===method;
  const homeURL=url=>[wiki+'/',wiki+'/en/home'].includes(url);
  const forms=async route=>{
    const req=route.request();
    if (req.method()==='GET') return route.fallback();
    if (req.method()!=='POST' || req.url()!==armed || req.frame()!==page.mainFrame()) return route.abort();
    if (originalAction && armed===originalAction) observe('original-otp-routed');
    armed=null; return route.fallback();
  };
  await page.route(auth+'/**',forms);
  const submit=async(sel,type,exec,values,anchor=page.url(),target=null)=>{
    const doc = parsed(anchor);
    need(doc.origin === auth && doc.pathname.startsWith(realm + '/') && one(doc.searchParams,'client_id','wikijs'));
    await nativeSubmit(page,sel,doc.href,url=>actionURL(url,type,exec) && (!target || url===target),values,url=>{need(!armed); armed=url; custody.armForm?.(role,url);});
    need(armed===null);
  };
  try {
    if (first) await journal(role+'-first-use');
    const password=await custody.password(role,phase); need(/^[a-f0-9]{64}$/.test(password));
    await submit('#kc-form-login','authenticate',null,{username:user,password});
    if (first) {
      const seen=new Set();
      for (let i=0;i<2;i++) {
        const next=page.locator('#kc-passwd-update-form:visible, #kc-totp-settings-form:visible'); await next.waitFor();
        const id=await next.getAttribute('id'); need(!seen.has(id)); seen.add(id);
        if (id==='kc-passwd-update-form') {
          const replacement=await custody.replacement(role); need(/^[a-f0-9]{64}$/.test(replacement) && replacement!==password);
          await submit('#'+id,'required-action','UPDATE_PASSWORD',{'password-new':replacement,'password-confirm':replacement});
        } else {
          need(id==='kc-totp-settings-form');
          need(actionURL(page.url(),'required-action','CONFIGURE_TOTP'));
          const manual=page.locator('a#mode-manual');
          const url=new URL(await manual.getAttribute('href'), page.url());
          need(actionURL(url.href,'required-action','CONFIGURE_TOTP') && one(url.searchParams,'mode','manual'));
          await manual.click(); need(page.url()===url.href);
          const seed=(await page.locator('#kc-totp-secret-key').innerText()).replace(/\s+/g,'').toUpperCase();
          need(/^[A-Z2-7]{16,128}$/.test(seed));
          const otp=await custody.enrollTotp(role,seed); need(/^\d{6}$/.test(otp));
          // Observe the SAME submission. No second POST on timeout/error and no
          // URL, form fields, code, message or response bytes enter diagnostics.
          const target=await page.locator('#'+id).evaluate(f=>f.action);
          custody.observe?.(role,'otp-before-submit');
          const [reply]=await Promise.all([page.waitForResponse(r=>r.url()===target && r.request().method()==='POST' &&
            r.request().isNavigationRequest() && r.request().frame()===page.mainFrame()),
            submit('#'+id,'required-action','CONFIGURE_TOTP',{totp:otp})]);
          const kind=Math.floor(reply.status()/100);
          custody.observe?.(role,[2,3,4,5].includes(kind)?'otp-return-'+kind+'xx':'otp-return-other');
        }
      }
      custody.observe?.(role,'await-verify-location');
      // Keycloak may replace the browser-history URL after loading the next
      // action. Waiting is read-only; require exactly the same predicate.
      await page.waitForURL(url=>actionURL(url.href,'required-action','VERIFY_EMAIL'));
      custody.observe?.(role,'await-verify-heading');
      await page.getByRole('heading',{name:'Email verification',exact:true}).waitFor();
      custody.observe?.(role,'await-verify-recipient');
      await page.locator('p.instruction').filter({hasText:'has been sent to your address '+mail}).waitFor();
    }
    let finish;
    if (first) {
      // Arm the response observers only after private mail admission, just
      // before the single redemption. No resend or second navigation.
      const link=await custody.verificationLink(role);
      need(actionURL(link,'action-token') && new URL(link).searchParams.getAll('key').length===1);
      await journal(role+'-redeem'); finish=()=>page.goto(link,{waitUntil:'domcontentloaded'});
    } else {
      const sel='#kc-otp-login-form', form=page.locator(sel);
      observe('await-original-otp-form');
      await form.locator('input[name=otp]').waitFor({state:'visible'});
      observe('await-original-otp-action');
      await page.waitForURL(u=>actionURL(u.href,'authenticate'),{waitUntil:'domcontentloaded'});
      const [anchor,action]=await form.evaluate(f=>{
        const fields=f.querySelectorAll('input[name=otp]');
        if (fields.length!==1 || fields[0].form!==f || fields[0].disabled || fields[0].readOnly ||
            !fields[0].getClientRects().length || f.method!=='post' || !['','_self'].includes(f.target)) return [];
        return [f.ownerDocument.URL,f.action];
      });
      need(anchor && action && actionURL(anchor,'authenticate') && actionURL(action,'authenticate'));
      originalAction=action;
      observe('original-otp-form-ready');
      const otp=await custody.originalTotp(role); need(/^\d{6}$/.test(otp));
      finish=()=>Promise.all([page.waitForResponse(r=>nav(r,'POST') && r.url()===originalAction).then(r=>{
        const kind=Math.floor(r.status()/100);
        observe([2,3,4,5].includes(kind)?'original-otp-return-'+kind+'xx':'original-otp-return-other');
      }), submit(sel,'authenticate',null,{otp},anchor,originalAction)]);
    }
    const member=role!=='nonmember';
    // Response headers, a committed document, the session cookie and rendered
    // content are distinct witnesses. Register before the one-time action.
    const [response]=await Promise.all([
      page.waitForResponse(r=>nav(r,'GET') && r.url().startsWith(callback+'?')).then(r=>{
        returned(r.url(),state);
        observe('callback-'+([302,403,500].includes(r.status())?r.status():'other'));
        need(r.status()===(member?302:403)); return r;
      }),
      member && page.waitForResponse(r=>nav(r,'GET') && homeURL(r.url()) &&
        r.request().redirectedFrom()?.url().startsWith(callback+'?')).then(r=>{need(r.status()===200);observe('home-response');}),
      finish()]);
    await page.waitForURL(u=>member?homeURL(u.href):u.href===response.url(),{waitUntil:'domcontentloaded'});
    observe('return-committed');
    const jwt=(await page.context().cookies(wiki)).filter(c=>c.name==='jwt');
    if (!member) {
      need(!jwt.length);
      custody.observe?.(role,'admission-no-session');
      await page.getByText('Handbook membership required',{exact:true}).waitFor();
      custody.observe?.(role,'admission-message');
      return 'wiki-admission-denied';
    }
    need(homeURL(page.url()) && jwt.length===1);
    observe('member-session');
    return 'wiki-member-session';
  } finally { await page.unroute(auth+'/**',forms); }
}
module.exports = {signIn, authorization, returned};
