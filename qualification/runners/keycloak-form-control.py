"""Run just the adjacent guest driver's form functions on synthetic DOM objects; no Playwright or I/O."""
from pathlib import Path
import runpy
import subprocess

driver = runpy.run_path(str(Path(__file__).with_name('guest_keycloak_browser.py')))['BROWSER_DRIVER']
# Include the production selectors, validators and loginForm, not the module import,
# browser launch, stdin handoff or run(). The only clicks in this control increment counters.
functions = (driver[driver.index('const submit ='):driver.index('// The parent aborts')] +
             driver[driver.index('const only ='):driver.index('async function run()')])
control = r'''
const assert = require('node:assert/strict');
const issuer = 'https://auth.p0.home.arpa/realms/p0v3', realm = new URL(issuer);
const account = issuer + '/account/', oidc = issuer + '/protocol/openid-connect/';
const tab = 'login-tab', client = 'account-console';
const auth = oidc + 'auth?' + new URLSearchParams({client_id:client, response_type:'code',
    redirect_uri:account, code_challenge:'a'.repeat(43), code_challenge_method:'S256'});
const action = (path, execution) => issuer + '/login-actions/' + path + '?' +
    new URLSearchParams({tab_id:tab, execution, client_id:client});
const authenticate = action('authenticate', 'step'), update = action('required-action','UPDATE_PASSWORD');
const enroll = action('required-action','CONFIGURE_TOTP'), manual = enroll + '&mode=manual';
function fixture(url) {
    const s = {doc:auth, link:manual, manualClicks:0, submits:0, seedReads:0};
    const f = {action:url, method:'post', target:'', querySelector:sel => sel === submit ? button : null};
    const button = {form:f, hasAttribute:k => k === s.override};
    const locator = {waitFor:async () => {}, evaluate:(fn,arg) => fn(f,arg), locator:sel => {
        assert.equal(sel,submit); return {first:() => ({click:() => ++s.submits})};
    }};
    return {s, f, page:{goto:url => assert.equal(url,account), waitForURL:pred => assert.ok(pred(new URL(s.doc))),
        url:() => s.doc, locator:sel => {
            if (sel === 'a#mode-manual') return {getAttribute:() => s.link, click:() => {s.manualClicks++; s.doc=s.landing ?? s.link;}};
            if (sel === '#kc-totp-secret-key') return {waitFor:async () => {}, innerText:() => {s.seedReads++; return 'A'.repeat(32);}};
            assert.ok(['#kc-form-login','#kc-otp-login-form','#kc-passwd-update-form','#kc-totp-settings-form'].includes(sel));
            return locator;
        }}};
}
(async () => {
    const {s,f,page} = fixture(update);
    const passwordForm = () => formFor(page,'#kc-passwd-update-form','required-action','UPDATE_PASSWORD',tab);
    await passwordForm();
    f.action = update.replace(client,'other-client');
    await assert.rejects(passwordForm, /browser contract refused/, 'wrong-client required-action form was admitted');
    // Capture the selected tab from the initial stock S256 form, not a command-line client or a new session.
    f.action = authenticate.replace(client,'p0v3-edge');
    await assert.rejects(() => loginForm(page),/browser contract refused/);
    f.action = authenticate;
    const start = await loginForm(page); assert.equal(start.tab,tab);
    await start.click(); assert.equal(s.submits,1);
    const otp = () => formFor(page,'#kc-otp-login-form','authenticate',undefined,start.tab);
    s.doc = authenticate;
    const returning = await otp(); await returning.click(); assert.equal(s.submits,2);
    for (const changed of [authenticate.replace(client,'p0v3-edge'), authenticate.replace('tab_id=login-tab','tab_id='),
             authenticate.replace(tab,'other'), authenticate.replace('client_id=', 'other='),
             authenticate+'&client_id='+client, authenticate+'&tab_id='+tab, authenticate.replace('auth.p0','other.p0')]) {
        f.action = changed; await assert.rejects(otp,/browser contract refused/);
    }
    // Rebinding during an OTP/custody wait and submit overrides must stop before any click.
    f.action = authenticate; const before = await otp();
    for (const attr of ['formaction','formmethod','formtarget']) {
        s.override=attr; await assert.rejects(() => before.click(),/browser contract refused/);
    }
    s.override = null; f.method='get'; await assert.rejects(() => before.click(),/browser contract refused/);
    f.method='post'; f.target='_blank'; await assert.rejects(() => before.click(),/browser contract refused/);
    f.target=''; s.doc=auth; await assert.rejects(() => before.click(),/browser contract refused/);
    s.doc=authenticate; f.action = authenticate.replace(client,'wikijs');
    await assert.rejects(() => before.click(),/browser contract refused/); assert.equal(s.submits,2);
    const enrollManual = () => manualEnrollment(page,start.tab);
    s.doc=enroll; f.action=enroll;
    for (const link of [manual.replace(client,'wikijs'), manual.replace(tab,'other'), manual+'&client_id='+client,
                        manual+'&tab_id='+tab, manual.replace('CONFIGURE_TOTP','UPDATE_PASSWORD'),
                        manual+'&mode=manual', manual.replace('auth.p0','other.p0')]) {
        s.link=link; await assert.rejects(enrollManual,/browser contract refused/);
    }
    assert.equal(s.manualClicks,0); assert.equal(s.seedReads,0);
    s.link=manual; s.landing=manual.replace(tab,'switched');
    await assert.rejects(enrollManual,/browser contract refused/);
    delete s.landing;
    for (const changed of [enroll.replace(client,'p0v3-edge'), enroll.replace(tab,'other')]) {
        f.action=changed; await assert.rejects(enrollManual,/browser contract refused/);
    }
    assert.equal(s.seedReads,0); assert.equal(s.submits,2);
    f.action=enroll; const clicksBefore = s.manualClicks;
    const found = await enrollManual(); assert.equal(found.seed,'A'.repeat(32));
    assert.equal(s.manualClicks,clicksBefore+1); assert.equal(s.seedReads,1);
    await found.bound.click(); assert.equal(s.submits,3);
    console.log('OK: original account form, manual enrollment link/landing/form, returning OTP, pre-submit refusals (offline)');
})();
'''
raise SystemExit(subprocess.run(['/usr/bin/node', '-'], input=functions + control, text=True, timeout=5).returncode)
