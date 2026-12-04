'use strict';
const {chromium} = require('playwright-core');
const {createHmac, randomBytes} = require('node:crypto');
const {execFileSync} = require('node:child_process');
const fs = require('node:fs');
const path = require('node:path');
const assert = require('node:assert/strict');
const site = process.env.PW_SITE;
const files = 'https://files.p0.home.arpa';
const issuer = 'https://auth.p0.home.arpa';
const ntfy = 'https://ntfy.p0.home.arpa';
const chat = 'https://chat.p0.home.arpa';
function hostsFor(origin) {
  if (origin===chat) return ['chat','auth','matrix','matrix-auth','keycloak-auth'].map(h=>h+'.p0.home.arpa');
  assert([files,ntfy].includes(origin));
  return [new URL(origin).host, new URL(issuer).host, 'keycloak-auth.p0.home.arpa'];
}

async function launch(origin=files) {
  const hosts=hostsFor(origin);
  const port = Number(process.env.PW_WEB_PORT);
  assert(Number.isInteger(port) && port > 0 && port < 65536);
  return chromium.launch({executablePath: '/usr/bin/chromium', chromiumSandbox: true,
    args: ['--no-proxy-server', '--disable-quic', '--host-resolver-rules=' + hosts.map(h => `MAP ${h} 127.0.0.1:${port}`).concat('MAP * ~NOTFOUND').join(',')]});
}
function credential(role, kind) {
  assert(['owner','reader','outsider','subscriber','visitor','member-a','member-b','nonmember'].includes(role));
  assert(['native','issuer'].includes(kind));
  const m = /^login=([^\n]+)\ninitial-password=([a-f0-9]{64})\n$/.exec(fs.readFileSync(path.join(site, `${role}-${kind}`),'utf8'));
  if (!m) throw Error('Invalid VM credential');
  return {user:m[1], password:m[2]};
}
function totp(secret) {
  const alphabet = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';
  const chars = secret.toUpperCase().replace(/\s/g,'');
  assert(/^[A-Z2-7]+$/.test(chars));
  const bits = [...chars].map(c=>alphabet.indexOf(c).toString(2).padStart(5,'0')).join('');
  const key = Buffer.from(bits.match(/.{8}/g).map(b=>parseInt(b,2)));
  const counter = Buffer.alloc(8); counter.writeBigUInt64BE(BigInt(Math.floor(Date.now()/30000)));
  const digest = createHmac('sha256',key).update(counter).digest(), offset = digest.at(-1)&15;
  return String((digest.readUInt32BE(offset)&0x7fffffff)%1e6).padStart(6,'0');
}
const pause = ms => new Promise(r=>setTimeout(r,ms));
async function session(browser, role, enrolled, app=files) {
  const hosts=hostsFor(app);
  assert((app===ntfy ? ['subscriber','visitor'] : ['owner','reader','outsider']).includes(role));
  const context = await browser.newContext({acceptDownloads:true, serviceWorkers:'block'});
  // Context routing disables the browser HTTP cache. Only the three real site origins are reachable.
  await context.route('**/*', route => {
    const u = new URL(route.request().url());
    return u.protocol === 'https:' && hosts.includes(u.host) ? route.continue() : route.abort();
  });
  const page = await context.newPage(); page.setDefaultTimeout(12000);
  page.setDefaultNavigationTimeout(45000); // first-use issuer redirects can span several guest services
  await page.goto(app);
  const id = credential(role,'issuer'), native = app===files ? credential(role,'native') : null;
  for (let i = 0; i < 120; i++) {
    const origin = new URL(page.url()).origin;
    const visible = s=>page.locator(s).first().isVisible();
    const submit = ()=>page.locator('form').filter({has:page.locator('input:visible')}).locator('button[type=submit],input[type=submit]').first().click();
    if (origin === issuer) {
      await issuerStep(page,role,id,enrolled,app);
    } else if (origin === ntfy && app === ntfy) {
      if (await page.getByRole('heading',{name:'Private notifications',exact:true}).isVisible()) return {context,page};
    } else if (origin === files && app === files) {
      if (await visible('input[name=login]')) {
        await page.locator('input[name=login]').fill(native.user); await page.locator('input[name=password]').fill(native.password); await submit();
      }
      if (await page.getByRole('heading',{name:/^My Libraries\b/}).isVisible()) return {context,page};
      if (await page.getByRole('heading',{name:'Files',exact:true}).isVisible()) await page.goto(files+'/my-libs/');
    }
    await pause(200);
  }
  throw Error(`Login did not reach application (${role}, ${new URL(page.url()).hostname})`);
}
async function issuerStep(page,role,id,enrolled,app){
      assert.equal(new URL(page.url()).origin,issuer);
      const visible=s=>page.locator(s).first().isVisible();
      const submit=()=>page.locator('form').filter({has:page.locator('input:visible')}).locator('button[type=submit],input[type=submit]').first().click();
      if (await visible('#username')) {
        await page.locator('#username').fill(id.user);
        if (await visible('#password')) await page.locator('#password').fill(enrolled.password || id.password);
        await submit();
      } else if (await visible('#password-new')) {
        enrolled.password = randomBytes(32).toString('base64url')+'Ab1!';
        await page.locator('#password-new').fill(enrolled.password); await page.locator('#password-confirm').fill(enrolled.password); await submit();
      } else if (await visible('#mode-manual')) {
        await page.locator('#mode-manual').click();
      } else if (await visible('#kc-totp-secret-key')) {
        enrolled.secret = await page.locator('#kc-totp-secret-key').innerText();
        enrolled.lastCode = totp(enrolled.secret);
        await page.locator('#totp').fill(enrolled.lastCode);
        if (await visible('#userLabel')) await page.locator('#userLabel').fill('Disposable Chromium');
        await submit();
      } else if (await visible('input[name=otp]')) {
        let code = totp(enrolled.secret);
        while (enrolled.lastCode === code) { await pause(250); code = totp(enrolled.secret); }
        enrolled.lastCode = code;
        await page.locator('input[name=otp]').fill(code); await submit();
      } else if (await page.getByText(/verify your email|email verification/i).first().isVisible()) {
        const link = execFileSync('python3',[path.join(__dirname,'mail.py'),role],{encoding:'utf8',timeout:60000}).trim();
        assert.equal(new URL(link).origin,issuer); await page.goto(link);
      } else if (await page.getByRole('link',{name:/back to application|click here to proceed/i}).first().isVisible()) {
        await page.getByRole('link',{name:/back to application|click here to proceed/i}).first().click();
      } else if (await visible('input[name=firstName]')) {
        await page.locator('input[name=firstName]').fill(app===files?'Files':'Notify'); await page.locator('input[name=lastName]').fill(role); await submit();
      }
}
module.exports = {launch, session, files, ntfy, chat, credential, issuerStep};
