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
const home = 'https://home.p0.home.arpa';
function hostsFor(origin, office=false) {
  if (office) { assert.equal(origin,files); return [...hostsFor(files),'office.p0.home.arpa']; }
  if (origin===files&&process.env.PW_FILES_MODE==='direct') return ['files.p0.home.arpa'];
  if (origin===files&&process.env.PW_FILES_MODE==='sso') return ['files.p0.home.arpa','auth.p0.home.arpa'];
  if (origin==='https://donetick-native.p0.home.arpa') return ['donetick-native.p0.home.arpa'];
  if (origin==='https://donetick.p0.home.arpa') return ['donetick','auth','keycloak-auth'].map(h=>h+'.p0.home.arpa');
  if (origin==='https://firefly.p0.home.arpa') return ['firefly','firefly-importer','auth','keycloak-auth'].map(h=>h+'.p0.home.arpa');
  if (origin==='https://erp.p0.home.arpa') return ['erp','auth','keycloak-auth'].map(h=>h+'.p0.home.arpa');
  if (origin==='https://notebooks.p0.home.arpa') return ['notebooks','auth','keycloak-auth'].map(h=>h+'.p0.home.arpa');
  if (origin==='https://qbittorrent.p0.home.arpa') return ['qbittorrent','auth','keycloak-auth'].map(h=>h+'.p0.home.arpa');
  if (origin==='https://grafana.p0.home.arpa') return ['grafana','auth','keycloak-auth'].map(h=>h+'.p0.home.arpa');
  if (origin==='https://alerts.p0.home.arpa') return ['alerts','auth','keycloak-auth'].map(h=>h+'.p0.home.arpa');
  if (origin==='https://decisions.p0.home.arpa') return ['decisions','auth','keycloak-auth'].map(h=>h+'.p0.home.arpa');
  if (origin==='https://prometheus.p0.home.arpa') return ['prometheus','auth','keycloak-auth'].map(h=>h+'.p0.home.arpa');
  if (origin==='https://kopia.p0.home.arpa') return ['kopia','auth','keycloak-auth'].map(h=>h+'.p0.home.arpa');
  if (origin==='https://websearch.p0.home.arpa') return ['websearch','auth','keycloak-auth'].map(h=>h+'.p0.home.arpa');
  if (origin==='https://wiki.p0.home.arpa') return (process.env.PW_WIKI_MODE==='direct'?['wiki']:['wiki','auth','keycloak-auth']).map(h=>h+'.p0.home.arpa');
  if (origin==='https://jellyfin.p0.home.arpa') return process.env.PW_JELLYFIN_MODE==='sso'?['jellyfin.p0.home.arpa','auth.p0.home.arpa']:['jellyfin.p0.home.arpa'];
  if (origin==='https://groupware.p0.home.arpa') return process.env.PW_SOGO_MODE==='sso'?['groupware.p0.home.arpa','auth.p0.home.arpa']:['groupware.p0.home.arpa'];
  if (origin==='https://social.p0.home.arpa') return process.env.PW_SOCIAL_MODE==='sso'?['social.p0.home.arpa','auth.p0.home.arpa']:['social.p0.home.arpa'];
  if (origin==='https://planka.p0.home.arpa') return process.env.PW_BOARD_MODE==='sso'?['planka.p0.home.arpa','auth.p0.home.arpa']:['planka.p0.home.arpa'];
  if (origin==='https://forgejo.p0.home.arpa') return process.env.PW_FORGEJO_MODE==='sso'?['forgejo.p0.home.arpa','auth.p0.home.arpa']:['forgejo.p0.home.arpa'];
  if (origin==='https://home-native.p0.home.arpa') return ['home-native.p0.home.arpa'];
  if (origin===home) return ['home','auth','keycloak-auth'].map(h=>h+'.p0.home.arpa');
  if (origin===chat) return ['chat','auth','matrix','matrix-auth','keycloak-auth'].map(h=>h+'.p0.home.arpa');
  assert([files,ntfy].includes(origin));
  return [new URL(origin).host, new URL(issuer).host, 'keycloak-auth.p0.home.arpa'];
}

async function launch(origin=files, office=false) {
  return launchHosts(hostsFor(origin,office));
}
function launchDoneTickStock(host) {
  assert(/^donetick-native\.(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$/.test(host));
  return launchHosts([host]);
}
async function launchHosts(hosts) {
  const port = Number(process.env.PW_WEB_PORT);
  assert(Number.isInteger(port) && port > 0 && port < 65536);
  return chromium.launch({executablePath: '/usr/bin/chromium', chromiumSandbox: true,
    args: ['--no-proxy-server', '--disable-quic', '--host-resolver-rules=' + hosts.map(h => `MAP ${h} 127.0.0.1:${port}`).concat('MAP * ~NOTFOUND').join(',')]});
}
// Chrome's visible tab can precede the DevTools listener on a cold emulator.
// Retry only the private forwarded connection, never an authentication step.
async function connectPhoneTab(port) {
  assert(Number.isInteger(port) && port > 0 && port < 65536);
  const end = performance.now() + 25000;
  while (performance.now() < end) {
    try {
      return await chromium.connectOverCDP('http://127.0.0.1:' + port,
        {timeout: Math.min(4000, Math.max(1, end - performance.now()))});
    } catch {
      await new Promise(resolve => setTimeout(resolve, 350));
    }
  }
  throw Error('private Custom Tab transport not ready');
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
function fileAddress(role) {
  if (process.env.PW_FILES_MODE === 'sso') {
    assert(['reader','outsider'].includes(role));
    const prefix={original:'files','files-web':'files','files-phone':'phonefiles','office-files':'office'};
    const cast=process.env.PW_CASE_ROSTER??'original';assert(Object.hasOwn(prefix,cast));
    return `${prefix[cast]}${role}@p0.home.arpa`;
  }
  return credential(role,'native').user;
}
function libraryTitle(page) {
  return page.getByRole('heading',{name:/^My Libraries\b/}).or(
    page.locator('.cur-view-path .library-list-title').filter({hasText:/^My Libraries$/}));
}
async function openNewLibrary(page) {
  const legacy=page.getByRole('heading',{name:'My Libraries'}).getByLabel('Operations');
  const current=page.locator('.cur-view-path .sf-dropdown-combined-toggle').filter({visible:true});
  await legacy.or(current).click();
  await page.getByText('New Library',{exact:true}).click();
}
function directoryMenu(page) {
  return page.locator('.path-item[aria-label="More operations"]').or(
    page.locator('.dir-operation .path-dropdown-item'));
}
async function uploadFiles(page) {
  await directoryMenu(page).click();
  const upload=page.getByText(/^(?:Upload Files|Upload)$/).filter({visible:true});
  const [picker]=await Promise.all([page.waitForEvent('filechooser'),upload.click()]);
  return picker;
}
async function downloadFile(page,filename) {
  const file=page.getByRole('link',{name:filename,exact:true});
  const row=page.getByRole('row').or(page.locator('.dirent-virtual-item')).filter({has:file});
  await row.hover();
  const legacy=row.getByLabel('Download',{exact:true});
  const menu=row.locator('.dirent-item-name .op-icon');
  await legacy.or(menu).first().waitFor();
  if(!await legacy.isVisible())await menu.click();
  const command=await legacy.isVisible()?legacy:page.getByText('Download',{exact:true}).filter({visible:true});
  const [result]=await Promise.all([page.waitForEvent('download'),command.click()]);
  assert.equal(result.suggestedFilename(),filename);
  return result;
}
async function openLibraryShare(page,name) {
  const library=page.getByRole('link',{name,exact:true});
  const row=page.getByRole('row').or(page.locator('.repo-list-item')).filter({has:library});
  await row.hover();
  await row.getByLabel('Share',{exact:true}).or(row.locator('.op-icon[id^="share-icon-"]')).click();
  await page.getByText(/^Share (?:to|with) user$/).click();
  await page.locator('#share-to-user-panel').waitFor();
}
async function removeLibraryShare(grant) {
  await grant.hover();
  await grant.getByRole('button',{name:'Delete',exact:true}).or(grant.locator('.op-icon[id^="delete-icon-"]')).click();
  await grant.waitFor({state:'detached'});
}
async function newFolder(page) {
  await directoryMenu(page).click();
  const entry=page.getByText('New Folder',{exact:true}).filter({visible:true});
  if(!await entry.isVisible())await page.getByText('New',{exact:true}).hover();
  await entry.click();
}
async function noWriteControls(page) {
  const menu=directoryMenu(page);
  if(await menu.isVisible()){
    await menu.click();
    assert(!await page.getByText(/^(?:New|New Folder|Upload|Upload Files)$/).filter({visible:true}).count(),
      'read-only reader has writer operations');
    await menu.click();
  }
}
async function session(browser, role, enrolled, app=files, office=false, reuse=null) {
  const hosts=hostsFor(app,office);
  assert((app===ntfy ? ['subscriber','visitor'] : ['owner','reader','outsider']).includes(role));
  const context = reuse || await browser.newContext({acceptDownloads:true, serviceWorkers:'block'});
  // Context routing disables the browser HTTP cache. Only the three real site origins are reachable.
  if(!reuse)await context.route('**/*', route => {
    const u = new URL(route.request().url());
    return u.protocol === 'https:' && hosts.includes(u.host) ? route.continue() : route.abort();
  });
  const page = await context.newPage(); page.setDefaultTimeout(12000);
  page.setDefaultNavigationTimeout(45000); // first-use issuer redirects can span several guest services
  const filesSso=app===files&&process.env.PW_FILES_MODE==='sso';let callback=0,pkce=false,passwordPosts=0;
  if(filesSso){
    page.on('request',r=>{const u=new URL(r.url()),q=u.searchParams;if(u.origin===issuer&&u.pathname.endsWith('/openid-connect/auth'))pkce||=q.get('client_id')==='seafile-web'&&q.get('code_challenge_method')==='S256'&&q.get('redirect_uri')===files+'/oauth/callback/'&&!!q.get('nonce')&&!!q.get('state');
      if(u.origin===issuer&&r.method()==='POST'&&u.pathname.includes('/login-actions/')&&new URLSearchParams(r.postData()||'').has('password'))passwordPosts++;});
    page.on('response',r=>{const u=new URL(r.url());if(u.origin===files&&u.pathname==='/oauth/callback/'&&u.searchParams.has('code'))callback=r.status();});
  }
  // Record only fixed-route response categories; never include a request URL,
  // login form body, or an OAuth redirect in the failure output.
  let fileNav=0,nativeSubmit=0,clientError=false,openedLibrary=false;
  const staticFailures=new Set();
  if(app===files){
    page.on('pageerror',()=>{clientError=true;});
    page.on('response',r=>{
      const u=new URL(r.url()), kind=r.request().resourceType();
      if(u.origin!==files)return;
      if(r.request().isNavigationRequest()){
        fileNav=r.status();if(u.pathname==='/accounts/login/'&&r.request().method()==='POST')nativeSubmit=r.status();
      }else if(['script','stylesheet'].includes(kind)&&r.status()>=400&&staticFailures.size<8){
        staticFailures.add(`${kind}:${r.status()}`);
      }
    });
  }
  await page.goto(filesSso?app+'/oauth/login/':app);
  const id = app===files&&process.env.PW_FILES_MODE==='direct' ? null : credential(role,'issuer');
  const native = app===files&&!filesSso ? credential(role,'native') : null;
  for (let i = 0; i < 120; i++) {
    const origin = new URL(page.url()).origin;
    const visible = s=>page.locator(s).first().isVisible();
    const submit = ()=>page.locator('form').filter({has:page.locator('input:visible')}).locator('button[type=submit],input[type=submit]').first().click();
    if (origin === issuer) {
      assert(id,'native stack entered an issuer');
      await issuerStep(page,role,id,enrolled,app);
    } else if (origin === ntfy && app === ntfy) {
      if (await page.getByRole('heading',{name:'Private notifications',exact:true}).isVisible()) return {context,page};
    } else if (origin === files && app === files) {
      if (filesSso&&callback>=400)throw Error('Seahub callback refused: '+callback);
      if (await visible('input[name=login]')) {
        assert(native,'SSO exposed a native password prompt');await page.locator('input[name=login]').fill(native.user); await page.locator('input[name=password]').fill(native.password); await submit();
      }
      if (new URL(page.url()).pathname==='/my-libs/'&&await libraryTitle(page).isVisible()) {
        if(filesSso){assert(pkce&&[302,303].includes(callback));console.error('Seahub OIDC',role,JSON.stringify({pkce,callback,passwordPosts}));}
        return {context,page,oidc:filesSso?{pkce,callback,passwordPosts}:null};
      }
      if (!openedLibrary && new URL(page.url()).pathname!=='/my-libs/' && !await visible('input[name=login]') &&
          ([302,303].includes(nativeSubmit) || await page.getByRole('heading',{name:'Files',exact:true}).isVisible())) {
        openedLibrary=true;await page.goto(files+'/my-libs/');
      }
    }
    await pause(200);
  }
  if(app===files)console.error('Seahub entry failed',JSON.stringify({role,fileNav,nativeSubmit,callback,
    atFiles:new URL(page.url()).origin===files,loginField:await page.locator('input[name=login]:visible').count(),
    libraryRoute:new URL(page.url()).pathname==='/my-libs/',clientError,staticFailures:[...staticFailures]}));
  throw Error(`Login did not reach application (${role}, ${new URL(page.url()).hostname})`);
}
async function issuerStep(page,role,id,enrolled,app,{androidDom=false}={}){
      assert.equal(new URL(page.url()).origin,issuer);
      const visible=s=>page.locator(s).first().isVisible();
      const click=async ctl=>{
        if(!androidDom)return ctl.click();
        try{await ctl.evaluate(el=>el.click());}
        catch(e){if(!String(e).includes('Execution context was destroyed'))throw e;}
      };
      const submit=()=>click(page.locator('form').filter({has:page.locator('input:visible')}).locator('button[type=submit],input[type=submit]').first());
      if (await visible('#username')) {
        await page.locator('#username').fill(id.user);
        if (await visible('#password')) await page.locator('#password').fill(enrolled.password || id.password);
        await submit();
      } else if (await visible('#password-new')) {
        enrolled.password = randomBytes(32).toString('base64url')+'Ab1!';
        await page.locator('#password-new').fill(enrolled.password); await page.locator('#password-confirm').fill(enrolled.password); await submit();
      } else if (await visible('#mode-manual')) {
        await click(page.locator('#mode-manual'));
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
module.exports = {launch, launchDoneTickStock, connectPhoneTab, session, openNewLibrary, uploadFiles, downloadFile, openLibraryShare,
  removeLibraryShare, newFolder, noWriteControls, files, ntfy, chat, home, credential, fileAddress, issuerStep};
