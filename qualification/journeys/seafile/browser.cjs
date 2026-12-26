'use strict';
const supervision=require('../../journey_core/progress.cjs');

// Files UI, including the editor parent. Other apps use journey_core directly.
const assert=require('node:assert/strict');
const browserKit=require('../../journey_core/browser.cjs');
const {files,ntfy,issuer,hostsFor,credential,issuerStep,returningStep}=browserKit;
function fileAddress(role){
  if(process.env.PW_FILES_MODE!=='sso')return credential(role,'native').user;
  assert(['reader','outsider'].includes(role));
  const {fixture,mailbox}=require('../../journey_core/fixtures.cjs');
  return mailbox(fixture('seafile').recipientPrefix+role);
}
function libraryTitle(page){
  return page.getByRole('heading',{name:/^My Libraries\b/}).or(
    page.locator('.cur-view-path .library-list-title').filter({hasText:/^My Libraries$/}));
}
async function openNewLibrary(page){
  const legacy=page.getByRole('heading',{name:'My Libraries'}).getByLabel('Operations');
  const current=page.locator('.cur-view-path .sf-dropdown-combined-toggle').filter({visible:true});
  await legacy.or(current).click();
  await page.getByText('New Library',{exact:true}).click();
}
function directoryMenu(page){
  return page.locator('.path-item[aria-label="More operations"]').or(page.locator('.dir-operation .path-dropdown-item'));
}
async function uploadFiles(page){
  await directoryMenu(page).click();
  const upload=page.getByText(/^(?:Upload Files|Upload)$/).filter({visible:true});
  const [picker]=await Promise.all([page.waitForEvent('filechooser'),upload.click()]);
  return picker;
}
async function downloadFile(page,filename){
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
async function openLibraryShare(page,name){
  const library=page.getByRole('link',{name,exact:true});
  const row=page.getByRole('row').or(page.locator('.repo-list-item')).filter({has:library});
  await row.hover();
  await row.getByLabel('Share',{exact:true}).or(row.locator('.op-icon[id^="share-icon-"]')).click();
  await page.getByText(/^Share (?:to|with) user$/).click();
  await page.locator('#share-to-user-panel').waitFor();
}
async function removeLibraryShare(grant){
  await grant.hover();
  await grant.getByRole('button',{name:'Delete',exact:true}).or(grant.locator('.op-icon[id^="delete-icon-"]')).click();
  await grant.waitFor({state:'detached'});
}
async function newFolder(page){
  await directoryMenu(page).click();
  const entry=page.getByText('New Folder',{exact:true}).filter({visible:true});
  if(!await entry.isVisible())await page.getByText('New',{exact:true}).hover();
  await entry.click();
}
async function noWriteControls(page){
  const menu=directoryMenu(page);
  if(await menu.isVisible()){
    await menu.click();
    assert(!await page.getByText(/^(?:New|New Folder|Upload|Upload Files)$/).filter({visible:true}).count(),
      'read-only reader has writer operations');
    await menu.click();
  }
}
function observeEntry(page,filesSso){
  const status={callback:0,pkce:false,passwordPosts:0,fileNav:0,nativeSubmit:0,clientError:false};
  const staticFailures=new Set();
  if(filesSso)page.on('request',r=>{
    const u=new URL(r.url()),q=u.searchParams;
    if(u.origin!==issuer)return;
    if(u.pathname.endsWith('/openid-connect/auth'))status.pkce||=q.get('client_id')==='seafile-web'&&
      q.get('code_challenge_method')==='S256'&&q.get('redirect_uri')===files+'/oauth/callback/'&&!!q.get('nonce')&&!!q.get('state');
    if(r.method()==='POST'&&u.pathname.includes('/login-actions/')&&new URLSearchParams(r.postData()||'').has('password'))status.passwordPosts++;
  });
  page.on('pageerror',()=>{status.clientError=true;});
  page.on('response',r=>{
    const u=new URL(r.url()),kind=r.request().resourceType();
    if(u.origin!==files)return;
    if(filesSso&&u.pathname==='/oauth/callback/'&&u.searchParams.has('code'))status.callback=r.status();
    if(r.request().isNavigationRequest()){
      status.fileNav=r.status();
      if(u.pathname==='/accounts/login/'&&r.request().method()==='POST')status.nativeSubmit=r.status();
    }else if(['script','stylesheet'].includes(kind)&&r.status()>=400&&staticFailures.size<8)staticFailures.add(`${kind}:${r.status()}`);
  });
  return {status,staticFailures};
}
async function nativeLogin(page,native){
  const url=new URL(page.url()),frame=page.mainFrame();
  assert(url.origin===files&&url.pathname==='/accounts/login/','unexpected Seahub login route');
  const form=page.locator('form#login-form');
  assert(await form.evaluate((el,href)=>el.isConnected&&el.method==='post'&&el.action===href,url.href));
  await form.locator('input[name=login]').fill(native.user);
  await form.locator('input[name=password]').fill(native.password);
  assert.equal(page.url(),url.href);
  const [reply]=await Promise.all([
    page.waitForResponse(r=>r.url()===url.href&&r.request().method()==='POST'&&
      r.request().isNavigationRequest()&&r.request().frame()===frame),
    form.locator('button[type=submit]').click(),
  ]);
  assert([302,303].includes(reply.status()),'native Seahub login refused');
  await page.waitForURL(u=>u.origin===files&&u.pathname!==url.pathname,{waitUntil:'domcontentloaded'});
}
async function session(browser,role,enrolled,app=files,office=false,reuse=null){
  const hosts=hostsFor(app,office);
  assert((app===ntfy?['subscriber','visitor']:['owner','reader','outsider']).includes(role));
  const context=reuse||await browser.newContext({acceptDownloads:true,serviceWorkers:'block'});
  if(!reuse)await context.route('**/*',route=>{
    const u=new URL(route.request().url());
    return u.protocol==='https:'&&hosts.includes(u.host)?route.continue():route.abort();
  });
  const page=await context.newPage();page.setDefaultTimeout(supervision.limit(12000));page.setDefaultNavigationTimeout(supervision.limit(45000));
  const filesSso=app===files&&process.env.PW_FILES_MODE==='sso';
  const {status,staticFailures}=observeEntry(page,filesSso);
  const entry=await page.goto(filesSso?app+'/oauth/login/':app);
  if(!entry||entry.status()>=400)throw Error('application entry refused');
  const returning=filesSso&&enrolled.returning===true;
  const id=returning||app===files&&process.env.PW_FILES_MODE==='direct'?null:credential(role,'issuer');
  const native=app===files&&!filesSso?credential(role,'native'):null;
  const login=page.locator('input[name=login]');let openedLibrary=false,submitted=false;
  for(let i=0;i<supervision.polls(120);i++){
    const origin=new URL(page.url()).origin;
    if(origin===issuer){
      if(returning)await returningStep(page,enrolled.user,enrolled);
      else{assert(id,'native stack entered an issuer');await issuerStep(page,role,id,enrolled,app);}
    }else if(origin===ntfy&&app===ntfy){
      if(await page.getByRole('heading',{name:'Private notifications',exact:true}).isVisible())return {context,page};
    }else if(origin===files&&app===files){
      if(filesSso&&status.callback>=400)throw Error('Seahub callback refused: '+status.callback);
      if(status.fileNav>=400)throw Error('Seahub navigation refused');
      if(await login.first().isVisible()){
        assert(native,'SSO exposed a native password prompt');
        assert(!submitted,'native Seahub login already submitted');submitted=true;
        await nativeLogin(page,native);
        continue;
      }
      if(new URL(page.url()).pathname==='/my-libs/'&&await libraryTitle(page).isVisible()){
        const {pkce,callback,passwordPosts}=status;
        if(filesSso){
          assert(pkce&&[302,303].includes(callback));
          if(returning&&enrolled.singleLogin){
            assert.equal(passwordPosts,reuse?0:1);
            if(!reuse)assert(enrolled.submitted&&enrolled.otpSubmitted);
          }
          if(!returning)enrolled.user=id.user;
          console.error('Seahub OIDC',role,JSON.stringify({pkce,callback,passwordPosts}));
        }
        return {context,page,oidc:filesSso?{pkce,callback,passwordPosts}:null};
      }
      if(!openedLibrary&&new URL(page.url()).pathname!=='/my-libs/'&&!await login.first().isVisible()&&
          ([302,303].includes(status.nativeSubmit)||await page.getByRole('heading',{name:'Files',exact:true}).isVisible())){
        openedLibrary=true;await page.goto(files+'/my-libs/');
      }
    }
    await page.waitForTimeout(200);
  }
  if(app===files)console.error('Seahub entry failed',JSON.stringify({role,...status,atFiles:new URL(page.url()).origin===files,
    loginField:await page.locator('input[name=login]:visible').count(),libraryRoute:new URL(page.url()).pathname==='/my-libs/',staticFailures:[...staticFailures]}));
  throw Error(`Login did not reach application (${role})`);
}
module.exports={...browserKit,nativeLogin,session,openNewLibrary,uploadFiles,downloadFile,openLibraryShare,removeLibraryShare,newFolder,noWriteControls,fileAddress};
