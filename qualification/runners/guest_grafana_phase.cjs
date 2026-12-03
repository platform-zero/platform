'use strict';
// Internal phase body for the v2 host's pinned Chromium/relay. Not a launcher,
// commissioning API, session importer or independent source of phase receipts.
const fs=require('node:fs'), path=require('node:path');
const {fresh,nativeSubmit,need}=require('./guest_multi_origin.cjs');
const {authn}=require('./guest_searxng.cjs');
// These helpers operate on the actual p0v3-edge form/session, not Seahub.
const {loginScreen,gateway}=require('./guest_seafile_ui.cjs');
const {enrollment}=require('./guest_seafile_identity.cjs');
const C=require('./guest_grafana_contract.cjs'), {gate}=require('./guest_grafana_gate.cjs');
const origins=Object.freeze([C.AUTH,C.EDGE,C.APP]);
function journal(root,phase,scope){need(phase==='install' && ['content','commission'].includes(scope) && path.isAbsolute(root) && fs.realpathSync(root)===root);
  const f=fs.constants,dir=fs.openSync(root,f.O_DIRECTORY|f.O_RDONLY|f.O_NOFOLLOW),st=fs.fstatSync(dir);
  const actions=scope==='content'?['enroll-maintainer','enroll-viewer','api-seed-dashboard']:
    ['create-maintainer','assign-editor','create-viewer'];let n=0;
  try {need(st.uid===process.getuid() && (st.mode & 0o7777)===0o700);
    for(const a of actions)need(!fs.lstatSync(`/proc/self/fd/${dir}/grafana-${a}.intent`,{throwIfNoEntry:false}));
  } catch(e){fs.closeSync(dir);throw e;}
  return {spend(a,binding){need(actions[n]===a && C.hex(binding));const next=n+1;n=-1;
    const fd=fs.openSync(`/proc/self/fd/${dir}/grafana-${a}.intent`,f.O_WRONLY|f.O_EXCL|f.O_CREAT|f.O_NOFOLLOW,0o600);
    try{fs.writeFileSync(fd,`p0-grafana-install-v1\n${a}\n${binding}\n`);fs.fsyncSync(fd);}finally{fs.closeSync(fd);}fs.fsyncSync(dir);n=next;},close(){fs.closeSync(dir);}};
}
async function returned(page,finish){const [response]=await Promise.all([page.waitForResponse(r=>r.url()===C.LOGIN &&
  r.request().isNavigationRequest() && r.frame()===page.mainFrame() && r.request().redirectedFrom()?.url().startsWith(C.CALLBACK+'?')),finish()]);
  const cb=response.request().redirectedFrom(),r=await cb.response();need(response.status()===200 && cb.method()==='GET' &&
    [302,303,307].includes(r.status()) && await r.headerValue('location')===C.LOGIN);await page.waitForURL(C.LOGIN);return cb;}
async function mailReturn(cb,main,setup,link){
  let redemption=cb.redirectedFrom(), target=cb.url();
  const redirect=async(request,destination)=>{
    need(request?.method()==='GET' && request.isNavigationRequest() && request.frame()===main);
    const response=await request.response();
    need([302,303,307].includes(response?.status()) && await response.headerValue('location')===destination);
  };
  // The enrollment gate already restricts this to one same-tab native continuation.
  if(redemption && setup.continuation(redemption.url())){
    await redirect(redemption,target);target=redemption.url();redemption=redemption.redirectedFrom();
  }
  need(redemption?.url()===link && !redemption.redirectedFrom() && setup.redeemed());
  await redirect(redemption,target);
}
async function edge(page,g,actor,grant,setup,expectedPin=null){await loginScreen(page,C.LOGIN);
  const pass=await grant(setup?'temporary-password':'enrolled-password');need(C.hex(pass) &&
    (setup ? expectedPin===null : C.hex(expectedPin) && C.sha(pass)===expectedPin));
  await nativeSubmit(page,'#kc-form-login',page.url(),authn,{username:actor.login,password:pass},g.edgeForm);
  if(!setup){const form=page.locator('#kc-otp-login-form');await form.locator('input[name=otp]').waitFor({state:'visible'});
    const url=await form.evaluate(f=>f.action);need(authn(url));const otp=await grant('original-otp');need(/^\d{6}$/.test(otp));
    await returned(page,()=>nativeSubmit(page,'#kc-otp-login-form',page.url(),u=>u===url && authn(u),{otp},g.edgeForm));
    await gateway(page,g,actor);return C.sha(pass);}
  const seen=new Set();let completed;
  for(let i=0;i<2;i++){
    const form=page.locator('#kc-passwd-update-form:visible, #kc-totp-settings-form:visible');await form.waitFor();
    const id=await form.getAttribute('id'),change=id==='kc-passwd-update-form',exec=change?'UPDATE_PASSWORD':'CONFIGURE_TOTP';
    need(!seen.has(id) && (change || id==='kc-totp-settings-form') && setup.matches(await form.evaluate(f=>f.action),exec));seen.add(id);
    let fields;if(change){const replacement=await grant('change-password');need(C.hex(replacement) && replacement!==pass);
      completed=C.sha(replacement);fields={'password-new':replacement,'password-confirm':replacement};}
    else {await page.locator('#kc-totp-secret-qr-code').waitFor({state:'visible'});const link=page.locator('a#mode-manual');
      const url=new URL(await link.getAttribute('href'),page.url()).href;setup.manual(url);await link.click();need(page.url()===url);
      const seed=(await page.locator('#kc-totp-secret-key:visible').innerText()).replace(/\s+/g,'').toUpperCase();need(/^[A-Z2-7]{16,128}$/.test(seed));
      const otp=await grant('enroll-totp',{seed});need(/^\d{6}$/.test(otp));fields={totp:otp};}
    await nativeSubmit(page,'#'+id,page.url(),url=>setup.matches(url,exec),fields,url=>setup.arm(url,exec));
  }
  await page.waitForURL(u=>setup.matches(u.href,'VERIFY_EMAIL'));await page.getByRole('heading',{name:'Email verification',exact:true}).waitFor();
  const text=await page.locator('p.instruction').allInnerTexts();need(text.some(t=>t.split(/[\s,;]+/).some(w=>w.replace(/\.$/,'')===actor.email)));
  // Host validates the one original message, recipient and subject before releasing the link.
  const link=await grant('redeem-mail');setup.link(link);const cb=await returned(page,()=>page.goto(link,{waitUntil:'domcontentloaded'}));
  await mailReturn(cb,page.mainFrame(),setup,link);
  await gateway(page,g,actor);return completed;
}
async function localJSON(page,p,body=null){need(new URL(page.url()).origin===C.APP);
  return page.evaluate(async({origin,p,body})=>{if(location.origin!==origin || new URL(p,origin).origin!==origin)throw Error();
    const r=await fetch(p,{method:body===null?'GET':'POST',body,redirect:'error',credentials:'same-origin',cache:'no-store',
      headers:body===null?{}:{'Content-Type':'application/json'},signal:AbortSignal.timeout(12000)});
    if(!r.ok || !r.headers.get('content-type')?.includes('application/json'))throw Error();
    const read=r.body.getReader(),decoder=new TextDecoder('utf-8',{fatal:true});let bytes=0,text='';
    for(;;){const {value,done}=await read.read();if(done)break;if((bytes+=value.length)>1048576){await read.cancel();throw Error();}text+=decoder.decode(value,{stream:true});}
    return JSON.parse(text+decoder.decode());},{origin:C.APP,p,body});}
async function profile(page,role,a){await page.goto(C.APP+'/profile',{waitUntil:'domcontentloaded'});
  const field=page.getByRole('textbox',{name:'Username',exact:true});await field.waitFor({state:'visible'});
  need(page.url()===C.APP+'/profile' && await field.inputValue()===a.login);
  C.identity(role,a,await localJSON(page,'/api/user'),await localJSON(page,'/api/user/orgs'));}
async function nativeLogin(page,g,role,a,grant){const r=await page.goto(C.LOGIN,{waitUntil:'domcontentloaded'});need(page.url()===C.LOGIN && r.status()===200);
  const pass=await grant('native-password');need(C.hex(pass) && C.sha(pass)===a.nativePasswordSha256);
  await page.locator('input[name=user]').fill(a.login);await page.locator('input[name=password]').fill(pass);
  g.nativeLogin(pass);const [reply]=await Promise.all([page.waitForResponse(r=>r.url()===C.LOGIN && r.frame()===page.mainFrame() &&
    !r.request().redirectedFrom() && r.request().method()==='POST'),page.getByRole('button',{name:/^(?:log in|sign in)$/i}).click()]);
  need(reply.status()===200);await profile(page,role,a);}
async function panel(page,g,m,history){await page.goto(C.APP+g.view,{waitUntil:'domcontentloaded'});
  await page.getByText(m.title,{exact:true}).first().waitFor({state:'visible'});
  // Never take an unrelated table from a drawer, nav or another panel. These
  // scoped stock panel selectors/accessible names still need a 13.3 DOM witness.
  const panel=page.locator('main [data-panelid="1"], main [data-testid="data-testid Panel container"], '+
    `main [role="region"][aria-label="${C.title}"]`).filter({has:page.getByText(C.title,{exact:true})});
  const table=panel.locator('table:visible, [role=table]:visible, [role=grid]:visible');
  const row=table.getByRole('row').filter({has:page.getByText('prometheus:9090',{exact:true})});await row.waitFor({state:'visible'});
  need(await table.count()===1 && await row.count()===1 && page.url()===C.APP+g.view);
  C.rendered(await table.getByRole('columnheader').allInnerTexts(),await row.locator('td:visible,[role=cell]:visible,[role=gridcell]:visible').allInnerTexts(),history);}
async function denial(page,a){const target=C.APP+'/dashboard/new',r=await page.goto(target,{waitUntil:'domcontentloaded'});
  await page.getByRole('main').getByText(/^(?:access denied|permission denied|you do not have permission to create dashboards?)[.!]?$/i).waitFor({state:'visible'});
  need(page.url()===target && r.status()===200 && !r.request().redirectedFrom() && await page.getByRole('navigation').first().isVisible() && !await page.getByRole('button',{name:/^save dashboard$/i}).count());
  await profile(page,'viewer',a);}
async function grafanaPhase({browser,phase,site,actors,original,originalPin,journalRoot,predecessor,custody}){
  let stage='inputs',log;try{const b=C.input({phase,site,actors,original,originalPin,journalRoot}),first=phase==='install';
    need(typeof custody==='function' && browser.contexts().length===0);const m=C.model(b);
    const at=predecessor.at;C.windowAt(at);need(C.keys(predecessor,['at','value','scrape']) && (first || C.pin(predecessor)===C.pin(original.history)));
    const issuerPins={};const history=predecessor;let id=original?.id,datasourceId=original?.datasourceId,dashboardSha256=original?.dashboardSha256;
    if(first){log=journal(journalRoot,phase,'content');for(const role of C.roles){stage=role+'-first-use';const actor=actors[role],setup=enrollment();
      const g=gate({role,phase,actor,model:m,at,setup});log.spend('enroll-'+role,b);
      issuerPins[role]=await fresh(browser,origins,C.AUTH,g.policy,async page=>{const h=await edge(page,g,actor,(k,v)=>custody(role,k,v),setup);g.done();return h;});}}
    for(const role of C.roles){stage=role+'-identity';const actor=actors[role],grant=(k,v)=>custody(role,k,v),g=gate({role,phase,actor,model:m,at});
      await fresh(browser,origins,C.AUTH,g.policy,async page=>{const h=await edge(page,g,actor,grant,null,(first?issuerPins:original.issuerPins)[role]);
        need(!C.roles.some(r=>actors[r].nativePasswordSha256===h));issuerPins[role]=h;
        await nativeLogin(page,g,role,actor,grant);stage=role+'-history';
        const ds=g.bindDatasource(await localJSON(page,'/api/datasources/uid/p0-prometheus'));
        if(datasourceId)need(ds===datasourceId);else datasourceId=ds;
        const [v,t]=C.queries(at);
        const s=C.sample(at,await localJSON(page,v),await localJSON(page,t));need(C.pin(history)===C.pin(s));
        if(first && role==='maintainer'){stage='api-seed-dashboard';log.spend('api-seed-dashboard',C.pin([b,m,s]));
          const ack=await localJSON(page,'/api/dashboards/db',g.armSave());need(ack.status==='success' && ack.uid===m.uid && C.pos(ack.id) && ack.version===1);id=ack.id;}
        stage=role+'-dashboard';const current=C.stored(role,m,id,await localJSON(page,g.byUid),actors.maintainer.login);
        if(dashboardSha256)need(current===dashboardSha256);else dashboardSha256=current;
        await panel(page,g,m,s);if(role==='viewer'){stage='viewer-refusal';await denial(page,actor);}g.done();});}
    need(issuerPins.viewer!==issuerPins.maintainer);stage='anonymous';const entry=C.APP+C.pathFor(m)+'?'+new URLSearchParams({...C.windowAt(at),timezone:'utc'});
    const g=gate({role:'anonymous',phase,model:m,at,entry});await fresh(browser,origins,C.AUTH,g.policy,async page=>{
      await loginScreen(page,entry);need(!(await page.locator('body').innerText()).includes(m.title));await gateway(page,g,null);g.done();});
    const oracle={binding:b,dashboardOrigin:'editor-api',uid:m.uid,id,datasourceId,dashboardSha256,issuerPins,history};need(browser.contexts().length===0 && (first || C.pin(oracle)===originalPin));
    return oracle; // private v2 host pipe only; never a qualification result
  }catch(_){throw Error('grafana-'+stage);}finally{log?.close();}}
module.exports={origins,grafanaPhase,journal,mailReturn};
