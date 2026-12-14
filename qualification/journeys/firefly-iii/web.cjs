'use strict';
const assert = require('node:assert/strict');
const {randomBytes} = require('node:crypto');
const {launch, credential, issuerStep, origin:endpoint, issuer} = require('../../journey_core/browser.cjs');
const origin = endpoint('firefly');
let stage = 'start';

async function login(browser, role, enrollment, {importer=false}={}) {
  const context = await browser.newContext({serviceWorkers:'block', viewport:{width:1480,height:960}});
  const direct=process.env.PW_FINANCE_MODE==='direct';
  const allowed=[origin,...(direct?[]:[issuer]),...(importer?[endpoint('firefly-importer')]:[])];
  await context.route('**/*', r => allowed.includes(new URL(r.request().url()).origin) ? r.continue() : r.abort());
  const p = await context.newPage(); p.setDefaultTimeout(18000);
  const tour = p.locator('button.shepherd-cancel-icon:visible').first();
  await p.addLocatorHandler(tour, () => tour.click());
  if(direct){
    const id=credential(role,'native');
    await p.goto(origin+'/');await p.waitForURL(u=>u.origin===origin&&u.pathname==='/login');
    const form=p.locator('form').filter({has:p.locator('input[type=password]')});
    await form.locator('input[type=email],input[name=email]').fill(id.user);
    await form.locator('input[type=password]').fill(id.password);
    const [post]=await Promise.all([p.waitForResponse(r=>r.request().method()==='POST'&&r.url()===origin+'/login'),form.locator('[type=submit]').click()]);
    assert([302,303].includes(post.status()));
    await p.waitForURL(u=>u.origin===origin&&u.pathname!=='/login');return p;
  }
  const id = credential(role,'issuer'); let callback, doc, sawIssuer=false;
  const steps=[];
  const route=u=>{if(u.origin===issuer)return 'issuer';if(u.origin!==origin)return u.protocol==='http:'?'non-TLS':'other';return ['/', '/oauth2/start','/oauth2/callback','/new-user','/login'].includes(u.pathname)?u.pathname:'application';};
  p.on('response', r=>{const u=new URL(r.url());if(!r.request().isNavigationRequest())return;
    const loc=r.headers().location;steps.push([route(u),r.status(),loc?route(new URL(loc,u)):null]);if(u.origin!==origin)return;
    if(u.pathname==='/oauth2/callback'){
      // OAuth error codes are public; never include the callback URL, state, code or raw description.
      const reason=u.searchParams.get('error');
      callback=['invalid_scope','access_denied','invalid_request','unauthorized_client'].includes(reason)?`${r.status()} ${reason}`:r.status();
    }else doc=r.status();});
  await p.goto(origin+'/');
  for(let i=0;i<150;i++){
    const u=new URL(p.url());
    if(u.origin===issuer){sawIssuer=true;await issuerStep(p,role,id,enrollment,origin);}
    else if(u.origin===origin && u.pathname==='/oauth2/callback' && callback && String(callback).startsWith('403'))break;
    else if(u.origin===origin && sawIssuer && [302,303].includes(callback) && doc===200 && !u.pathname.startsWith('/oauth2/'))return p;
    await p.waitForTimeout(200);
  }
  throw Error(`login incomplete (issuer=${sawIssuer}, callback=${callback}, document=${doc}, final=${route(new URL(p.url()))}, steps=${JSON.stringify(steps.slice(-8))})`);
}
async function visit(p,path){const r=await p.goto(origin+path);assert.equal(r.status(),200);assert.equal(new URL(p.url()).origin,origin);}

async function onboard(p,starter){
  const field=p.locator('input[name=bank_name]'); await field.waitFor();
  await field.fill(starter); await p.locator('input[name=bank_balance]').fill('0.00');
  await p.locator('select[name=language]').selectOption('en_US'); await p.locator('#store input[type=submit]').click();
  await field.waitFor({state:'hidden'});
}
async function assets(p){
  // The HTML table shell also loads on a broken transport. Observe the stock UI's own request.
  const seen=[];
  const paths=new Set(['/accounts/asset','/login','/new-user','/api/v1/accounts','/api/v1/preferences/lastActivity','/api/v1/preferences/listPageSize','/api/v1/preferences-list/viewRange,anonymous,darkMode,locale,language,convert_to_primary']);
  function observe(r){const u=new URL(r.url());if(u.origin!==origin)return;
    const prefs=u.pathname.match(/^\/api\/v1\/preferences-list\/([a-zA-Z_,]+)$/);
    const subset=prefs&&prefs[1].split(',').every(n=>['viewRange','anonymous','darkMode','locale','language','convert_to_primary'].includes(n));
    if(!paths.has(u.pathname)&&!subset&&r.status()<400)return;
    seen.push([paths.has(u.pathname)||subset?u.pathname:'other',r.status()]);if(seen.length>24)seen.shift();}
  p.on('response',observe);
  try {
    const [list]=await Promise.all([p.waitForResponse(r=>new URL(r.url()).origin===origin && new URL(r.url()).pathname==='/api/v1/accounts' && r.request().method()==='GET'),visit(p,'/accounts/asset')]);
    if(list.status()!==200)throw Error(`asset list HTTP ${list.status()}`);
    const reply=await list.json();assert(Array.isArray(reply.data));return reply.data;
  } catch(e) {
    // Only known route names/status codes: never log Location, query strings or browser errors.
    console.error('asset page responses:',JSON.stringify(seen));throw e;
  } finally {p.off('response',observe);}
}
function accountRow(p,wallet){return p.locator('tr').filter({has:p.getByRole('link',{name:wallet,exact:true})});}
async function balance(p,wallet,amount){
  const records=await assets(p);const row=accountRow(p,wallet);
  try {await row.waitFor();} catch(e){console.error('Asset list witness:',JSON.stringify({count:records.length,matching:records.filter(x=>x.attributes?.name===wallet).length,visibleRows:await p.locator('tr:visible').count()}));throw e;}
  assert.equal((await row.locator('[x-text="account.current_balance"]:visible').innerText()).replace(/\s/g,''),'€'+amount);
  return shownLink(row,wallet,'accounts');
}
async function shownLink(row,label,kind){
  const url=new URL(await row.getByRole('link',{name:label,exact:true}).evaluate(a=>a.href));
  assert.equal(url.origin,origin);assert.match(url.pathname,new RegExp(`^/${kind}/show/[1-9][0-9]*$`));return url.pathname;
}
async function peerDenial(p,path){
  const r=await p.goto(origin+path);assert.equal(p.url(),origin+path);
  assert([403,404].includes(r.status()),'expected an application denial');return r.status();
}
async function createWallet(p,wallet){
  await visit(p,'/accounts/create/asset');
  const form=p.locator('#store');await form.locator('[name=name]').fill(wallet);
  const cur=form.locator('select[name=currency_id]'); const eur=cur.locator('option').filter({hasText:/Euro|EUR/}).first();
  await cur.selectOption(await eur.getAttribute('value'));
  await form.locator('input[name=opening_balance]').fill('100.00');
  await form.locator('[name=opening_balance_date]').fill(new Date().toISOString().slice(0,10));
  stage='submit wallet';
  const [stored]=await Promise.all([p.waitForResponse(r=>new URL(r.url()).pathname==='/accounts/store'&&r.request().method()==='POST'),form.locator('button[type=submit]').click()]);
  assert([302,303].includes(stored.status()));
  const target=new URL(stored.headers().location,origin);assert.equal(target.origin,origin);
  if(target.pathname==='/accounts/create/asset'){
    // Report only field names from a fixed allowlist, never form contents or raw HTML.
    await form.waitFor();const invalid=await form.locator('.is-invalid,[aria-invalid=true],.has-error input,.has-error select').evaluateAll(es=>es.map(e=>e.name).filter(n=>['name','role','account_role','currency_id','opening_balance','opening_balance_date','account_number','iban','account_type'].includes(n)));
    console.error('Wallet form returned to creation:',JSON.stringify(invalid));throw Error('Wallet was not stored');
  }
  stage='opening balance';await balance(p,wallet,'100.00');
}
async function enterExpense(p,wallet,note,merchant){
  await visit(p,'/transactions/create/withdrawal');
  const src=p.locator('#source_0[aria-controls]');await src.waitFor();
  await p.locator('.ac-description:visible').fill(note);await src.fill(wallet);
  const list=await src.getAttribute('aria-controls');assert(/^[a-zA-Z0-9_-]+$/.test(list));
  await p.locator('#'+list).getByText(wallet,{exact:false}).first().click();
  const dest=p.locator('#dest_0');await dest.fill(merchant);await dest.press('Tab');
  await p.locator('[x-model="transaction.amount"]:visible').fill('12.34');
  const submit=p.locator('button.btn-success:visible').filter({hasText:/submit/i});
  const [stored]=await Promise.all([p.waitForResponse(r=>new URL(r.url()).pathname==='/api/v1/transactions'&&r.request().method()==='POST'),submit.click()]);
  if(![200,201].includes(stored.status()))throw Error(`expense submission HTTP ${stored.status()}`);
  await p.waitForURL(u=>u.origin===origin && !u.pathname.startsWith('/transactions/create/'));
}
async function register(p,note,merchant){await visit(p,'/transactions/withdrawal/all');const row=p.locator('tr').filter({has:p.getByRole('link',{name:note,exact:true})});await row.waitFor();const text=await row.innerText();assert(text.includes(merchant));assert(/€\s*12\.34/.test(text));return shownLink(row,note,'transactions');}
async function run(){
  const b=await launch(origin),tag=randomBytes(6).toString('hex'),wallet='Household '+tag,note='Market visit '+tag,merchant='Produce stall '+tag;
  try{
    const ownerState={},peerState={};stage='owner sign-in';const owner=await login(b,'owner',ownerState);
    stage='owner first use';await onboard(owner,'Starter '+tag);
    stage='peer sign-in';const peer=await login(b,'outsider',peerState);const peerWallet='Separate '+tag;
    stage='peer first use';await onboard(peer,peerWallet);
    stage='open wallet';await createWallet(owner,wallet); stage='record expense';await enterExpense(owner,wallet,note,merchant);
    const originalAccount=await balance(owner,wallet,'87.66'),originalExpense=await register(owner,note,merchant);
    await owner.context().close();stage='fresh owner login';
    const controls=process.env.PW_FINANCE_CONTROLS==='1'?require('./sso-controls.cjs'):null;
    const returned=controls?await controls.returning(b,ownerState):null;
    const fresh=returned?returned.p:await login(b,'owner',ownerState);
    stage='read balance';const accountPath=await balance(fresh,wallet,'87.66');stage='read register';const expensePath=await register(fresh,note,merchant);
    await require('../../journey_core/review.cjs')(fresh,origin);
    assert.deepEqual([accountPath,expensePath],[originalAccount,originalExpense]);
    stage='independent administration';await assets(peer);await accountRow(peer,peerWallet).waitFor();assert.equal(await accountRow(peer,wallet).count(),0);
    await visit(peer,'/transactions/withdrawal/all');assert.equal(await peer.getByRole('link',{name:note,exact:true}).count(),0);
    stage='peer wallet link';const peerAccount=await peerDenial(peer,accountPath);
    stage='peer expense link';const peerExpense=await peerDenial(peer,expensePath);
    assert.equal(await balance(fresh,wallet,'87.66'),accountPath);assert.equal(await register(fresh,note,merchant),expensePath);
    let controlEvidence={};
    if(controls){stage='excluded issuer member';const excludedSubject=await controls.exclusion(b);
      stage='finance sign-out';controlEvidence=await controls.finish(fresh,returned.account,accountPath);
      assert.notEqual(controlEvidence.issuerSubject,excludedSubject);controlEvidence.excludedLedger=403;controlEvidence.excludedImporter=403;
    }
    console.log(JSON.stringify({journey:'firefly-household-ledger',...controlEvidence,mode:process.env.PW_FINANCE_MODE||'sso',accountPath,expensePath,wallet,note,currency:'EUR',opening:'100.00',expense:'12.34',balance:'87.66',otherAdministrationHasOwnAccount:true,peerAccount,peerExpense}));
  }finally{await b.close();}
}
module.exports={origin,issuer,login,visit,onboard,assets,balance,peerDenial,createWallet,enterExpense,register,shownLink};
if(require.main===module)run().catch(e=>{console.error('Firefly failed:',stage,e.message.startsWith('login incomplete')||/^(asset list|expense submission) HTTP \d+$/.test(e.message)?e.message:e.name,String(e.stack).match(/(?:web|browser)\.cjs:\d+/)?.[0]||'');process.exitCode=1;});
