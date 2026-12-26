'use strict';
const supervision=require('../../journey_core/progress.cjs');

const assert = require('node:assert/strict');
const {randomBytes} = require('node:crypto');
const {launch, launchDoneTickStock, credential} = require('../../journey_core/browser.cjs');
const {login} = require('../../journey_core/gateway.cjs');
const {markClient} = require('../../full_stack/client-stage.cjs');
const steps = require('../../full_stack/failure-steps.json').donetick;
const {origin}=require('../../journey_core/routes.cjs');
const {fixture}=require('../../journey_core/fixtures.cjs');
const {readTask,nextAssignment,verifyAssignment,completionDigest}=require('./readback.cjs');
// The object must appear absent. A gateway or role-level 403 is not this witness.
// The optional timezone prompt can vanish while Playwright checks actionability.
// Cancel only that click, and only on observed disappearance; never re-click.
async function dismissPrompt(later,timeout){
  if(!await later.isVisible())return false;
  const action=new AbortController(), observation=new AbortController();
  const hidden=Symbol('hidden'), done=Symbol('done');
  const watch=later.waitFor({state:'hidden',timeout,signal:observation.signal}).then(
    ()=>action.abort(hidden),error=>{if(error.cause!==done)action.abort(error);});
  try {await later.click({timeout,signal:action.signal});}
  catch(error){
    if(error.name!=='AbortError'||error.cause!==hidden)throw error;
    if(await later.isVisible())throw error;
  } finally {observation.abort(done);await watch;}
  return true;
}
function pendingCompletion(before,row){
  assert.equal(row.id,before.id);assert.equal(row.name,before.name);
  assert.equal(row.assignedTo,before.assignedTo);assert.equal(row.frequencyType,'daily');
  const expected=nextAssignment(before);
  if(row.nextDueDate===before.nextDueDate)return true;
  verifyAssignment(row,expected);return false;
}
function visitorStatus(response){
  const status=response.status();
  assert.equal(status,404);
  return status;
}
function journey({site,direct=false,sso=null,stockHost=null,actors=fixture('donetick'),grant=null}) {
assert(!(sso && direct));
if(grant)assert(sso&&!direct&&!stockHost&&actors.owner==='tasklead'&&actors.assignee==='taskdoer');
assert.match(actors.assignee,/^[a-z0-9-]+$/);assert.match(actors.owner,/^[a-z0-9-]+$/);
const assigneeLabel=new RegExp(`^${actors.assignee}$`,'i');
const api = '/api/v1';
const btn = (p,name) => p.getByRole('button',{name,exact:true});
let stage = 'launch';
function at(label) {
  stage=label;
  if (!sso || process.env.PW_FULL_FAILURE_STEP!=='donetick') return;
  const step=steps.find(([name])=>name===label);
  if(step) markClient('donetick',step[1]);
}
const reply = (p,method,path) => p.waitForResponse(r=>{const u=new URL(r.url());return u.origin===site && [].concat(path).some(v=>u.pathname===api+v) && r.request().method()===method;});
async function observe(p,method,path,action) {
  const [r]=await Promise.all([reply(p,method,path),action()]);
  if(!r.ok()) throw new Error(`response-${r.status()}`);
  return r;
}
async function actor(browser,role){
  at(`${role} entrance`);
  if (sso) return sso.actor(browser,role,at,grant);
  let p;
  if (direct) {
    const ctx=await browser.newContext({serviceWorkers:'block',viewport:{width:1500,height:960}});
    await ctx.route('**/*', r=>new URL(r.request().url()).origin===site ? r.continue() : r.abort());
    p=await ctx.newPage(); await p.goto(site+'/login');
    assert.equal(new URL(p.url()).origin,site);
  } else p=await login(browser,site+'/login',role);
  stage=`${role} application login`; const id=credential(role,'native');
  await p.locator('input[name=username]').fill(id.user);
  await p.locator('input[type=password]').fill(id.password);
  await observe(p,'POST','/auth/login',()=>p.locator('form button[type=submit]').click());
  await p.waitForURL(u=>u.origin===site && !u.pathname.startsWith('/login'));
  return p;
}
async function setupCircle(owner,reader){
  at('owner circle invite'); await owner.goto(site+'/settings/circle');
  await owner.context().grantPermissions(['clipboard-read','clipboard-write'],{origin:site});
  await btn(owner,/copy code/i).click();
  const code=await owner.evaluate(()=>navigator.clipboard.readText());
  if(!/^[A-Za-z0-9_-]{16}$/.test(code))throw Error('invalid invite');
  const loadErrors=new Set(),responses=new Set();
  const failedPage=e=>loadErrors.add(e.name);
  const failedResponse=r=>{const u=new URL(r.url());if(u.origin===site&&r.status()>=400){
    const surface=u.pathname.startsWith(api+'/')?'api':u.pathname.startsWith('/assets/')?'asset':u.pathname.startsWith('/locales/')?'locale':'page';
    responses.add(surface+'-'+r.status());
  }};
  reader.on('pageerror',failedPage);reader.on('response',failedResponse);
  at('assignee opens invitation'); const invitePage=await reader.goto(site+'/circle/join?code='+encodeURIComponent(code));
  at('assignee waits for join control');
  const join=btn(reader,/send join request/i);
  try {
    const later=timezoneLater(reader);
    await join.or(later).first().waitFor({timeout:supervision.limit(25000)});
    await dismissTimezone(reader);
    await join.waitFor({timeout:supervision.limit(25000)});
  } catch(e) {
    const u=new URL(reader.url());
    console.error('DoneTick invite controls',JSON.stringify({joinRoute:u.origin===site&&u.pathname==='/circle/join',
      signIn:await btn(reader,/^sign in$/i).isVisible(),cancel:await btn(reader,/^cancel$/i).isVisible(),
      request:await join.isVisible(),missingInvite:await reader.getByText(/incomplete invite/i).isVisible(),
      pageStatus:invitePage?.status(),html:(invitePage?.headers()['content-type']||'').startsWith('text/html'),
      busy:await reader.getByRole('progressbar').first().isVisible(),
      asking:await reader.getByText(/sending your request/i).first().isVisible(),
      invited:await reader.getByText(/you're invited to join a circle/i).first().isVisible(),
      applicationRoot:await reader.locator('#root').count(),
      bodyCharacters:(await reader.locator('body').innerText()).length,
      joinText:await reader.getByText('Send join request',{exact:true}).isVisible(),
      visibleDialogs:await reader.getByRole('dialog').count(),
      dialogControls:await reader.getByRole('dialog').getByRole('button').evaluateAll(es=>es.map(e=>{
        const text=e.textContent.trim();
        return /^(close|cancel|skip|ok|got it|continue|dismiss|join|join a circle|save|not now|maybe later|enable|allow|update|remind me later|accept|agree)$/i.test(text)?text:'other';
      })),
      notice:(await reader.locator('body').innerText()).match(/What's New|Privacy Policy|Terms of Service|Donetick is updated|Welcome to Donetick|Your workspace is ready|You're all set|Join a circle|Bring your squad in|Your request has been sent|Enable notifications|Join an existing circle|Set your timezone|Got it|Continue|Skip|Close dialog/gi)||[],
      loadErrors:[...loadErrors],failedResponses:[...responses]}));
    throw e;
  } finally { reader.off('pageerror',failedPage);reader.off('response',failedResponse); }
  at('assignee sends join request');
  await observe(reader,'POST','/circles/join',async()=>{await dismissTimezone(reader);await join.click();});
  at('open membership approval');await owner.reload();
  await owner.getByText(actors.assignee).first().waitFor();await dismissTimezone(owner);
  await btn(owner,/^accept$/i).click();
  const accept=btn(owner.getByRole('dialog'),/^accept$/i);
  await accept.waitFor();
  await observe(owner,'PUT','/circles/members/requests/accept',()=>accept.click());
}
function timezoneLater(p){return btn(p.getByRole('dialog').filter({hasText:/A new timezone\?|Let[’']s get your time right/}),'Not now');}
async function dismissTimezone(p){
  return dismissPrompt(timezoneLater(p),supervision.limit(5000));
}
async function next(p){
  const b=btn(p,/^next$/i);await dismissTimezone(p);
  if(await b.isVisible())await b.click();
}
async function readerProfile(reader){
  // Let the stock client attach its own app credentials, rather than issuing
  // an unauthenticated fetch or reading its token store.
  const response=await observe(reader,'GET','/users/profile',()=>reader.goto(site+'/settings/circle'));
  const {id,username,displayName}=(await response.json()).res;
  assert(Number.isSafeInteger(id)&&id>0&&username===actors.assignee);
  assert(typeof displayName==='string'&&displayName.length>0&&displayName.length<=100);
  return {id,displayName};
}
async function assign(owner,reader,title='Water basil '+randomBytes(5).toString('hex')){
  at('task name');
  await owner.goto(site+'/chores/create');
  await owner.getByPlaceholder('What needs to be done?').fill(title); await next(owner);
  at('daily schedule');
  const scheduleType=owner.getByRole('combobox',{name:/^(Schedule type|One-time task)$/i})
    .or(owner.locator('button[role=combobox][aria-label="Schedule type"]:visible'))
    .or(owner.locator('button[role=combobox]:visible').filter({hasText:/One-time task|Schedule type/i})).first();
  // The current editor uses a toggle group, rather than the old schedule select.
  const repeating=owner.locator('[aria-label="Schedule type"] button[value="repeat"]').or(owner.getByText(/^Repeating task$/i));
  const later=timezoneLater(owner), picker=btn(owner,'Repeat');
  try {
    await scheduleType.or(repeating).or(picker).or(later).first().waitFor();
    if(await dismissTimezone(owner))await next(owner);
    await scheduleType.or(repeating).or(picker).first().waitFor();
  } catch(e) {
    const controls=await owner.locator('button,[role=button],input[type=radio],[role=radio],[role=combobox]').evaluateAll(es=>es.filter(e=>e.getClientRects().length).map(e=>{
      const label=(e.getAttribute('aria-label')||e.textContent||'').trim();
      const text=/^(schedule type|one.time task|repeating(?: task)?|repeat|daily|every day|next|assign to|review task|expand|more options|advanced|not now|schedule|recurring)$/i.test(label)?label:'other';
      const val=e.getAttribute('value');
      return [e.tagName,e.getAttribute('role'),text,/^(once|repeat|one_time|recurring|daily|no_repeat)$/.test(val)?val:null,e.getAttribute('aria-expanded')];
    }));
    const scheduleControls=await owner.locator('button[role=combobox]').evaluateAll(es=>es.map(e=>{
      const r=e.getBoundingClientRect(), css=getComputedStyle(e);
      return {label:e.getAttribute('aria-label')==='Schedule type',text:/Schedule type|One-time task/i.test(e.textContent),
        labelled:!!e.getAttribute('aria-labelledby'),hidden:!!e.closest('[aria-hidden=true]'),width:r.width,height:r.height,display:css.display,visibility:css.visibility};
    }));
    console.error('DoneTick editor controls',JSON.stringify({controls:controls.slice(0,35),scheduleControls,dialogs:await owner.getByRole('dialog').count(),timezone:await later.isVisible()}));
    throw e;
  }
  if(await repeating.first().isVisible()) await repeating.first().click();
  else if(await picker.isVisible()) {
    await picker.click();
    const daily=owner.getByText(/^(Daily|Every day)$/i).first();await daily.click();
    await btn(owner,'Apply').click();
  } else {await scheduleType.click();await owner.getByRole('option',{name:/repeating task/i}).click();}
  const date=await owner.evaluate(()=>new Date().toLocaleDateString('sv-SE'));
  await owner.locator('input[type=date]').first().fill(date); await next(owner);
  at('choose assignee');
  const assignee=owner.getByRole('checkbox',{name:assigneeLabel}), single=owner.getByRole('radio',{name:'One person',exact:true});
  const select=owner.getByPlaceholder('Select who is assigned');
  await dismissTimezone(owner);
  await assignee.or(single).or(select).first().waitFor();
  if(await select.isVisible() || await single.isVisible()) {
    if(!await select.isVisible()) {await single.focus();await single.press('Space');}
    await select.click();
    // Joy's option also contains an avatar initial in its accessible name.
    const escaped=reader.displayName.replace(/[.*+?^${}()|[\]\\]/g,'\\$&');
    const target=owner.getByRole('option',{name:new RegExp(escaped+'$')});
    if(!await target.isVisible()) await select.fill(reader.displayName);
    try {await target.click();}
    catch(e) {
      console.error('DoneTick assignee controls',JSON.stringify({picker:await select.isVisible(),
        options:await owner.getByRole('option').count(),target:await target.count(),
        listbox:await owner.getByRole('listbox').count(),timezone:await timezoneLater(owner).isVisible()}));
      throw e;
    }
  } else {
    await assignee.check();
    const own=owner.getByRole('checkbox',{name:new RegExp(actors.email?`^${actors.owner}$`:actors.owner,'i')}); if(await own.isChecked())await own.uncheck();
  }
  await next(owner);
  at('create recurring chore');
  const submit=btn(owner,/^(create|save)( task)?$/i);
  const transport={request:false,response:null,failure:false};
  const create=req=>{const url=new URL(req.url());return url.origin===site&&req.method()==='POST'&&url.pathname===api+'/chores/';};
  const sent=req=>{if(create(req))transport.request=true;};
  const failed=req=>{if(create(req))transport.failure=true;};
  const returned=res=>{if(create(res.request()))transport.response=res.status();};
  owner.on('request',sent);owner.on('requestfailed',failed);owner.on('response',returned);
  let r;
  try {
    // A late timezone dialog can mask the review screen. Dismiss only this
    // reviewed optional prompt; never click Create a second time.
    await dismissTimezone(owner);
    r=await observe(owner,'POST','/chores/',()=>submit.click());
  } catch(e) {
    console.error('DoneTick create witness',JSON.stringify({...transport,button:await submit.isVisible(),
      next:await btn(owner,/^next$/i).isVisible(),timezone:await timezoneLater(owner).isVisible(),
      review:await btn(owner,/^review( task)?$/i).first().isVisible(),
      editor:new URL(owner.url()).pathname==='/chores/create',
      dialogs:await owner.getByRole('dialog').count(),validation:await owner.locator('[aria-invalid=true]:visible').count()}));
    throw e;
  } finally { owner.off('request',sent);owner.off('requestfailed',failed);owner.off('response',returned); }
  const id=(await r.json()).res; assert(Number.isSafeInteger(id)&&id>0);
  return {id,title,date};
}
const detail=(page,task)=>readTask(page,site,task);
async function assignment(b,createDaily=null,flow=null){
  const owner=await actor(b,'owner'),reader=await actor(b,'reader');
  async function membership(){
    await setupCircle(owner,reader);
    at('verify commissioned assignee profile');return readerProfile(reader);
  }
  const member=flow?await flow.once(1,membership):await membership();
  if(flow)supervision.verified('membership');
  async function create(){
    at('create recurring chore');
    const task=createDaily?await createDaily(member.id):await assign(owner,member);
    at('assignee reads assignment');const before=await detail(reader,task);
    assert.equal(before.frequencyType,'daily');assert.equal(before.assignedTo,member.id);
    return {owner,reader,task,before};
  }
  const result=flow?await flow.once(2,create):await create();
  if(flow)supervision.verified('assignment');
  return result;
}
async function completeOnce(reader,task){
  at('assignee completion');await observe(reader,'POST','/chores/'+task.id+'/do',()=>btn(reader,/mark as done/i).click());
}
async function prepareReadback(b){
  const {owner,reader,task,before}=await assignment(b);
  const expected=nextAssignment(before);
  await completeOnce(reader,task);return {page:owner,task,expected};
}
async function web(phone=false,native=null,createDaily=null){
  if(native)assert(direct&&!phone&&!stockHost&&!sso&&typeof native==='function');
  if(createDaily)assert(native&&typeof createDaily==='function');
  at('launch');
  const b=await (stockHost ? launchDoneTickStock(stockHost) : launch(site));
  try{
    const flow=supervision.active&&sso&&!phone&&!native&&!stockHost&&!createDaily
      ?supervision.namedProcedure('donetick.complete-task'):null;
    const {owner,reader,task,before}=await assignment(b,createDaily,flow);
    if (native) {
      await reader.context().close();
      const h=await observe(owner,'GET','/chores/'+task.id+'/history',()=>owner.goto(site+'/chores/'+task.id+'/history'));
      assert.deepEqual((await h.json()).res,[]);
      at('independent native completion');await native(task,before);
    } else if (phone) {
      // Reader's web session has finished its setup. No browser completes the task in this branch.
      await reader.context().close(); stage='owner checks empty history';
      const h=await observe(owner,'GET','/chores/'+task.id+'/history',()=>owner.goto(site+'/chores/'+task.id+'/history'));
      assert.deepEqual((await h.json()).res, []);
      stage='await phone action';
      const input=require('node:readline').createInterface({input:process.stdin});
      try {
        console.log(JSON.stringify({assigned:task.title}));
        const {value}=await input[Symbol.asyncIterator]().next(); assert.equal(value,'phone-tapped-done');
      } finally { input.close(); }
    } else if(flow){
      await flow.once(3,()=>completeOnce(reader,task));
    } else {
      await completeOnce(reader,task);
    }
    at('owner reads next date');
    const afterRead=()=>detail(owner,task);
    let after=flow?await flow.read(4,afterRead,row=>pendingCompletion(before,row),
      ()=>owner.waitForTimeout(1000)):await afterRead();
    // A phone tap can return before its write reaches the guest. Retry only the read.
    if(phone) for(let i=0;i<supervision.polls(12) && after.nextDueDate===before.nextDueDate;i++) {
      await owner.waitForTimeout(1000); after=await detail(owner,task);
    }
    verifyAssignment(after,nextAssignment(before));
    if(flow){flow.finish();supervision.verified('completion');}
    if(phone){
      stage='owner sees the new due date'; const date=await owner.evaluate(value=>new Date(value).toLocaleDateString('en-US',
        {year:'numeric',month:'2-digit',day:'2-digit'}),after.nextDueDate);
      await owner.getByText(new RegExp('^Due '+date+'\\b')).first().waitFor();
    }
    const edit=btn(owner,/^edit$/i);
    if(native){
      at('owner opens assigned task editor');
      try{
        await edit.or(timezoneLater(owner)).first().waitFor();
        await dismissTimezone(owner);await edit.click();
      }catch(error){
        console.error('DoneTick owner controls',JSON.stringify({edit:await edit.count(),visible:await edit.isVisible(),
          history:await btn(owner,/^history$/i).count(),timezone:await timezoneLater(owner).isVisible(),
          dialogs:await owner.getByRole('dialog').count(),online:await owner.evaluate(()=>navigator.onLine),
          sameCreator:before.createdBy===after.createdBy,creatorIsMember:after.createdBy===before.assignedTo}));
        throw error;
      }
    }else await edit.click();
    const editURL=new URL(owner.url()), path='/chores/'+task.id;
    assert.equal(editURL.origin,site); assert.equal(editURL.pathname,path+'/edit');
    const nameField=owner.getByPlaceholder('What needs to be done?'); await nameField.waitFor();
    assert.equal(await nameField.inputValue(),task.title);
    at('attributed history'); const h=await observe(owner,'GET','/chores/'+task.id+'/history',()=>owner.goto(site+'/chores/'+task.id+'/history'));
    const rows=(await h.json()).res; assert.equal(rows.length,1);assert.equal(rows[0].completedBy,before.assignedTo);
    await owner.getByText(new RegExp(actors.assignee,'i')).first().waitFor();
    await require('../../journey_core/review.cjs')(owner,site);
    const visitor=await actor(b,'outsider');
    await visitor.goto(site+'/settings/circle'); await btn(visitor,/copy code/i).waitFor();
    at('visitor refused at exact chore');const [denial]=await Promise.all([reply(visitor,'GET',[path+'/details',path]),visitor.goto(site+path)]);
    const denied=visitorStatus(denial);
    assert.equal(await visitor.getByText(task.title,{exact:true}).count(),0);
    const [editDenial]=await Promise.all([
      reply(visitor,'GET',path),visitor.goto(editURL.href)]);
    const editFormDenied=visitorStatus(editDenial);
    await visitor.getByText('Task not available',{exact:true}).first().waitFor();
    assert.equal(await visitor.getByPlaceholder('What needs to be done?').count(),0);
    at('owner reads next date'); const unchanged=await detail(owner,task);
    assert.equal(unchanged.nextDueDate,after.nextDueDate); assert.equal(unchanged.assignedTo,before.assignedTo);
    at('session boundaries'); const session=sso ? await sso.finish(owner) : {};
    if((grant||process.env.PW_CA_FRESH==='1')&&!native&&!phone&&!stockHost){
      // Bind the owner's independent history to the same database witness as
      // native Workplace. The subsequent restricted reads discard PW_SITE.
      const pin=completionDigest(task,before,after,rows[0],actors.assignee);
      require('node:fs').writeFileSync(require('node:path').join(process.env.PW_SITE,'donetick.sha256'),pin,
        {flag:'wx',mode:0o600,flush:true});
    }
    if(process.env.PW_CA_FRESH==='1'&&direct&&!native&&!phone&&!stockHost){
      // Use the completed task, not a second setup or a second write. Each
      // restricted reader gets its own context from the original app state.
      await require('../../journey_core/worker.cjs').directAssignment(b,{page:owner,task,expected:nextAssignment(before)});
    }
    console.log(JSON.stringify({...session,journey:native?'donetick-native-to-web':phone?'donetick-phone-to-web':direct?'donetick-direct-web':sso?'donetick-sso-web':'donetick-web',role:actors.assignee,task:task.title,previousDue:before.nextDueDate,nextDue:after.nextDueDate,denied,editFormDenied}));
    if(native)return completionDigest(task,before,after,rows[0],actors.assignee);
  }finally{await b.close();}
}
async function commissionAssignment(browser,title){
  assert(direct&&!sso&&!stockHost&&process.env.PW_CA_FRESH==='1');
  assert.equal(actors.assignee,'cataskreader');assert.match(title,/^P0 CA assignment [a-f0-9]{16}$/);
  const page=await actor(browser,'reader');
  const reader=await readerProfile(page);
  const task=await assign(page,reader,title);
  const row=await detail(page,task);
  assert.equal(row.frequencyType,'daily');assert.equal(row.assignedTo,reader.id);
  return {id:task.id,member:reader.id,dueMs:Date.parse(row.nextDueDate)};
}
return {web,prepareReadback,commissionAssignment,get stage(){return stage;}};
}
module.exports={journey,visitorStatus,dismissPrompt,pendingCompletion};
if(require.main===module){
  const direct=process.argv.includes('--direct'),sso=process.argv.includes('--sso')?require('./sso.cjs'):null;
  const stockHost=process.argv.includes('--stock')?process.argv[process.argv.indexOf('--stock')+1]:null;
  if(process.argv.includes('--stock'))assert(direct&&stockHost&&process.argv.includes('--android'));
  const driver=journey({direct,sso,stockHost,site:stockHost?'https://'+stockHost:origin(direct?'donetick-native':'donetick')});
  driver.web(process.argv[2]==='--android').catch(e=>{
    const category=/^response-\d{3}$/.test(e.message)?e.message:e.name;
    console.error('DoneTick failed:',driver.stage,category,String(e.stack).match(/(?:sso|gateway|browser|web)\.cjs:\d+/)?.[0]||'');
    const scoped=direct&&process.env.PW_CA_FRESH==='1';
    const step=scoped?driver.stage.replace(/ application login$/,' entrance'):driver.stage;
    process.exitCode=sso||scoped?require('../../full_stack/failure-step.cjs')('donetick',step):1;
  });
}
