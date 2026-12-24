'use strict';
// One native login per commissioned subject. No fixture API, joining, creation or completion.
const assert=require('node:assert/strict');
const fs=require('node:fs');
const path=require('node:path');
const {launch}=require('./browser.cjs');
const {plan}=require('./profiles.cjs');
const {appState,bindRead,readPass,admit,guardResponses}=require('./read-pass.cjs');
const {visitorStatus}=require('../journeys/donetick/web.cjs');
const profile='installed-direct', key='donetick.read-assignment';

async function login(browser,origin,identity,id){
  const context=await browser.newContext({serviceWorkers:'block'});
  let attempted=false,blocked=false;
  try{
    const page=await context.newPage();
    await context.routeWebSocket('**/*',ws=>ws.close());
    await context.route('**/*',route=>{
      const request=route.request(),url=new URL(request.url());
      if(url.origin===origin&&!url.username&&!url.password&&!request.redirectedFrom()&&request.frame().page()===page){
        if(['GET','HEAD'].includes(request.method())&&!request.postData())return route.continue();
        if(!attempted&&request.method()==='POST'&&url.pathname==='/api/v1/auth/login'&&!url.search){
          attempted=true;return route.continue();
        }
      }
      blocked=true;return route.abort();
    });
    await page.goto(origin+'/login');
    assert.equal(new URL(page.url()).origin,origin);
    await page.locator('input[name=username]').fill(identity.user);
    await page.locator('input[type=password]').fill(identity.password);
    const [login]=await Promise.all([page.waitForResponse(r=>r.url()===origin+'/api/v1/auth/login'&&r.request().method()==='POST'),
      page.locator('form button[type=submit]').click()]);
    assert(login.ok()&&attempted);
    await page.waitForURL(url=>url.origin===origin&&!url.pathname.startsWith('/login'));
    const [response]=await Promise.all([page.waitForResponse(r=>r.url()===origin+'/api/v1/users/profile'&&r.request().method()==='GET'),
      page.goto(origin+'/settings/circle')]);
    assert.equal(response.status(),200);
    const user=(await response.json()).res;
    assert.equal(user.id,id);assert.equal(user.username,identity.user);
    const state=appState(await context.storageState({indexedDB:true}),origin);
    assert(!blocked&&context.pages().length===1&&state.origins.length===1);
    return state;
  }finally{await context.close();}
}

async function denied(browser,check,fixture,state){
  const context=await browser.newContext({serviceWorkers:'block',storageState:state});
  try{
    const p=await context.newPage(),route='/chores/'+fixture.task.id;
    const unchanged=await guardResponses(context,p);
    await context.routeWebSocket('**/*',ws=>ws.close());
    await context.route('**/*',r=>{
      const req=r.request();
      return req.frame().page()===p&&admit(check,fixture,req.method(),req.url(),req.postData())?r.continue():r.abort();
    });
    const [reply]=await Promise.all([p.waitForResponse(r=>r.request().method()==='GET'&&
        ['', '/details'].some(suffix=>r.url()===check.origin+'/api/v1'+route+suffix)),p.goto(check.origin+route)]);
    visitorStatus(reply);
    await reply.finished();
    assert(!(await reply.text()).includes(fixture.task.title));
    assert.equal(await p.getByText(fixture.task.title,{exact:true}).count(),0);
    assert.equal(context.pages().length,1);unchanged();
  }finally{await context.close();}
}

async function run(){
  assert(!process.env.PW_CA_FRESH);
  const check=plan(profile,key),home=process.env.PW_SITE;
  const {binding,reader,outsider,until}=JSON.parse(fs.readFileSync(path.join(home,'grant.json')));
  const {assignment:item,subjects}=binding;
  const fixture={task:{id:item.id,title:item.title},expected:{member:subjects[0],dueMs:item.dueMs}};
  const browser=await launch(check.origin);
  try{
    assert(Date.now()/1000+240<until);
    const state=await login(browser,check.origin,reader,subjects[0]);
    const grant=bindRead(browser,profile,key,fixture,state);
    assert.equal(await readPass(browser,profile,key,grant),'observed');
    await denied(browser,check,fixture,await login(browser,check.origin,outsider,subjects[1]));
    assert(Date.now()/1000<until);
  }finally{await browser.close();}
  fs.writeFileSync(path.join(home,'observed'),key+'\n',{flag:'wx',mode:0o600});
}
async function commission(){
  assert.equal(process.env.PW_CA_FRESH,'1');
  const check=plan(profile,key),home=process.env.PW_SITE;
  const title=fs.readFileSync(path.join(home,'title'),'ascii');
  const client=require('../journeys/donetick/web.cjs').journey({site:check.origin,direct:true,
    actors:{assignee:'cataskreader',owner:'cataskreader'}});
  const browser=await launch(check.origin);
  try{
    const {id,member,dueMs}=await client.commissionAssignment(browser,title);
    fs.writeFileSync(path.join(home,'created'),`${id}:${member}:${dueMs}`,{flag:'wx',mode:0o600});
  }finally{await browser.close();}
}
if(require.main===module)(process.argv[2]==='commission'?commission():run()).catch(()=>{process.exitCode=1;});
