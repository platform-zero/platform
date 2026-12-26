'use strict';
const supervision=require('../../journey_core/progress.cjs');

const assert=require('node:assert/strict');
const {randomUUID,randomBytes}=require('node:crypto');
const {launch,credential,origin:route}=require('../../journey_core/browser.cjs');
const {markClient}=require('../../full_stack/client-stage.cjs');
const failureSteps=require('../../full_stack/failure-steps.json').planka;
const {boardList,readCard}=require('./readback.cjs');
const origin=route('planka'), notice='Disposable browser test site.';
let stage='startup';
const sso=process.env.PW_BOARD_MODE==='sso'?require('./sso.cjs'):null;
async function login(b,user,password){
 const c=await b.newContext({serviceWorkers:'block',viewport:{width:1500,height:950},locale:'en-US'});
 await c.route('**/*',r=>new URL(r.request().url()).origin===origin?r.continue():r.abort());
 const p=await c.newPage();p.setDefaultTimeout(supervision.limit(14000));await p.goto(origin);
 await p.locator('[name=emailOrUsername]').fill(user);await p.locator('[name=password]').fill(password);
 const result=await Promise.all([p.waitForResponse(r=>new URL(r.url()).pathname==='/api/access-tokens' && r.request().method()==='POST'),p.getByRole('button',{name:/log in/i}).click()]);
 let response=result[0];if(response.status()===403){assert.equal((await response.json()).step,'accept-terms');
 const modal=p.locator('.ui.modal');await modal.getByText(notice,{exact:true}).waitFor();
 // Inspect the whole terms payload, not merely a matching sentence in a longer notice.
 const terms=await p.evaluate(async()=>{const r=await fetch('/api/terms?language=en-US');return (await r.json()).item.content});assert.equal(terms.trim(),notice);
 assert.equal(await modal.locator('input[type=checkbox]').count(),0);
 [response]=await Promise.all([p.waitForResponse(r=>new URL(r.url()).pathname==='/api/access-tokens/accept-terms'),modal.getByRole('button',{name:'Continue',exact:true}).click()]);}
 assert([200,201].includes(response.status()));const token=(await response.json()).item;assert.equal(typeof token,'string');
 return {p,api:(url,body)=>p.evaluate(async({url,body,token})=>{const r=await fetch('/api'+url,{method:body?'POST':'GET',headers:{Authorization:'Bearer '+token,...(body?{'Content-Type':'application/json'}:{})},body:body?JSON.stringify(body):undefined});const j=await r.json();return {status:r.status,item:r.ok?j.item:null}},{url,body,token})};
}
async function item(client,path,body){const r=await client.api(path,body);assert([200,201].includes(r.status),`${path} status ${r.status}`);return r.item;}
async function main(grant=null){
 const suffix=grant?grant.tag:randomUUID().slice(0,8);
 if(grant){assert.match(suffix,/^[a-f0-9]{12}$/);sso.returning(grant);}
 const b=await launch(origin);try{
 stage='owner login';let owner;
 if(sso){
   const checkpoint=process.env.PW_CASE_ROSTER==='board-project-lead' ? s=>{stage=s;} : undefined;
   owner=await sso.login(b,'owner',{checkpoint});
   stage='verify setup actor';const setup=await item(owner,'/users/me');
   if(process.env.PW_CASE_ROSTER==='board-project-lead'){
     assert.equal(setup.username,'boardlead');assert.equal(setup.role,'projectOwner');
     if(grant)assert.equal(setup.id,grant.binding.native.boardlead);
   }else assert.equal(setup.role,'admin');
 }
 else{const id=credential('owner','native');owner=await login(b,id.user,id.password);}
 stage='seed board, lists and roles';const proj=await item(owner,'/projects',{type:'private',name:'Private '+suffix});
 stage='create board and lists';const board=await item(owner,`/projects/${proj.id}/boards`,{name:'Handoff '+suffix,position:65536});
 const lists=[];for(const name of ['Inbox','Reviewed'])lists.push(await item(owner,`/boards/${board.id}/lists`,{name,type:'active',position:(lists.length+1)*65536}));
 const people={};
 stage='grant private board memberships';
 const roster={editor:['member-a','boardeditor'],viewer:['member-b','boardviewer'],outside:['outsider','boardoutsider']};
 for(const role of ['editor','viewer','outside']){
   let u,username,password;
   if(sso){const [issuerRole,expected]=roster[role];const c=await sso.login(b,issuerRole);u=await item(c,'/users/me');
     assert.equal(u.role,'boardUser');assert.equal(u.username,expected);people[role]=c;
     if(grant)assert.equal(u.id,grant.binding.native[expected]);}
   else{username=role+suffix;password=randomBytes(24).toString('hex');u=await item(owner,'/users',{email:username+'@p0.invalid',name:username,username,password,role:'boardUser'});people[role]={username,password,id:u.id};}
   if(role!=='outside')await item(owner,`/boards/${board.id}/board-memberships`,{userId:u.id,role});
 }
 async function actor(role){const u=people[role];if(sso)return u;const c=await login(b,u.username,u.password);assert.equal((await item(c,'/users/me')).id,u.id);return c;}
 stage='editor create';const editor=await actor('editor'),{p}=editor,url=origin+'/boards/'+board.id,title='Review '+suffix,comment='Checked parcel '+suffix;
 await p.goto(url);const list=(page,i)=>boardList(page,lists[i].id);
 // New clients start in viewing mode. Only use the stock header's edit-mode
 // toggle if the Add card button is not already available.
 const add=list(p,0).getByRole('button',{name:/\badd card$/i});
 const unlock=p.locator('.ui.menu .item:has(i.lock.icon)');
 await add.or(unlock).first().waitFor();if(!await add.isVisible())await unlock.click();
 await add.click();
 stage='editor title field';const field=list(p,0).getByPlaceholder(/enter card title/i);await field.fill(title);
 const op=require('../../journey_core/progress.cjs').journey('planka.move-card');
 await op('create-card',()=>field.press('Enter'));
 // The client can render an optimistic card before it has a navigable ID.
 // Wait for a persisted stock drag item rather than clicking that placeholder.
 stage='editor sees persisted card';const saved=list(p,0).locator('[data-rbd-draggable-id^="card:"][data-rbd-drag-handle-draggable-id]').filter({hasText:title});
 await saved.waitFor();
 stage='editor opens saved card';await saved.getByText(title,{exact:true}).click();
 stage='editor reaches card detail';await p.waitForURL(/\/cards\/\d+$/);
 const cardId=new URL(p.url()).pathname.split('/').pop();assert.equal((await item(editor,'/cards/'+cardId)).listId,lists[0].id);
 stage='editor comment';const input=p.getByPlaceholder(/write a comment/i);await input.fill(comment);await p.getByRole('button',{name:/^add comment$/i}).click();await p.getByText(comment,{exact:true}).waitFor();
 stage='editor opens move control';await p.getByRole('button',{name:/^more actions$/i}).click();await p.locator('.popup').getByText(/^move card$/i).click();
 stage='editor picks reviewed list';const picker=p.locator('.popup .dropdown[name="listId"]');await picker.click();await picker.getByRole('option',{name:'Reviewed',exact:true}).click();
 stage='editor submits move';await op('move',()=>p.locator('.popup').getByRole('button',{name:'Move',exact:true}).click());
 let attempts=0;
 const location=await op.read('location',async()=>{
   const row=await item(editor,'/cards/'+cardId);assert.equal(row.id,cardId);return row.listId;
 },id=>{
   if(id===lists[1].id)return false;
   assert.equal(id,lists[0].id);assert(++attempts<supervision.polls(20));return true;
 },()=>new Promise(resolve=>setTimeout(resolve,250)));
 assert.equal(location,lists[1].id);
 stage='second member readback';const reader=await actor('viewer');
 await op('readback',()=>readCard(reader,{boardId:board.id,listId:lists[1].id,cardId,title,comment}));
 await require('../../journey_core/review.cjs')(reader.p,origin);
 stage='excluded known links';const out=await op('outsider',()=>actor('outside')),denied=[];op.finish();for(const [kind,key] of [['boards',board.id],['cards',cardId]]){const path='/'+kind+'/'+key;await out.p.goto(origin+path);await out.p.getByText(kind==='boards'?'Board Not Found':'Card Not Found',{exact:true}).waitFor();const status=(await out.api(path)).status;assert([403,404].includes(status));denied.push(status);}
 stage='issuer and app controls';const controls=sso?await sso.controls(b,editor,(await item(editor,'/users/me')).id,cardId,label=>{
   stage=label;
   const step=failureSteps.find(([name])=>name===label);
   if(step)markClient('planka',step[1]);
 }):undefined;
 console.log(JSON.stringify({journey:'planka-board',board:board.id,card:cardId,destination:lists[1].id,memberRead:true,denied,controls}));
 return [proj.id,board.id,lists[0].id,lists[1].id,cardId];
 }finally{await b.close();}}
module.exports={main};
if(require.main===module)main().catch(e=>{console.error('Planka failed:',stage,e.name,/status \d+/.exec(e.message)?.[0]||'',String(e.stack).match(/(?:web|sso)\.cjs:\d+/)?.[0]||'');process.exitCode=require('../../full_stack/failure-step.cjs')('planka',stage)});
