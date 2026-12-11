'use strict';
const assert=require('node:assert/strict');
const {randomUUID,randomBytes}=require('node:crypto');
const {launch,credential}=require('../seafile/browser.cjs');
const origin='https://planka.p0.home.arpa', notice='Disposable browser test site.';
const suffix=randomUUID().slice(0,8);let stage='startup';
const sso=process.env.PW_BOARD_MODE==='sso'?require('./sso.cjs'):null;
async function login(b,user,password){
 const c=await b.newContext({serviceWorkers:'block',viewport:{width:1500,height:950},locale:'en-US'});
 await c.route('**/*',r=>new URL(r.request().url()).origin===origin?r.continue():r.abort());
 const p=await c.newPage();p.setDefaultTimeout(14000);await p.goto(origin);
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
async function main(){const b=await launch(origin);try{
 stage='owner login';let owner;
 if(sso){owner=await sso.login(b,'owner');assert.equal((await item(owner,'/users/me')).role,'admin');}
 else{const id=credential('owner','native');owner=await login(b,id.user,id.password);}
 stage='seed board, lists and roles';const proj=await item(owner,'/projects',{type:'private',name:'Private '+suffix});const board=await item(owner,`/projects/${proj.id}/boards`,{name:'Handoff '+suffix,position:65536});
 const lists=[];for(const name of ['Inbox','Reviewed'])lists.push(await item(owner,`/boards/${board.id}/lists`,{name,type:'active',position:(lists.length+1)*65536}));
 const people={};
 const roster={editor:['member-a','boardeditor'],viewer:['member-b','boardviewer'],outside:['outsider','boardoutsider']};
 for(const role of ['editor','viewer','outside']){
   let u,username,password;
   if(sso){const [issuerRole,expected]=roster[role];const c=await sso.login(b,issuerRole);u=await item(c,'/users/me');
     assert.equal(u.role,'boardUser');assert.equal(u.username,expected);people[role]=c;}
   else{username=role+suffix;password=randomBytes(24).toString('hex');u=await item(owner,'/users',{email:username+'@p0.invalid',name:username,username,password,role:'boardUser'});people[role]={username,password,id:u.id};}
   if(role!=='outside')await item(owner,`/boards/${board.id}/board-memberships`,{userId:u.id,role});
 }
 async function actor(role){const u=people[role];if(sso)return u;const c=await login(b,u.username,u.password);assert.equal((await item(c,'/users/me')).id,u.id);return c;}
 stage='editor create';const editor=await actor('editor'),{p}=editor,url=origin+'/boards/'+board.id,title='Review '+suffix,comment='Checked parcel '+suffix;
 await p.goto(url);const list=(page,i)=>page.locator(`[data-rbd-draggable-id="list:${lists[i].id}"]`);
 await list(p,0).getByText('Add card',{exact:true}).click();const field=p.getByPlaceholder(/enter card title/i);await field.fill(title);await field.press('Enter');await list(p,0).getByText(title,{exact:true}).click();await p.waitForURL(/\/cards\/\d+$/);const cardId=p.url().split('/').pop();
 stage='editor comment';const input=p.getByPlaceholder(/write a comment/i);await input.fill(comment);await p.getByRole('button',{name:/^add comment$/i}).click();await p.getByText(comment,{exact:true}).waitFor();
 stage='editor move';await p.getByRole('button',{name:'Inbox',exact:true}).click();await p.locator('.popup').getByText('Reviewed',{exact:true}).click();await p.getByRole('button',{name:'Reviewed',exact:true}).waitFor();
 stage='second member readback';const reader=await actor('viewer');await reader.p.goto(url);const inDest=list(reader.p,1).getByText(title,{exact:true});await inDest.click();await reader.p.waitForURL(origin+'/cards/'+cardId);await reader.p.getByText(comment,{exact:true}).waitFor();assert.equal((await item(reader,'/cards/'+cardId)).listId,lists[1].id);
 stage='excluded known links';const out=await actor('outside'),denied=[];for(const [kind,key] of [['boards',board.id],['cards',cardId]]){const path='/'+kind+'/'+key;await out.p.goto(origin+path);await out.p.getByText(kind==='boards'?'Board Not Found':'Card Not Found',{exact:true}).waitFor();const status=(await out.api(path)).status;assert([403,404].includes(status));denied.push(status);}
 stage='issuer and app controls';const controls=sso?await sso.controls(b,editor,(await item(editor,'/users/me')).id,cardId):undefined;
 console.log(JSON.stringify({journey:'planka-board',board:board.id,card:cardId,destination:lists[1].id,memberRead:true,denied,controls}));
 }finally{await b.close();}}
main().catch(e=>{console.error('Planka failed:',stage,e.name,/status \d+/.exec(e.message)?.[0]||'',String(e.stack).match(/(?:web|sso)\.cjs:\d+/)?.[0]||'');process.exitCode=1});
