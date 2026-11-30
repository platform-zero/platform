'use strict';
// Internal phase body for the existing v2 lifecycle. No CLI, site setup, consent,
// result publisher, arbitrary target, imported session, or recovery-mode write path.
const {fresh}=require('./guest_multi_origin.cjs');
const {ORIGIN,need,id,pin,hash,exact,fromPolicy,verifyDecisions,requireManual,casePin,privateRecord,slot}=require('./guest_planka_custody.cjs');
const {guard,routeSocket}=require('./guest_planka_transport.cjs');
const D='Original private shift note';
const C='Moved after shift review';
function one(rows,test,label){need(Array.isArray(rows) && rows.filter(test).length===1,label);return rows.find(test);}
function stable(v){return JSON.stringify(v,(_k,x)=>x && typeof x==='object' && !Array.isArray(x)?Object.fromEntries(Object.entries(x).sort(([a],[b])=>a<b?-1:a>b?1:0)):x);}
function checkBoard(project,board,f,b,name){
  need(project.item.id===f.projectId && project.item.type==='private' && project.item.name==='Private '+name &&
    board.item.id===f.boardId && board.item.projectId===f.projectId && board.item.name==='Board '+name,'wrong original board');
  const members=board.included.boardMemberships, managers=project.included.projectManagers;
  need(Array.isArray(managers) && managers.length===1 && managers.every(m=>m.projectId===f.projectId && m.userId===f.users.setup) &&
    Array.isArray(members) && members.every(m=>m.boardId===f.boardId && [f.users.setup,f.users.editor].includes(m.userId)), 'foreign grant');
  one(members,m=>m.userId===f.users.editor && m.role==='editor','ordinary board editor required');
  need(f.users.editor!==f.users.nonmember && b.people.editor.login!==b.people.nonmember.login,'nonmember required');
}
function oracleOf(board,card,comments,f,custody,name){
  const list=label=>one(board.included.lists,x=>x.boardId===f.boardId && x.name===label,'original list').id;
  const todo=list('Todo'),done=list('Done');
  need(id(todo)&&id(done)&&todo!==done && id(card.id) && card.boardId===f.boardId && card.listId===done &&
    card.creatorUserId===f.users.editor && card.name===name && card.description===D,'original moved card');
  const comment=one(comments,x=>x.cardId===card.id && x.userId===f.users.editor && x.text===C,'original editor comment');
  need(id(comment.id),'original comment ID');
  return {custody,projectId:f.projectId,boardId:f.boardId,todoId:todo,doneId:done,cardId:card.id,commentId:comment.id,
    editorId:f.users.editor,nonmemberId:f.users.nonmember,name,description:D,comment:C};
}
async function get(page,bearer,path,denied=false){
  // Independent native read from this actor on the CA-validated current site. No token in a URL, record or log.
  const reply=await page.evaluate(async ({origin,path,bearer})=>{
    if(location.origin!==origin || !/^\/api\/[a-z0-9/-]+$/.test(path))throw Error('read scope');
    const r=await fetch(path,{method:'GET',redirect:'error',credentials:'omit',cache:'no-store',headers:{Authorization:'Bearer '+bearer,Accept:'application/json'}});
    if(r.status!==200)return {status:r.status};
    const stream=r.body.getReader(), parts=[]; let n=0;
    for(;;){const {done,value}=await stream.read();if(done)break;if((n+=value.length)>1048576){await stream.cancel();throw Error('oversize');}parts.push(value);}
    return {status:r.status,data:JSON.parse(await new Blob(parts).text())};
  },{origin:ORIGIN,path,bearer});
  need(denied?[403,404].includes(reply.status):reply.status===200,'wrong native read decision');return reply.data;
}
async function login(page,g,b,f,role,password,fence){
  await page.goto(ORIGIN+'/login');need(page.url()===ORIGIN+'/login','native login page');
  const pwd=await password(role),user=b.people[role].login;
  need(typeof pwd==='string' && pwd.length>=8 && pwd.length<=256,'private actor custody');
  await page.locator('input[type=email],input[type=text]').fill(user);await page.locator('input[type=password]').fill(pwd);
  fence(role+'-login');g.arm('POST','/api/access-tokens',x=>exact(x,['emailOrUsername','password']) && x.emailOrUsername===user && x.password===pwd);
  const [r]=await Promise.all([page.waitForResponse(r=>r.url()===ORIGIN+'/api/access-tokens' && r.request().method()==='POST'),page.locator('input[type=password]').press('Enter')]);
  g.spent();need([200,201].includes(r.status()),'manual first use required; stop');
  const token=(await r.json()).item;need(typeof token==='string' && /^[A-Za-z0-9._~-]{40,8192}$/.test(token),'native session required');
  const me=(await get(page,token,'/api/users/me')).item;
  need(me.id===f.users[role] && me.role==='boardUser' && me.username===user && typeof me.name==='string' && me.name.trim(),'wrong signed-in person');
  const terms=(await get(page,token,'/api/terms')).item;
  need(terms.language==='en-US' && hash(terms.content)===b.noticeSha256 && terms.signature===b.noticeSha256,'notice changed');
  await page.getByText(me.name,{exact:true}).waitFor();return {token,display:me.name};
}
const text=(p,s)=>p.getByText(s,{exact:true});
const button=(p,re)=>p.getByRole('button',{name:re});
function group(p,label){return text(p,label).locator('xpath=ancestor::*[.//button[contains(translate(normalize-space(.),"ABCDEFGHIJKLMNOPQRSTUVWXYZ","abcdefghijklmnopqrstuvwxyz"),"card")] or .//a[starts-with(@href,"/cards/")]][1]');}
function payload(fields,optional={}) {return x=>x && Object.entries(fields).every(([k,v])=>x[k]===v) && Object.keys(x).every(k=>Object.hasOwn(fields,k) || Object.hasOwn(optional,k) && optional[k](x[k]));}
const pos=n=>Number.isSafeInteger(n) && n>=0;
async function create(page,g,token,f,name,write){
  const boardPath='/api/boards/'+f.boardId;
  let board=await get(page,token,boardPath);
  need(board.included.cards.length===0 && board.included.lists.every(l=>l.boardId===f.boardId &&
    ['inbox','archive','trash'].includes(l.type)), 'board is not an unused fixture');
  for(const label of ['Todo','Done']){
    await button(page,/^(add|create) list$/i).click();
    write('create-'+label.toLowerCase(),'POST',boardPath+'/lists',payload({name:label},{position:pos,type:t=>t==='active'}));
    await page.getByRole('textbox',{name:/list name|^name$/i}).fill(label);await button(page,/^(add|create)( list)?$/i).last().click();
    await text(page,label).waitFor();g.spent();
  }
  board=await get(page,token,boardPath);
  const list=label=>one(board.included.lists,l=>l.name===label && l.boardId===f.boardId,'unique list').id;
  const todo=list('Todo'),done=list('Done');need(id(todo)&&id(done)&&todo!==done,'list IDs');g.bindTodo(todo);
  await button(group(page,'Todo'),/add card|create card/i).click();
  write('create-card','POST','/api/lists/'+todo+'/cards',payload({name},{type:t=>t==='project',position:pos}));
  await page.getByRole('textbox',{name:/card name|^name$/i}).fill(name);await button(page,/^(add|create)( card)?$/i).last().click();
  const link=group(page,'Todo').getByRole('link',{name,exact:true});await link.waitFor();g.spent();
  const href=await link.getAttribute('href');need(/^\/cards\/[1-9][0-9]{0,19}$/.test(href),'card deep link');
  const cid=href.split('/')[2];g.bindCard(cid);await link.click();await page.waitForURL(ORIGIN+href);
  const cp='/api'+href,card=(await get(page,token,cp)).item;
  need(card.id===cid && card.boardId===f.boardId && card.listId===todo && card.creatorUserId===f.users.editor,'original Todo card');
  write('describe','PATCH',cp,payload({description:D}));await page.getByRole('textbox',{name:/description/i}).fill(D);await button(page,/^save$/i).click();await text(page,D).waitFor();g.spent();
  write('comment','POST',cp+'/comments',payload({text:C}));await page.getByRole('textbox',{name:/comment/i}).fill(C);await button(page,/^(comment|send|add comment)$/i).click();await text(page,C).waitFor();g.spent();
  await button(page,/^move$/i).click();write('move','PATCH',cp,payload({listId:done},{position:pos}));await page.getByRole('menuitem',{name:'Done',exact:true}).click();
  await page.waitForFunction(()=>!document.querySelector('[role="menuitem"]'));g.spent();return cid;
}
async function ownerView(page,o){
  await page.goto(ORIGIN+'/boards/'+o.boardId);const card=page.locator('a[href="/cards/'+o.cardId+'"]');
  await card.waitFor();need((await card.innerText()).split('\n').includes(o.name),'original board card');
  const list=card.locator('xpath=ancestor::*[.//*[normalize-space(.)="Todo" or normalize-space(.)="Done"]][1]');
  await text(list,'Done').waitFor();need(!await text(list,'Todo').count(),'card outside Done');
  await page.goto(ORIGIN+'/cards/'+o.cardId);for(const s of [o.name,o.description,o.comment])await text(page,s).first().waitFor();
  need(page.url()===ORIGIN+'/cards/'+o.cardId,'original card view');
}
async function refusal(page,session,o){
  for(const [kind,i] of [['board',o.boardId],['card',o.cardId]]){
    const path='/'+kind+'s/'+i;await page.goto(ORIGIN+path);
    if(session){
      await page.getByText(new RegExp('^('+kind+' (was )?not found|access denied)\\.?$','i')).waitFor();
      await text(page,session.display).waitFor();need([ORIGIN+'/',ORIGIN+path].includes(page.url()) && !await page.locator('input[type=password]').isVisible(),'not signed-in refusal');
      await get(page,session.token,'/api'+path,true);
    }else{await page.locator('input[type=password]').waitFor();need(page.url().split('?')[0]===ORIGIN+'/login','anonymous native gate');}
    const body=await page.locator('body').innerText();need([o.name,o.comment,o.description].every(s=>!body.includes(s)),'private content visible');
  }
}
async function plankaPhase({phase,browser,root,binding,policy,password,originalPin=null}){
  const first=phase==='install';need(first || ['reboot','restore'].includes(phase),'wrong phase');
  const b=fromPolicy(binding,policy),{fixture:f,decisions,boardSignature}=JSON.parse(privateRecord(root,'manual',phase));
  const custody=verifyDecisions(b,f,decisions,boardSignature);requireManual(root,b,custody);
  const name='shift-'+hash(b.caseId).slice(0,16);
  let original=null;
  if(first)need(originalPin===null,'unexpected source oracle');
  else {
    need(pin(originalPin),'original INSTALL pin required');
    const raw=privateRecord(root,'oracle',phase);need(hash(raw)===originalPin,'original INSTALL oracle changed');original=JSON.parse(raw);
    need(original.custody===custody && original.boardId===f.boardId && original.name===name && id(original.cardId),'foreign INSTALL oracle');
  }
  need(typeof password==='function' && pin(password.pin) && (first || original.delivery===password.pin),'original native password delivery changed');
  const fence=action=>slot(root,phase,action,casePin(b));fence('phase');
  const passwordPins=new Set(),displayNames=new Set();
  async function originalPassword(role){need(['editor','nonmember'].includes(role),'no setup credential');const s=await password(role);
    need(typeof s==='string' && !passwordPins.has(hash(s)),'distinct actor custody');passwordPins.add(hash(s));return s;}
  let result;const views=[];
  for(const role of ['editor','nonmember','anonymous']){
    const g=guard(phase,role,f);if(original||result)g.bindCard((original||result).cardId);
    await fresh(browser,[ORIGIN],ORIGIN,g.http,async page=>{
      const clean=await routeSocket(page,g);
      const session=role==='anonymous'?null:await login(page,g,b,f,role,originalPassword,fence);
      if(session){need(!displayNames.has(session.display),'ambiguous browser identity');displayNames.add(session.display);}
      if(role==='editor'){
        const {token}=session,boardPath='/api/boards/'+f.boardId;const project=await get(page,token,'/api/projects/'+f.projectId);
        checkBoard(project,await get(page,token,boardPath),f,b,name);await page.goto(ORIGIN+'/boards/'+f.boardId);await text(page,'Board '+name).first().waitFor();
        const cid=first?await create(page,g,token,f,name,(action,m,p,pred)=>{fence(action);g.arm(m,p,pred);}):original.cardId;
        const cp='/api/cards/'+cid;result=oracleOf(await get(page,token,boardPath),(await get(page,token,cp)).item,(await get(page,token,cp+'/comments')).items,f,custody,name);
        result.delivery=password.pin;
        need(result.cardId===cid && (first || hash(stable(result))===originalPin),'replaced fixture');await ownerView(page,result);
      }else await refusal(page,session,result);
      g.spent();clean();views.push({actorId:f.users[role]??null,boardId:result.boardId,cardId:result.cardId,
        decision:role==='editor'?'original-in-done':session?'signed-in-refusal':'login-required'});
    });
  }
  // The existing v2 callback pins this original only after the whole phase settles.
  // No alternate path/oracle import, and no new oracle file on no-policy phases.
  return {pin:first ? privateRecord(root,'oracle','install',stable(result)) : originalPin,views};
}
module.exports={plankaPhase,checkBoard,oracleOf,refusal,payload};
